# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0001
# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0002
# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0005
# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0008
"""CLI entrypoint and composition root for `cm-gitlab`.

Parses CLI flags, stages short-lived WIF credentials, constructs concrete
GitLab/Cloud Run collaborators, and maps all errors to exit code `1` on
`stderr`.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterator, Mapping, Sequence
import contextlib
import dataclasses
import logging
import os
from pathlib import Path
import sys
from typing import Self

# Disable GCE metadata probing before any Google Cloud SDK can be imported.
os.environ["NO_GCE_CHECK"] = "true"

from launcher import base as launcher_base  # noqa: E402
from launcher import cache as launcher_cache  # noqa: E402
from repohost import models  # noqa: E402
from repohost import workflow  # noqa: E402
from repohost.gitlab import checkout as gitlab_checkout  # noqa: E402
from repohost.gitlab import gitlab_workflow  # noqa: E402
from repohost.gitlab import repo_host as gitlab_repo_host  # noqa: E402
from repohost.gitlab import runner  # noqa: E402

logger = logging.getLogger("repohost.gitlab")


@dataclasses.dataclass(frozen=True)
class GitLabCliCommand:
  """Parsed CLI subcommand and options for `cm-gitlab`."""

  subcommand: str
  findings: str | None = None

  @classmethod
  def from_cli(cls, args: Sequence[str] | None = None) -> Self:
    """Parses CLI flags and validates `--findings` when explicitly passed."""
    parsed = cls._build_parser().parse_args(args)
    raw_findings: str | None = getattr(parsed, "findings", None)
    # Leave `findings` as None when `--findings` was omitted so `main()` keeps
    # whatever `CODEMENDER_VERIFY_FINDING` configured in the environment.
    findings = (
        runner.validate_verify_finding(raw_findings, field_name="--findings")
        if raw_findings is not None
        else None
    )
    return cls(subcommand=str(parsed.subcommand), findings=findings)

  @staticmethod
  def _build_parser() -> argparse.ArgumentParser:
    """Constructs the `cm-gitlab` CLI parser (`find` and `verify`)."""
    parser = argparse.ArgumentParser(
        prog="cm-gitlab",
        description="CodeMender GitLab CI Cloud Run orchestrator.",
    )
    subparsers = parser.add_subparsers(dest="subcommand", required=True)
    subparsers.add_parser(
        "find", help="Scan merge request diff and stage SARIF/fixes."
    )
    verify_parser = subparsers.add_parser(
        "verify", help="Verify findings from the latest merge request scan."
    )
    verify_parser.add_argument(
        "--findings",
        default=None,
        metavar="SELECTOR",
        help="Finding selector ('all' or comma-separated finding IDs).",
    )
    return parser


@contextlib.contextmanager
def _stderr_log_handler() -> Iterator[None]:
  """Attaches a `sys.stderr` handler to the root logger during `main()`."""
  root_logger = logging.getLogger()
  previous_level = root_logger.level
  handler = logging.StreamHandler(sys.stderr)
  handler.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
  root_logger.addHandler(handler)
  root_logger.setLevel(logging.INFO)
  try:
    yield
  finally:
    root_logger.removeHandler(handler)
    root_logger.setLevel(previous_level)


def _load_config(
    cli_command: GitLabCliCommand,
    env: Mapping[str, str],
) -> runner.GitLabRunnerConfig:
  """Loads `GitLabRunnerConfig` from `env` and applies CLI flag overrides."""
  config = runner.GitLabRunnerConfig.from_env(env)
  # Explicit `--findings` on the command line overrides the CI variable.
  if cli_command.findings is not None:
    config = dataclasses.replace(config, verify_finding=cli_command.findings)
  return config


def _apply_log_level(config: runner.GitLabRunnerConfig) -> None:
  """Sets the root log level while keeping ERROR diagnostics visible."""
  configured_level = getattr(logging, config.log_level.upper(), logging.INFO)
  # Keep ERROR logs visible even if `CODEMENDER_LOG_LEVEL=critical`.
  logging.getLogger().setLevel(min(configured_level, logging.ERROR))


# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0008
def _open_scan_resources(
    config: runner.GitLabRunnerConfig,
    *,
    change_context: models.ChangeContext,
    env: Mapping[str, str],
) -> tuple[launcher_base.Launcher, launcher_cache.ArtifactCache]:
  """Opens the deterministic GCS cache and builds `CloudRunLauncher`."""
  project_id = env.get("CI_PROJECT_ID", "").strip()
  if not project_id:
    raise runner.GitLabConfigError(
        "Missing CI_PROJECT_ID (set automatically inside a GitLab CI job) "
        "required to build the GCS transit cache URI."
    )
  # Use numeric CI_PROJECT_ID with the shared URI helper so nested GitLab
  # subgroups stay a single safe segment without custom URI formatting.
  cache_uri = launcher_cache.build_gcs_cache_uri(
      config.gcs_transit_bucket,
      "gitlab",
      project_id,
      change_context.head_sha,
      pr_number=int(change_context.change_id),
  )
  scan_cache = launcher_cache.open_artifact_cache(
      cache_uri,
      project=config.gcp_project_id,
  )
  launcher = workflow.create_cloudrun_launcher(
      project=config.gcp_project_id,
      bucket=config.gcs_transit_bucket,
      job_name=config.cloud_run_job_name,
      region=config.gcp_region,
      cache=scan_cache,
      log_level=config.log_level,
      max_parallel=config.max_workers,
      models=config.models,
  )
  return launcher, scan_cache


def _prepare_host_and_checkout(
    config: runner.GitLabRunnerConfig,
    workspace_dir: Path,
    env: Mapping[str, str],
) -> tuple[gitlab_repo_host.GitLabRepoHost, models.ChangeContext]:
  """Builds `GitLabRepoHost`, rejects fork MRs, and detaches HEAD at source."""
  host = gitlab_repo_host.GitLabRepoHost(
      token=config.gitlab_token,
      env=env,
  )
  change_context = host.get_change_context()
  # Reject fork MRs and detach HEAD at the source commit before opening GCS
  # caches or dispatching Cloud Run work.
  gitlab_checkout.prepare_gitlab_mr_checkout(
      workspace_dir, change_context=change_context
  )
  return host, change_context


def _run_find_command(
    config: runner.GitLabRunnerConfig,
    env: Mapping[str, str],
) -> int:
  """Wires real GitLab/Cloud Run collaborators and executes `find`."""
  workspace_dir = runner.resolve_workspace_dir(None, env)

  # Trap signals and stage WIF credentials outside the checkout so Google Cloud
  # calls (including cancellation) have ADC and temp files are always deleted.
  with (
      workflow.stop_on_signal(),
      runner.setup_wif_credentials(
          config, workspace_dir=workspace_dir, env=env
      ),
  ):
    host, change_context = _prepare_host_and_checkout(
        config, workspace_dir, env
    )
    launcher, scan_cache = _open_scan_resources(
        config, change_context=change_context, env=env
    )
    return gitlab_workflow.run_find(
        config,
        host=host,
        launcher=launcher,
        scan_cache=scan_cache,
        workspace_dir=workspace_dir,
    )


def _run_verify_command(config: runner.GitLabRunnerConfig) -> int:
  """Checks verify prerequisites and dispatches `cm-gitlab verify`."""
  # `verify` reads and replies to MR threads, so fail before any remote work.
  if not config.gitlab_token:
    raise runner.GitLabConfigError(
        "CODEMENDER_GITLAB_TOKEN is required for 'cm-gitlab verify' to read "
        "'@codemender verify' threads and post results on the merge request."
    )
  return gitlab_workflow.run_verify(config)


def main(
    argv: Sequence[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> int:
  """Runs `cm-gitlab` and maps all failures to exit code `1` on `stderr`.

  Args:
    argv: Optional CLI argument list; defaults to `sys.argv[1:]` when `None`.
    env: Optional environment mapping; defaults to `os.environ` when `None`.

  Returns:
    Process exit code (`0` on success or `--help`, `1` on any failure).

  Raises:
    This entrypoint catches all expected and unexpected exceptions and converts
    them into diagnostic `stderr` logs with exit code `1`.
  """
  with contextlib.redirect_stdout(sys.stderr), _stderr_log_handler():
    active_env: Mapping[str, str] = os.environ if env is None else env
    try:
      cli_command = GitLabCliCommand.from_cli(argv)
      config = _load_config(cli_command, active_env)
      _apply_log_level(config)
      if cli_command.subcommand == "find":
        return _run_find_command(config, active_env)
      if cli_command.subcommand == "verify":
        return _run_verify_command(config)
      raise runner.GitLabConfigError(
          f"Unsupported cm-gitlab subcommand: {cli_command.subcommand!r}"
      )
    except SystemExit as exc:
      # `argparse` raises SystemExit(0) on `--help` and non-zero on bad flags.
      return 0 if exc.code == 0 else 1
    except runner.GitLabConfigError as exc:
      logger.error("cm-gitlab configuration error: %s", exc)
      return 1
    except launcher_cache.ArtifactCacheError as exc:
      error_message = str(exc).rstrip(".")
      logger.error(
          "cm-gitlab transit cache error: %s. Check"
          " CODEMENDER_GCS_TRANSIT_BUCKET, GCP_PROJECT_ID, and"
          " GCP_SERVICE_ACCOUNT permissions.",
          error_message,
      )
      return 1
    except launcher_base.LauncherError as exc:
      error_message = str(exc).rstrip(".")
      logger.error(
          "cm-gitlab launcher error: %s. Check CODEMENDER_CLOUD_RUN_JOB_NAME,"
          " CODEMENDER_GCP_REGION, and GCP_SERVICE_ACCOUNT permissions.",
          error_message,
      )
      return 1
    except models.RepoHostError as exc:
      logger.error("cm-gitlab: %s", exc)
      return 1
    except KeyboardInterrupt:
      logger.error("cm-gitlab was cancelled by signal.")
      return 1
    except Exception:  # pylint: disable=broad-exception-caught
      logger.exception("Unexpected error in cm-gitlab.")
      return 1


if __name__ == "__main__":
  sys.exit(main())
