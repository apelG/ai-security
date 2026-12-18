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

# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0001
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0002
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0003
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0005
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0006
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0007
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0008
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0010
# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0005
# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0006
# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0007
# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0008
# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0009
# Governing: docs/openspec/specs/tech/components/timeouts/spec.md#req-0002
# Governing: docs/openspec/specs/tech/components/timeouts/spec.md#req-0003
# Governing: docs/openspec/specs/tech/components/runner-attribution/spec.md#req-0002
# Governing: docs/openspec/specs/tech/systems/codemender-runner/spec.md#req-0003
# Governing: docs/openspec/specs/tech/systems/codemender-runner/spec.md#req-0004
# Governing: docs/openspec/specs/tech/systems/codemender-runner/spec.md#req-0007
# Governing: docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md#req-0006

"""Entry point for the CodeMender GitHub Action (`repohost.workflow.Workflow`).

Wires GitHub Actions webhook payloads, environment variables, `GitHubRepoHost`,
`GitHubActionsArtifactStore`, `ArtifactCache` (`LocalArtifactCache` or
`GcsArtifactCache`), and `Launcher` (`LocalDockerLauncher` or
`CloudRunLauncher`) into the host-agnostic `Workflow` orchestrator for
`--preflight`, `find-diff` (`pull_request`), and on-demand
verification (`pull_request_review_comment`).

Configuration comes from environment variables set by `action.yml`:
  CODEMENDER_BACKEND             `cloudrun` (default) or `local`.
  CODEMENDER_RUNNER_IMAGE        cm-runner image (pinned SHA tag). Required for local.
  CODEMENDER_LOG_LEVEL           cm-runner --log-level. Default: info.
  CODEMENDER_CONTAINER_RUNTIME   `runsc` (gVisor, default) or `runc`.
  CODEMENDER_DIFF_WORKERS        Number of concurrent diff workers (1..16).
                                 Default: 8.
  CODEMENDER_FIND_DIFF_TIMEOUT_SECONDS
                                 Optional Layer 1 timeout override in seconds
                                 for `cm find --diff` (1..86400; default 1800).
  CODEMENDER_OUT_DIR             Host path where `report.sarif`, `report.md`,
                                 `findings/*.sarif`, `fixes/*.diff`, and
                                 `verified/*.sarif` are exported. Optional.
  CODEMENDER_FIX                 Enable/disable `cm-runner fix` (`true` default).
  CODEMENDER_MAX_PARALLEL_FIXES  Max concurrent fix containers (`4` default).
  CODEMENDER_FAIL_ON_FINDINGS    Publish commit status gate (`true` default).
  CODEMENDER_PR_COMMENT_HEADER   Optional Markdown header text rendered in the
                                 sticky PR summary comment immediately before
                                 findings (Zone 1 host-only; sanitized and
                                 bounded to 2000 characters).
  CODEMENDER_VERIFY_REPLY_ID     In-progress reply ID emitted by `--preflight`.
  CM_TEAM_ID                     Optional; comes from the customer's workflow
                                 `env:`, not from `action.yml`. A team ID that
                                 is forwarded into the sandbox in place of the
                                 anonymous default `cm-runner`; an empty
                                 string `""` removes the identifier.
  CODEMENDER_MODEL,
  CODEMENDER_FIND_MODEL,
  CODEMENDER_FIX_MODEL,
  CODEMENDER_VERIFY_MODEL        Optional model inputs from `action.yml`
                                 (`model`, `find_model`, `fix_model`,
                                 `verify_model`). Override `CM_*MODEL` env vars.
  CM_MODEL, CM_FIND_MODEL,
  CM_FIX_MODEL, CM_VERIFY_MODEL  Optional operator model env vars; resolved per
                                 task mode and forwarded as `CM_MODEL`.
  GOOGLE_CLOUD_PROJECT           GCP project ID for Vertex AI / CodeMender API.
  GOOGLE_GHA_CREDS_PATH          Host path to WIF ADC JSON file (or
                                 GOOGLE_APPLICATION_CREDENTIALS).
  GCS_TRANSIT_BUCKET             GCS bucket for Cloud Run transit storage.
  CLOUD_RUN_JOB_NAME             Cloud Run Job name (default: codemender-runner).
  CLOUD_RUN_REGION               Cloud Run region (default: us-central1).
  GITHUB_WORKSPACE               Checked-out repository on the runner host.
  GITHUB_TOKEN                   Token used only here, to post PR comments.
  GITHUB_EVENT_NAME, GITHUB_EVENT_PATH, GITHUB_REPOSITORY,
  GITHUB_SERVER_URL, GITHUB_API_URL, GITHUB_RUN_ID, RUNNER_TEMP
                                 Standard GitHub Actions vars.
"""

import contextlib
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
from typing import Any, Callable, Mapping, Optional, Sequence
from urllib.parse import urlparse

from codemender.cm import Finding
from codemender.runner.commands.find_diff import (
    DEFAULT_DIFF_WORKERS,
    MAX_DIFF_WORKERS,
    MAX_TIMEOUT_SEC as MAX_FIND_DIFF_TIMEOUT_SECONDS,
    MIN_DIFF_WORKERS,
    MIN_TIMEOUT_SEC as MIN_FIND_DIFF_TIMEOUT_SECONDS,
)
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0001
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0001
from launcher import timeouts as _launcher_timeouts
from launcher import validators as _launcher_validators
from launcher.base import (
    DEFAULT_MAX_PARALLEL,
    Launcher,
    LauncherConfig,
    LauncherError,
    ModelConfig,
)
from launcher.cache import (
    ArtifactCache,
    ArtifactCacheError,
    ArtifactNotFoundError,
    LocalArtifactCache,
    build_gcs_cache_uri,
    open_artifact_cache,
    safe_git_run,
)
from launcher.local import (
    RUNTIME_GVISOR,
    LocalDockerLauncher,
)
from repohost.base import RepoHost
from repohost.formatting import (
    FINDING_TAG_RE,
    MAX_COMMENT_HEADER_LENGTH,
    VerifyReplyStatus,
    default_render_summary,
    default_render_verify_reply,
    verify_tag,
)
from repohost.github.client import is_bot_comment, resolve_github_server_url
from repohost.github.repo_host import GitHubRepoHost
from repohost.github.store import GitHubActionsArtifactStore
from repohost.models import RepoHostError
from repohost.store import ArtifactStore
from repohost.workflow import (
    DEFAULT_MAX_CONCURRENT_VERIFIES,
    DEFAULT_VERIFY_LOCK_TTL_SECONDS,
    FindStatus,
    TriggerEvent,
    Workflow,
    WorkflowConfig,
    create_cloudrun_launcher,
    export_scan_artifacts,
    report_and_export_model_usage,
    stop_on_signal,
    write_artifact_bytes,
)

logger = logging.getLogger("codemender-github-actions")

# Governing: docs/openspec/specs/tech/components/timeouts/spec.md#req-0002, docs/openspec/specs/tech/components/timeouts/spec.md#req-0003
# Outer per-fix container timeout (55m) and workflow ceiling (60m) derived from
# `launcher.timeouts` so `Layer 1 < Layer 2 < Layer 3` buffers stay in sync.
FIX_CONTAINER_TIMEOUT_SECONDS = _launcher_timeouts.FIX_CONTAINER_TIMEOUT_SECONDS
WORKFLOW_TIMEOUT_MINUTES = _launcher_timeouts.SANDBOX_JOB_TIMEOUT_SECONDS // 60
DEFAULT_MAX_PARALLEL_FIXES = DEFAULT_MAX_PARALLEL
MAX_CONCURRENT_VERIFIES = DEFAULT_MAX_CONCURRENT_VERIFIES
VERIFY_LOCK_TTL_SECONDS = DEFAULT_VERIFY_LOCK_TTL_SECONDS
ALLOWED_VERIFY_ASSOCIATIONS = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})
_PR_EVENTS = ("pull_request", "pull_request_review_comment")
_FIX_OFF_VALUES = ("false", "0", "no")
_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{40,64}\Z")
_SAFE_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]+\Z")
_UNSAFE_URL_CHARS = frozenset("()[]|<>@\"'\\ \t\n\r")


def _parse_diff_workers(env: Mapping[str, str]) -> int:
  """Parses and validates `CODEMENDER_DIFF_WORKERS` (1..16, default 8)."""
  raw = (env.get("CODEMENDER_DIFF_WORKERS") or "").strip()
  if not raw:
    return DEFAULT_DIFF_WORKERS
  try:
    workers = int(raw)
  except ValueError as e:
    raise ValueError(
        f"Invalid CODEMENDER_DIFF_WORKERS {raw!r}; expected an integer between"
        f" {MIN_DIFF_WORKERS} and {MAX_DIFF_WORKERS}."
    ) from e
  if not (MIN_DIFF_WORKERS <= workers <= MAX_DIFF_WORKERS):
    raise ValueError(
        f"Invalid CODEMENDER_DIFF_WORKERS {workers}; expected an integer"
        f" between {MIN_DIFF_WORKERS} and {MAX_DIFF_WORKERS}."
    )
  return workers


def _parse_find_diff_timeout_seconds(
    env: Mapping[str, str], *, warn_layer3: bool = False
) -> Optional[int]:
  """Parses and validates optional `CODEMENDER_FIND_DIFF_TIMEOUT_SECONDS`."""
  raw = (env.get("CODEMENDER_FIND_DIFF_TIMEOUT_SECONDS") or "").strip()
  if not raw:
    return None
  try:
    timeout_sec = int(raw)
  except ValueError as e:
    raise ValueError(
        f"Invalid CODEMENDER_FIND_DIFF_TIMEOUT_SECONDS {raw!r}; expected an"
        f" integer between {MIN_FIND_DIFF_TIMEOUT_SECONDS} and"
        f" {MAX_FIND_DIFF_TIMEOUT_SECONDS}."
    ) from e
  if not (
      MIN_FIND_DIFF_TIMEOUT_SECONDS
      <= timeout_sec
      <= MAX_FIND_DIFF_TIMEOUT_SECONDS
  ):
    raise ValueError(
        f"Invalid CODEMENDER_FIND_DIFF_TIMEOUT_SECONDS {timeout_sec}; expected"
        f" an integer between {MIN_FIND_DIFF_TIMEOUT_SECONDS} and"
        f" {MAX_FIND_DIFF_TIMEOUT_SECONDS}."
    )
  if warn_layer3:
    derived_container_timeout = (
        timeout_sec + _launcher_timeouts.CONTAINER_OVERHEAD_BUFFER_SEC
    )
    safe_layer2_ceiling = (
        _launcher_timeouts.SANDBOX_JOB_TIMEOUT_SECONDS
        - _launcher_timeouts.JOB_OVERHEAD_BUFFER_SEC
    )
    if derived_container_timeout > safe_layer2_ceiling:
      print(
          "::warning::CODEMENDER_FIND_DIFF_TIMEOUT_SECONDS="
          f"{timeout_sec}s yields a {derived_container_timeout}s container"
          " timeout, which approaches or exceeds the default"
          f" {_launcher_timeouts.SANDBOX_JOB_TIMEOUT_SECONDS}s"
          f" ({WORKFLOW_TIMEOUT_MINUTES}m) Layer 3 job/workflow/WIF ceiling."
          " Ensure Terraform runner_timeout (Cloud Run), workflow"
          " timeout-minutes, and GCP WIF credential lifetime are raised"
          " accordingly."
      )
  return timeout_sec


def _parse_pr_comment_header(
    env: Mapping[str, str], *, warn_truncation: bool = False
) -> Optional[str]:
  """Parses and validates optional `CODEMENDER_PR_COMMENT_HEADER`."""
  raw = env.get("CODEMENDER_PR_COMMENT_HEADER")
  if raw is None or not raw.strip():
    return None
  if "\x00" in raw:
    raise ValueError(
        "Invalid CODEMENDER_PR_COMMENT_HEADER: must not contain NUL bytes."
    )
  stripped = raw.strip()
  if warn_truncation and len(stripped) > MAX_COMMENT_HEADER_LENGTH:
    print(
        "::warning::CODEMENDER_PR_COMMENT_HEADER exceeds"
        f" {MAX_COMMENT_HEADER_LENGTH} characters and will be truncated."
    )
  return stripped


def _safe_int(value: Any) -> int:
  """Coerces a non-boolean integer-like value to int, or returns 0."""
  if isinstance(value, bool) or value is None:
    return 0
  try:
    return int(value)
  except (TypeError, ValueError):
    return 0


def _resolve_gcs_cache_uri(
    env: Mapping[str, str],
    event: Optional[Mapping[str, Any]],
    bucket: str,
) -> str:
  """Resolves the canonical 4-tier GCS ArtifactCache URI for a PR or branch."""
  full_repo = (env.get("GITHUB_REPOSITORY") or "").strip()
  if not full_repo and event:
    full_repo = str(
        (event.get("repository") or {}).get("full_name") or ""
    ).strip()
  owner, sep, repo_name = full_repo.partition("/")
  if not sep or not owner or not repo_name or "/" in repo_name:
    raise ValueError(
        f"Invalid GITHUB_REPOSITORY {full_repo!r}; expected '<owner>/<repo>'."
    )

  pr = event.get("pull_request") if isinstance(event, Mapping) else None
  pr_num = _safe_int(pr.get("number")) if isinstance(pr, Mapping) else 0
  comment = event.get("comment") if isinstance(event, Mapping) else None
  comment_sha = (
      str(comment.get("commit_id") or "").strip()
      if isinstance(comment, Mapping)
      else ""
  )
  head_obj = pr.get("head") if isinstance(pr, Mapping) else None
  head_sha = (
      comment_sha
      or (
          str(head_obj.get("sha") or "").strip()
          if isinstance(head_obj, Mapping)
          else ""
      )
      or (env.get("GITHUB_SHA") or "").strip()
  )
  if not head_sha:
    raise ValueError(
        "Missing head commit SHA required to build GCS ArtifactCache URI."
    )
  if pr_num > 0:
    return build_gcs_cache_uri(
        bucket, owner, repo_name, head_sha, pr_number=pr_num
    )
  branch = (
      str(head_obj.get("ref") or "").strip()
      if isinstance(head_obj, Mapping)
      else ""
  ) or (env.get("GITHUB_REF_NAME") or env.get("GITHUB_REF") or "").strip()
  if not branch:
    raise ValueError(
        "Missing pull request number or branch ref for GCS ArtifactCache URI."
    )
  return build_gcs_cache_uri(bucket, owner, repo_name, head_sha, branch=branch)


# ---------------------------------------------------------------------------
# Factories
# ---------------------------------------------------------------------------


# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0006
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0001
def create_launcher(
    env: Mapping[str, str],
    *,
    event: Optional[Mapping[str, Any]] = None,
    local_cache_dir: Optional[str] = None,
    creds_file: Optional[str] = None,
    max_parallel: Optional[int] = None,
) -> Launcher:
  """Launcher factory selecting between LocalDockerLauncher and CloudRunLauncher."""
  backend = (env.get("CODEMENDER_BACKEND") or "cloudrun").strip().lower()
  if backend == "cloud_run":
    backend = "cloudrun"

  resolved_parallel = (
      max_parallel if max_parallel is not None else max_parallel_fixes(env)
  )
  models = ModelConfig.from_env(env)
  launcher_config = LauncherConfig(max_parallel=resolved_parallel, models=models)
  log_level = (env.get("CODEMENDER_LOG_LEVEL") or "info").strip() or "info"
  project = (
      env.get("GOOGLE_CLOUD_PROJECT", "").strip()
      or env.get("CODEMENDER_GCP_PROJECT_ID", "").strip()
      or env.get("GCP_PROJECT_ID", "").strip()
  )
  # Governing: docs/openspec/specs/tech/components/runner-attribution/spec.md#req-0002
  # Tri-state: None when `CM_TEAM_ID` is absent (the sandbox applies the
  # `cm-runner` default), "" when the customer removed the identifier, or the
  # customer's own team ID.
  team_id = env.get("CM_TEAM_ID")

  if backend == "cloudrun":
    if not project:
      raise ValueError(
          "Missing required environment variable GOOGLE_CLOUD_PROJECT."
      )
    bucket = (
        env.get("GCS_TRANSIT_BUCKET", "").strip()
        or env.get("CODEMENDER_GCS_TRANSIT_BUCKET", "").strip()
        or f"codemender-reports-{project}"
    )
    cache_uri = _resolve_gcs_cache_uri(env, event, bucket)
    cache = open_artifact_cache(cache_uri, project=project)
    return create_cloudrun_launcher(
        project=project,
        bucket=bucket,
        job_name=(
            env.get("CLOUD_RUN_JOB_NAME", "").strip()
            or env.get("CODEMENDER_CLOUD_RUN_JOB_NAME", "").strip()
            or "codemender-runner"
        ),
        region=(
            env.get("CLOUD_RUN_REGION", "").strip()
            or env.get("CODEMENDER_GCP_REGION", "").strip()
            or "us-central1"
        ),
        cache=cache,
        log_level=log_level,
        max_parallel=resolved_parallel,
        team_id=team_id,
        models=models,
    )

  if backend == "local":
    image = (env.get("CODEMENDER_RUNNER_IMAGE") or "").strip()
    if not image:
      raise ValueError(
          "Missing required environment variable CODEMENDER_RUNNER_IMAGE."
      )
    if not project:
      raise ValueError(
          "Missing required environment variable GOOGLE_CLOUD_PROJECT."
      )
    resolved_creds = (
        creds_file
        or env.get("GOOGLE_GHA_CREDS_PATH")
        or env.get("GOOGLE_APPLICATION_CREDENTIALS")
        or ""
    ).strip()
    if not resolved_creds:
      raise ValueError(
          "Missing GCP credentials file"
          " (GOOGLE_GHA_CREDS_PATH or GOOGLE_APPLICATION_CREDENTIALS)."
      )
    if not local_cache_dir:
      raise ValueError("local_cache_dir is required for local backend.")
    return LocalDockerLauncher(
        image=image,
        log_level=log_level,
        runtime=env.get("CODEMENDER_CONTAINER_RUNTIME") or RUNTIME_GVISOR,
        gcp_credentials_file=resolved_creds,
        gcp_project=project,
        cache=LocalArtifactCache(local_cache_dir),
        config=launcher_config,
        team_id=team_id,
    )

  raise ValueError(f"Unsupported CODEMENDER_BACKEND: {backend!r}.")


def create_repo_host(
    env: Mapping[str, str],
    event: Optional[Mapping[str, Any]] = None,
) -> GitHubRepoHost:
  """Creates a GitHubRepoHost instance from environment and event."""
  return GitHubRepoHost(env=env, event=event)


def create_artifact_store(
    env: Mapping[str, str],
    event: Optional[Mapping[str, Any]] = None,
    *,
    repo: Optional[str] = None,
    pr_number: Optional[int] = None,
) -> ArtifactStore:
  """Creates an ArtifactStore instance from environment and event."""
  resolved_repo = repo or env.get("GITHUB_REPOSITORY", "")
  if not resolved_repo and event:
    resolved_repo = str(event.get("repository", {}).get("full_name") or "")

  resolved_pr = pr_number
  if resolved_pr is None and event:
    pr_data = event.get("pull_request")
    if isinstance(pr_data, dict) and pr_data.get("number"):
      try:
        resolved_pr = int(pr_data["number"])
      except (ValueError, TypeError):
        pass
    if not resolved_pr and event.get("issue", {}).get("number"):
      try:
        resolved_pr = int(event["issue"]["number"])
      except (ValueError, TypeError):
        pass

  token = env.get("GITHUB_TOKEN", "")
  return GitHubActionsArtifactStore(
      repo=resolved_repo,
      pr_number=resolved_pr,
      token=token,
      env=env,
  )


# ---------------------------------------------------------------------------
# Entry points (`main` -> `run_preflight` / `run_pr` / `run_verify`)
# ---------------------------------------------------------------------------


# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0005
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0006
def main(
    env: Mapping[str, str] = os.environ,
    argv: Optional[Sequence[str]] = None,
    host: Optional[RepoHost] = None,
    store: Optional[ArtifactStore] = None,
    launcher: Optional[Launcher] = None,
) -> int:
  """CLI entry point invoked by `action.yml`."""
  logging.basicConfig(
      level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stderr
  )
  args = sys.argv[1:] if argv is None else list(argv)
  if "--preflight" in args or env.get("CODEMENDER_PREFLIGHT") == "1":
    return run_preflight(env, host=host)

  creds_path = (
      env.get("GOOGLE_GHA_CREDS_PATH")
      or env.get("GOOGLE_APPLICATION_CREDENTIALS")
      or ""
  ).strip()
  # google-github-actions/auth@v2 writes external-account ADC JSON as 0600
  # owned by the host runner UID; widen to 0644 (never following symlinks) so
  # bind-mounted local Docker containers can read it under gVisor.
  if creds_path and os.path.isfile(creds_path) and not os.path.islink(
      creds_path
  ):
    try:
      os.chmod(creds_path, 0o644)
    except OSError:
      pass

  event_name = (env.get("GITHUB_EVENT_NAME") or "").strip()
  if event_name not in _PR_EVENTS:
    print(
        f"::notice::CodeMender: event {event_name!r} is not handled yet;"
        " skipping."
    )
    return 0

  for required in ("GITHUB_EVENT_PATH", "GITHUB_REPOSITORY", "GITHUB_TOKEN"):
    if not (env.get(required) or "").strip():
      print(f"::error::Missing required environment variable {required}.")
      return 1

  backend = (env.get("CODEMENDER_BACKEND") or "cloudrun").strip().lower()
  if backend == "cloud_run":
    backend = "cloudrun"
  if backend not in ("local", "cloudrun"):
    print(f"::error::Unsupported CODEMENDER_BACKEND: {backend!r}.")
    return 1

  src_workspace = (env.get("GITHUB_WORKSPACE") or "").strip()
  if not src_workspace or not os.path.isdir(src_workspace):
    print(
        f"::error::GITHUB_WORKSPACE {src_workspace!r} does not exist or is not"
        " a directory."
    )
    return 1

  try:
    _parse_diff_workers(env)
    _parse_find_diff_timeout_seconds(env)
    _parse_pr_comment_header(env)
  except ValueError as e:
    print(f"::error::{e}")
    return 1

  try:
    with open(env["GITHUB_EVENT_PATH"], encoding="utf-8") as f:
      event = json.load(f)
    if not isinstance(event, dict):
      raise ValueError("GitHub event payload must be a JSON object.")
  except (OSError, ValueError) as e:
    print(f"::error::Failed to load GITHUB_EVENT_PATH: {e}")
    return 1

  if host is None:
    host = create_repo_host(env, event=event)
  if store is None:
    store = create_artifact_store(env, event=event)

  resolved_parallel = max_parallel_fixes(env)
  out_dir = (env.get("CODEMENDER_OUT_DIR") or "").strip() or None
  ephemeral_cache_dir: Optional[str] = None
  try:
    resolved_launcher = launcher
    if resolved_launcher is None:
      if backend == "local":
        ephemeral_cache_dir = tempfile.mkdtemp(
            prefix="codemender-cache-",
            dir=(env.get("RUNNER_TEMP") or "").strip() or None,
        )
      try:
        resolved_launcher = create_launcher(
            env,
            event=event,
            local_cache_dir=ephemeral_cache_dir,
            creds_file=creds_path or None,
            max_parallel=resolved_parallel,
        )
      except (ArtifactCacheError, ImportError, ValueError) as e:
        print(f"::error::{e}")
        return 1
      if backend == "local" and hasattr(resolved_launcher, "runtime"):
        print(
            "::notice::cm-runner container runtime:"
            f" {resolved_launcher.runtime}"
        )

    if event_name == "pull_request_review_comment":
      return run_verify(
          event,
          env,
          resolved_launcher,
          out_dir=out_dir,
          host=host,
          store=store,
      )
    return run_pr(
        event,
        env,
        resolved_launcher,
        out_dir=out_dir,
        host=host,
        store=store,
        max_parallel=resolved_parallel,
    )
  finally:
    if ephemeral_cache_dir:
      shutil.rmtree(ephemeral_cache_dir, ignore_errors=True)


# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0002
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0003
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0005
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0006
def run_pr(
    event: Mapping[str, Any],
    env: Mapping[str, str],
    launcher: Launcher,
    *,
    host: RepoHost,
    store: Optional[ArtifactStore] = None,
    out_dir: Optional[str] = None,
    max_parallel: Optional[int] = None,
) -> int:
  """Runs `find-diff` on a `pull_request` event and orchestrates fixes."""
  workspace = (env.get("GITHUB_WORKSPACE") or "").strip()
  if not workspace or not os.path.isdir(workspace):
    print(
        f"::error::GITHUB_WORKSPACE {workspace!r} does not exist or is not"
        " a directory."
    )
    return 1

  try:
    diff_workers = _parse_diff_workers(env)
    find_diff_timeout_seconds = _parse_find_diff_timeout_seconds(
        env, warn_layer3=True
    )
    pr_comment_header = _parse_pr_comment_header(env, warn_truncation=True)
  except ValueError as e:
    print(f"::error::{e}")
    return 1

  fork = is_fork_pr(event)
  if fork:
    print("::notice::Fork PR: running with the repository's fork-PR settings.")

  resolved_parallel = (
      max_parallel if max_parallel is not None else max_parallel_fixes(env)
  )
  workflow = Workflow(
      host=host,
      launcher=launcher,
      config=WorkflowConfig(
          workspace_dir=Path(workspace),
          fix_enabled=fix_enabled(env),
          fail_on_findings=fail_on_findings_enabled(env),
          max_parallel=resolved_parallel,
          diff_workers=diff_workers,
          find_diff_timeout_seconds=find_diff_timeout_seconds,
      ),
      artifact_store=store,
      render_summary=_build_summary_renderer(
          env, comment_header=pr_comment_header
      ),
      render_verify_reply=_build_verify_reply_renderer(env),
  )
  resolved_out = out_dir or (env.get("CODEMENDER_OUT_DIR") or "").strip() or None

  try:
    with _stop_on_signal(launcher):
      outcome = workflow.run_find()
  except KeyboardInterrupt:
    workflow.cancel()
    print("::warning::CodeMender scan was cancelled or timed out.")
    return 1
  except RepoHostError as e:
    print(f"::error::GitHub API error during CodeMender scan: {e}")
    if fork:
      print(
          "::error::This is a fork PR. Ask a repository or organization admin"
          " to enable 'Send write tokens to workflows from pull requests'"
          " (Settings > Actions > General > Fork pull request workflows)."
      )
    return 1
  finally:
    _export_scan_artifacts(getattr(launcher, "cache", None), resolved_out)
    report_and_export_model_usage(
        launcher,
        resolved_out,
        host=host,
        emit_github_annotations=True,
    )

  if outcome.status == FindStatus.ERROR:
    err_detail = outcome.error or "unknown error"
    print(f"::error::CodeMender scan failed: {err_detail}")
    return 1
  return 0


# ---------------------------------------------------------------------------
# On-demand PR verification (`run_preflight` + `run_verify`)
# ---------------------------------------------------------------------------


class _PreflightNoopLauncher(Launcher):
  """Fail-closed Launcher preventing container dispatch during preflight."""

  def __init__(self) -> None:
    super().__init__(cache=None)

  def _dispatch_worker(
      self,
      task_id: str,
      timeout_seconds: Optional[int] = None,
      *,
      model: Optional[str] = None,
  ) -> int:
    del task_id, timeout_seconds, model
    raise LauncherError("Launcher dispatch is not permitted during preflight.")


def _parse_trigger_event(
    event_name: str,
    event: Mapping[str, Any],
) -> TriggerEvent:
  """Parses a GitHub Actions webhook payload into a `TriggerEvent`."""
  pr = event.get("pull_request")
  pr_map = pr if isinstance(pr, Mapping) else {}
  comment = event.get("comment")
  comment_map = comment if isinstance(comment, Mapping) else {}

  pr_number = _safe_int(pr_map.get("number"))
  comment_id = _safe_int(comment_map.get("id"))
  parent_id = _safe_int(comment_map.get("in_reply_to_id"))

  user = comment_map.get("user")
  raw_login = (
      str(user.get("login") or "").strip() if isinstance(user, Mapping) else ""
  )
  if is_bot_comment(comment_map):
    lower_login = raw_login.lower()
    if lower_login.endswith("[bot]") or lower_login.startswith("bot-"):
      actor: Optional[str] = raw_login
    else:
      actor = f"{raw_login}[bot]" if raw_login else "bot[bot]"
  else:
    actor = raw_login or None

  assoc = str(comment_map.get("author_association") or "").strip().upper()
  body = str(comment_map.get("body") or "") if "body" in comment_map else None

  return TriggerEvent(
      event_type=event_name,
      change_id=str(pr_number) if pr_number > 0 else "",
      comment_id=str(comment_id) if comment_id > 0 else None,
      finding_id=None,
      actor=actor,
      actor_association=assoc or None,
      is_fork=is_fork_pr(event),
      comment_body=body,
      parent_is_trusted_bot=None,
      parent_comment_id=str(parent_id) if parent_id > 0 else None,
  )


def _resolve_parent_finding_id(
    host: RepoHost, parent_comment_id: str
) -> Optional[str]:
  """Looks up the trusted bot parent comment's `finding_id` via `RepoHost`."""
  for comment in host.list_existing_comments():
    if comment.comment_id != parent_comment_id:
      continue
    if not comment.is_bot_comment or comment.kind in ("summary", "reply"):
      return None
    if comment.finding_id:
      return comment.finding_id
    if comment.body:
      match = FINDING_TAG_RE.search(comment.body)
      if match:
        return match.group(1)
    return None
  return None


def _verify_pr_base_commit(env: Mapping[str, str]) -> bool:
  """Verifies that the PR base commit is present in the local git clone.

  Attempts a shallow fetch of the base commit if absent. Emits an error notice
  and returns False if the base commit cannot be found or fetched.
  """
  base_sha = env.get("BASE_SHA", "").strip()
  if not base_sha:
    event_path = env.get("GITHUB_EVENT_PATH", "")
    if event_path and os.path.isfile(event_path):
      try:
        with open(event_path, encoding="utf-8") as f:
          event = json.load(f)
          base_sha = str(
              ((event.get("pull_request") or {}).get("base") or {}).get("sha")
              or ""
          ).strip()
      except Exception:  # pylint: disable=broad-exception-caught
        pass

  if not base_sha:
    return True

  if not _HEX_SHA_RE.match(base_sha):
    print(
        f"::error::Invalid base commit SHA {base_sha!r}; expected a 40-64"
        " character hexadecimal commit hash."
    )
    return False

  cwd_arg = (env.get("GITHUB_WORKSPACE") or "").strip() or os.getcwd()

  try:
    cat_res = safe_git_run(
        ["cat-file", "-e", f"{base_sha}^{{commit}}"],
        cwd=cwd_arg,
        check=False,
    )
    if cat_res.returncode == 0:
      return True
  except OSError:
    return True

  print(
      f"Base commit {base_sha} not in shallow clone; attempting git fetch...",
      file=sys.stderr,
  )
  try:
    fetch_res = safe_git_run(
        ["fetch", "--no-tags", "--depth=1", "origin", base_sha],
        cwd=cwd_arg,
        check=False,
    )
    if fetch_res.returncode == 0:
      return True
  except OSError:
    pass

  print(
      f"::error::Base commit {base_sha} is not present in the local checkout."
      " Set 'fetch-depth: 0' on actions/checkout."
  )
  return False


# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0007
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0008
def run_preflight(
    env: Mapping[str, str],
    host: Optional[RepoHost] = None,
) -> int:
  """Fast pre-flight gate executed before WIF auth, gVisor, and Docker pull."""
  event_name = (env.get("GITHUB_EVENT_NAME") or "").strip()
  if event_name == "pull_request":
    resolved_host = host if host is not None else create_repo_host(env)
    try:
      _parse_diff_workers(env)
      ModelConfig.from_env(env)
      _parse_find_diff_timeout_seconds(env)
      _parse_pr_comment_header(env)
    except ValueError as e:
      print(f"::error::{e}")
      resolved_host.emit_ci_outputs({"should_run": "false"})
      return 1
    if not _verify_pr_base_commit(env):
      resolved_host.emit_ci_outputs({"should_run": "false"})
      return 1
    resolved_host.emit_ci_outputs({"should_run": "true"})
    return 0
  if event_name != "pull_request_review_comment":
    resolved_host = host if host is not None else create_repo_host(env)
    resolved_host.emit_ci_outputs({"should_run": "false"})
    return 0

  event_path = env.get("GITHUB_EVENT_PATH", "")
  repo = env.get("GITHUB_REPOSITORY", "")
  token = env.get("GITHUB_TOKEN", "")
  if not (event_path and os.path.isfile(event_path) and repo and token):
    resolved_host = host if host is not None else create_repo_host(env)
    resolved_host.emit_ci_outputs({"should_run": "false"})
    return 0

  try:
    with open(event_path, encoding="utf-8") as f:
      event = json.load(f)
    if not isinstance(event, dict):
      raise ValueError("GitHub event payload must be a JSON object.")
  except (OSError, ValueError) as e:
    logger.warning("Could not load GitHub event JSON in preflight: %s", e)
    resolved_host = host if host is not None else create_repo_host(env)
    resolved_host.emit_ci_outputs({"should_run": "false"})
    return 0

  resolved_host = (
      host if host is not None else create_repo_host(env, event=event)
  )
  comment = event.get("comment")
  comment_map = comment if isinstance(comment, Mapping) else {}
  pr = event.get("pull_request")
  pr_map = pr if isinstance(pr, Mapping) else {}

  action = event.get("action")
  pr_number = _safe_int(pr_map.get("number"))
  comment_id = _safe_int(comment_map.get("id"))
  parent_id = _safe_int(comment_map.get("in_reply_to_id"))
  assoc = str(comment_map.get("author_association") or "").strip().upper()

  if (
      action != "created"
      or pr_number <= 0
      or comment_id <= 0
      or parent_id <= 0
      or is_fork_pr(event)
      or is_bot_comment(comment_map)
      or assoc not in ALLOWED_VERIFY_ASSOCIATIONS
  ):
    print(
        f"::notice::Pre-flight skip: action={action!r}, assoc={assoc!r},"
        f" pr_number={pr_number}, parent_id={parent_id}."
    )
    resolved_host.emit_ci_outputs({"should_run": "false"})
    return 0

  try:
    ModelConfig.from_env(env)
  except ValueError as e:
    print(f"::error::{e}")
    resolved_host.emit_ci_outputs({"should_run": "false"})
    return 1

  trigger = _parse_trigger_event(event_name, event)
  workflow = Workflow(
      host=resolved_host,
      launcher=_PreflightNoopLauncher(),
      config=WorkflowConfig(workspace_dir=Path(env.get("GITHUB_WORKSPACE") or ".")),
      render_summary=_build_summary_renderer(env),
      render_verify_reply=_build_verify_reply_renderer(env),
  )
  outcome = workflow.run_preflight(trigger)
  if not outcome.should_run:
    print(f"::notice::Pre-flight skip: {outcome.reason}")
  return 0


# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0006
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0010
def run_verify(
    event: Mapping[str, Any],
    env: Mapping[str, str],
    launcher: Launcher,
    *,
    host: RepoHost,
    store: Optional[ArtifactStore] = None,
    out_dir: Optional[str] = None,
) -> int:
  """Runs on-demand finding verification via `Workflow.run_verify()`."""
  pr = event.get("pull_request")
  pr_map = pr if isinstance(pr, Mapping) else {}
  comment = event.get("comment")
  comment_map = comment if isinstance(comment, Mapping) else {}
  pr_number = _safe_int(pr_map.get("number"))
  parent_id = _safe_int(comment_map.get("in_reply_to_id"))
  if pr_number <= 0 or parent_id <= 0:
    print(
        "::error::Event payload is missing pull_request.number or"
        " comment.in_reply_to_id."
    )
    return 1

  workspace = (env.get("GITHUB_WORKSPACE") or "").strip()
  if not workspace or not os.path.isdir(workspace):
    print(
        f"::error::GITHUB_WORKSPACE {workspace!r} does not exist or is not"
        " a directory."
    )
    return 1

  try:
    finding_id = _resolve_parent_finding_id(host, str(parent_id))
  except RepoHostError as e:
    print(
        f"::error::GitHub API error inspecting parent comment {parent_id}: {e}"
    )
    return 1

  if not finding_id:
    print("::error::Parent comment is not a CodeMender fix comment.")
    return 1

  resolved_store = (
      store if store is not None else create_artifact_store(env, event=event)
  )
  verify_reply_id = (
      (env.get("CODEMENDER_VERIFY_REPLY_ID") or "").strip() or None
  )
  verify_reply_renderer = _build_verify_reply_renderer(env)
  workflow = Workflow(
      host=host,
      launcher=launcher,
      config=WorkflowConfig(workspace_dir=Path(workspace)),
      artifact_store=resolved_store,
      render_summary=_build_summary_renderer(env),
      render_verify_reply=verify_reply_renderer,
  )
  resolved_out = out_dir or (env.get("CODEMENDER_OUT_DIR") or "").strip() or None

  try:
    with _stop_on_signal(launcher):
      outcome = workflow.run_verify(
          comment_id=str(parent_id),
          finding_id=finding_id,
          verify_reply_id=verify_reply_id,
      )
  except KeyboardInterrupt:
    launcher.stop()
    print("::warning::CodeMender verification was cancelled or timed out.")
    cancel_body = (
        f"{verify_tag('failed', finding_id)}\n"
        + verify_reply_renderer(finding_id, VerifyReplyStatus.CANCELLED)
    )
    reply_posted = True
    try:
      host.reply_to_comment(str(parent_id), cancel_body)
    except RepoHostError as e:
      reply_posted = False
      logger.warning(
          "Could not post verify cancellation reply on comment %s for %s: %s",
          parent_id,
          finding_id,
          e,
      )
    try:
      host.emit_ci_outputs({"dismissed": "false"})
    except RepoHostError:
      pass
    return 0 if reply_posted else 1
  except RepoHostError as e:
    print(f"::error::GitHub API error during CodeMender verification: {e}")
    return 1
  finally:
    _export_verify_artifacts(
        getattr(launcher, "cache", None), finding_id, resolved_out
    )
    report_and_export_model_usage(
        launcher,
        resolved_out,
        host=host,
        emit_github_annotations=True,
    )

  if not outcome.ok:
    err_detail = outcome.error or f"status={outcome.status}"
    if outcome.reply_posted:
      print(f"::warning::CodeMender verification failed: {err_detail}")
      return 0
    print(f"::error::CodeMender verification failed: {err_detail}")
    return 1
  return 0


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0006
def _stop_on_signal(
    launcher: Optional[Launcher] = None,
) -> contextlib.AbstractContextManager[None]:
  """Delegates signal trapping to `stop_on_signal`."""
  del launcher
  return stop_on_signal()


_stop_fixes_on_signal = _stop_on_signal


def is_fork_pr(event: Mapping[str, Any]) -> bool:
  pr = event.get("pull_request")
  if not isinstance(pr, Mapping):
    return False
  head_repo = ((pr.get("head") or {}).get("repo") or {}).get("full_name")
  base_repo = ((pr.get("base") or {}).get("repo") or {}).get("full_name")
  return bool(base_repo) and head_repo != base_repo


def fix_enabled(env: Mapping[str, str]) -> bool:
  return env.get("CODEMENDER_FIX", "").strip().lower() not in _FIX_OFF_VALUES


def fail_on_findings_enabled(env: Mapping[str, str]) -> bool:
  return (
      env.get("CODEMENDER_FAIL_ON_FINDINGS", "").strip().lower()
      not in _FIX_OFF_VALUES
  )


def max_parallel_fixes(env: Mapping[str, str]) -> int:
  raw = env.get("CODEMENDER_MAX_PARALLEL_FIXES", "").strip()
  if not raw:
    return DEFAULT_MAX_PARALLEL_FIXES
  try:
    value = int(raw)
  except ValueError:
    value = 0
  if value < 1:
    print(
        f"::warning::Invalid max_parallel_fixes {raw!r}; using default"
        f" {DEFAULT_MAX_PARALLEL_FIXES}."
    )
    return DEFAULT_MAX_PARALLEL_FIXES
  return value


def _run_url(env: Mapping[str, str]) -> str:
  """Builds a validated GitHub Actions workflow run URL, or empty string."""
  try:
    server = resolve_github_server_url(env)
  except ValueError:
    return ""
  repo = (env.get("GITHUB_REPOSITORY") or "").strip()
  run_id = (env.get("GITHUB_RUN_ID") or "").strip()
  if not (server and repo and run_id):
    return ""
  if any(ch in _UNSAFE_URL_CHARS or ord(ch) < 0x20 for ch in server):
    return ""
  parsed = urlparse(server)
  if (
      parsed.scheme not in ("http", "https")
      or not parsed.netloc
      or parsed.username
      or parsed.password
      or parsed.params
      or parsed.query
      or parsed.fragment
  ):
    return ""
  owner, sep, repo_name = repo.partition("/")
  if (
      not sep
      or "/" in repo_name
      or _launcher_validators.single_segment_error(owner) is not None
      or _launcher_validators.single_segment_error(repo_name) is not None
  ):
    return ""
  if not _SAFE_RUN_ID_RE.match(run_id):
    return ""
  return f"{server}/{owner}/{repo_name}/actions/runs/{run_id}"


# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0007
def _build_summary_renderer(
    env: Mapping[str, str],
    *,
    comment_header: Optional[str] = None,
) -> Callable[..., str]:
  """Returns a summary renderer with optional header and Actions logs link."""
  run_url = _run_url(env)
  resolved_header = (
      comment_header
      if comment_header is not None
      else _parse_pr_comment_header(env)
  )

  def _render(
      findings: Sequence[Finding],
      cell_statuses: Optional[Mapping[str, str]] = None,
      error: Optional[str] = None,
  ) -> str:
    body = default_render_summary(
        findings,
        cell_statuses=cell_statuses,
        error=error,
        comment_header=resolved_header,
    )
    if run_url:
      return f"{body.rstrip()}\n\n[Workflow run logs]({run_url})\n"
    return body

  return _render


# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0007
def _build_verify_reply_renderer(env: Mapping[str, str]) -> Callable[..., str]:
  """Returns a verify reply renderer appending a validated Actions logs link."""
  run_url = _run_url(env)

  def _render(
      finding_id: str,
      status: VerifyReplyStatus,
      reason: Optional[str] = None,
  ) -> str:
    body = default_render_verify_reply(finding_id, status, reason=reason)
    if run_url:
      return f"{body}\n\n[Workflow run logs]({run_url})"
    return body

  return _render


_write_artifact_bytes = write_artifact_bytes


# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0009
def _export_scan_artifacts(
    cache: Optional[ArtifactCache], out_dir: Optional[str]
) -> None:
  """Exports `report.sarif`, `report.md`, `findings/*.sarif`, `fixes/*.diff`."""
  if cache is None or not out_dir or not str(out_dir).strip():
    return
  out_root = Path(out_dir).expanduser()
  if out_root.is_symlink():
    logger.warning("Refusing symlinked artifact dir: %s", out_root)
    return
  try:
    out_root.mkdir(parents=True, exist_ok=True)
  except OSError as e:
    print(f"::warning::Could not create artifact output directory: {e}")
    return
  export_scan_artifacts(cache, out_root)


def _verify_cache_id(finding_id: str) -> str:
  """Computes the cache-safe verify task ID matching `Workflow.run_verify()`."""
  if _launcher_validators.finding_id_error(finding_id) is None:
    return finding_id
  digest = hashlib.sha256(finding_id.encode("utf-8")).hexdigest()[:16]
  return f"verify_{digest}"


# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0009
def _export_verify_artifacts(
    cache: Optional[ArtifactCache],
    finding_id: str,
    out_dir: Optional[str],
) -> None:
  """Exports `verified/finding-<cache_id>.sarif` from `ArtifactCache`."""
  if cache is None or not out_dir or not finding_id:
    return
  cache_id = _verify_cache_id(finding_id)
  task_id = f"verify-{cache_id}"
  sarif_key = ""
  try:
    receipt = cache.get_receipt(task_id)
    if receipt.artifacts and isinstance(receipt.artifacts, Mapping):
      sarif_key = str(receipt.artifacts.get("sarif") or "")
  except (ArtifactNotFoundError, ArtifactCacheError, ValueError):
    pass
  if not sarif_key:
    sarif_key = f"tasks/{task_id}/output/{cache_id}.sarif"

  try:
    verified_bytes = cache.get_bytes(sarif_key)
  except ArtifactNotFoundError:
    return
  except ArtifactCacheError as e:
    logger.warning("Could not read verified SARIF for %s: %s", finding_id, e)
    return

  if not verified_bytes:
    return
  out_root = Path(out_dir).expanduser()
  try:
    out_root.mkdir(parents=True, exist_ok=True)
    _write_artifact_bytes(
        out_root, f"verified/finding-{cache_id}.sarif", verified_bytes
    )
  except (OSError, ValueError) as e:
    logger.warning("Could not export verified SARIF for %s: %s", finding_id, e)


if __name__ == "__main__":
  sys.exit(main())
