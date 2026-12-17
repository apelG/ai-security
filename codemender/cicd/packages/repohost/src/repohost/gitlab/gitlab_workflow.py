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

# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0003
# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0007
# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0008
# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0009
"""Cloud Run `find` and `verify` workflow orchestration for `cm-gitlab`."""

import logging
from pathlib import Path

from launcher import base as launcher_base
from launcher import cache as launcher_cache
from repohost import base as repohost_base
from repohost import models
from repohost import workflow
from repohost.gitlab import runner

logger = logging.getLogger(__name__)


def _evaluate_find_exit_code(
    config: runner.GitLabRunnerConfig,
    outcome: workflow.WorkflowFindOutcome,
) -> int:
  """Logs clear failure or findings-gate diagnostics and returns `0` or `1`."""
  if not outcome.ok:
    error_message = (outcome.error or "unknown error").rstrip(".")
    logger.error(
        "CodeMender scan failed: %s. Check the CI job log for worker details.",
        error_message,
    )
    return 1
  if (
      config.fail_on_findings
      and outcome.status == workflow.FindStatus.ACTIONABLE
  ):
    finding_count = len(outcome.findings) or len(outcome.finding_ids)
    logger.error(
        "CodeMender detected %d actionable security finding(s)"
        " (CODEMENDER_FAIL_ON_FINDINGS=true); remediate the finding(s) or set"
        " CODEMENDER_FAIL_ON_FINDINGS=false to report without failing the"
        " pipeline.",
        finding_count,
    )
    return 1
  return 0


def _build_find_workflow(
    config: runner.GitLabRunnerConfig,
    *,
    host: repohost_base.RepoHost,
    launcher: launcher_base.Launcher,
    workspace_dir: Path,
) -> workflow.Workflow:
  """Constructs `Workflow` configured for GitLab's MR scan and fix policy."""
  workflow_config = workflow.WorkflowConfig(
      workspace_dir,
      fix_enabled=config.fix_enabled,
      # GitLab gates merge requests via job exit code, never commit status.
      fail_on_findings=False,
      max_parallel=config.max_workers,
      best_effort_summary=True,
  )
  return workflow.Workflow(host, launcher, workflow_config)


def run_find(
    config: runner.GitLabRunnerConfig,
    *,
    host: repohost_base.RepoHost,
    launcher: launcher_base.Launcher,
    scan_cache: launcher_cache.ArtifactCache,
    workspace_dir: Path,
) -> int:
  """Runs an MR scan (and optional fixes) and exports job artifacts.

  Args:
    config: Validated `GitLabRunnerConfig` for gating, fixes, and workers.
    host: Repository host adapter for MR context, summary notes, and fixes.
    launcher: Cloud Run launcher executing the differential scan and fixes.
    scan_cache: Deterministic MR + commit transit cache for worker outputs.
    workspace_dir: Local repository checkout where job artifacts are exported.

  Returns:
    `0` when clean or `CODEMENDER_FAIL_ON_FINDINGS=false`; `1` on scan
    failure, cancellation, or actionable findings when gating is enabled.

  Raises:
    models.RepoHostError: If resolving merge request context fails before find.
  """
  scan_workflow = _build_find_workflow(
      config,
      host=host,
      launcher=launcher,
      workspace_dir=workspace_dir,
  )
  try:
    outcome = scan_workflow.run_find()
  except KeyboardInterrupt:
    logger.error("CodeMender scan was cancelled by signal before completion.")
    scan_workflow.cancel()
    return 1
  finally:
    # Resolve top-level workspace symlinks (such as /var -> /private/var) so the
    # symlink guard only rejects symlinks inside the checked-out repository.
    resolved_workspace = workspace_dir.resolve()
    workflow.export_scan_artifacts(scan_cache, resolved_workspace)
    workflow.report_and_export_model_usage(
        launcher,
        resolved_workspace,
        host=host,
        emit_github_annotations=False,
    )

  return _evaluate_find_exit_code(config, outcome)


def run_verify(config: runner.GitLabRunnerConfig) -> int:
  """Raises an actionable error because `cm-gitlab verify` is unavailable."""
  del config
  raise models.RepoHostError(
      "cm-gitlab 'verify' is not available in this release. Run 'cm-gitlab"
      " find' to scan merge requests and review findings in report.sarif or"
      " the merge request summary note."
  )
