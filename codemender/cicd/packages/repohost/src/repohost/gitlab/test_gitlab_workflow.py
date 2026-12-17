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

# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0002
# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0003
# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0006
# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0007
# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0008
# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0009
"""Behavioral tests for cm-gitlab workflow orchestration and Cloud Run CLI."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
import json
import os
from pathlib import Path
import signal
import tempfile
import types
from typing import Any
import unittest
from unittest import mock

from launcher import base as launcher_base
from launcher import cache as launcher_cache
from launcher.cloudrun import client as cloudrun_client
from repohost import formatting
from repohost import models
from repohost import test_workflow_helpers as helpers
from repohost import testing as repohost_testing
from repohost import workflow
from repohost.gitlab import gitlab_workflow
from repohost.gitlab import repo_host as gitlab_repo_host
from repohost.gitlab import runner
from repohost.gitlab import test_gitlab_helpers as gitlab_helpers
import requests

_FINDING_SARIF = helpers.single_finding_sarif(
    "fp0011223344", "app.py", rule_id="CWE-95"
)


def _make_config(**env_overrides: str) -> runner.GitLabRunnerConfig:
  """Creates a validated `GitLabRunnerConfig` from baseline CI variables."""
  return runner.GitLabRunnerConfig.from_env(
      gitlab_helpers.valid_env(**env_overrides)
  )


def _make_host(
    *,
    base_sha: str = helpers.VALID_BASE_SHA,
    head_sha: str = helpers.VALID_HEAD_SHA,
) -> repohost_testing.InMemoryRepoHost:
  """Builds an in-memory RepoHost with valid non-fork GitLab MR context."""
  return repohost_testing.InMemoryRepoHost(
      change_context=models.ChangeContext(
          repo_id="group/project",
          change_id="19",
          base_sha=base_sha,
          head_sha=head_sha,
          base_ref="main",
          head_ref="feat/mr",
          is_fork=False,
      )
  )


def _make_json_response(
    payload: Any, *, status_code: int = 200
) -> requests.Response:
  """Builds a real `requests.Response` containing JSON bytes."""
  response = requests.Response()
  response.status_code = status_code
  response._content = json.dumps(payload).encode("utf-8")
  return response


def _stage_worker_outputs(
    cache: launcher_cache.ArtifactCache,
    *,
    sarif_payload: dict[str, Any] | None = None,
    sarif_bytes: bytes | None = None,
    report_markdown: bytes = b"# Raw Report\n",
    write_sarif: bool = True,
    fail_receipt: bool = False,
) -> int:
  """Stages worker output artifacts and receipt into `cache`, returning exit."""
  cache.put_bytes("tasks/find/output/report.md", report_markdown)
  if write_sarif:
    raw_sarif = (
        sarif_bytes
        if sarif_bytes is not None
        else json.dumps(
            sarif_payload if sarif_payload is not None else helpers.SARIF_CLEAN
        ).encode("utf-8")
    )
    cache.put_bytes("tasks/find/output/report.sarif", raw_sarif)
  receipt = helpers.make_receipt(
      status="FAILURE" if fail_receipt else "SUCCESS",
      exit_code=1 if fail_receipt else 0,
      error="worker failed" if fail_receipt else None,
      command="find-diff",
      task_id="find",
  )
  cache.put_receipt("find", receipt)
  return 1 if fail_receipt else 0


class _StubWorkerLauncher(launcher_base.Launcher):
  """Minimal Launcher stub that lets real `Launcher.find()` run end to end."""

  def __init__(
      self,
      cache: launcher_cache.LocalArtifactCache,
      *,
      sarif_payload: dict[str, Any] | None = None,
      sarif_bytes: bytes | None = None,
      report_markdown: bytes = b"# Raw Report\n",
      write_sarif: bool = True,
      fail_receipt: bool = False,
      dispatch_error: BaseException | None = None,
      on_dispatch: Callable[[], None] | None = None,
      fix_outcomes: Sequence[launcher_base.FixOutcome] | None = None,
      fix_diffs: Mapping[str, bytes] | None = None,
  ) -> None:
    super().__init__(cache=cache)
    self._sarif_payload = sarif_payload
    self._sarif_bytes = sarif_bytes
    self._report_markdown = report_markdown
    self._write_sarif = write_sarif
    self._fail_receipt = fail_receipt
    self._dispatch_error = dispatch_error
    self._on_dispatch = on_dispatch
    self._fix_outcomes = (
        tuple(fix_outcomes) if fix_outcomes is not None else None
    )
    self._fix_diffs = dict(fix_diffs) if fix_diffs is not None else {}
    self.fix_calls: list[tuple[tuple[str, ...], int]] = []

  def _dispatch_worker(
      self, task_id: str, timeout_seconds: int | None = None
  ) -> int:
    del task_id, timeout_seconds
    assert self.cache is not None
    if self._on_dispatch is not None:
      self._on_dispatch()
    if self._dispatch_error is not None:
      raise self._dispatch_error
    return _stage_worker_outputs(
        self.cache,
        sarif_payload=self._sarif_payload,
        sarif_bytes=self._sarif_bytes,
        report_markdown=self._report_markdown,
        write_sarif=self._write_sarif,
        fail_receipt=self._fail_receipt,
    )

  def fix(
      self,
      finding_ids: Sequence[str] | None = None,
      shard: tuple[int, int] | None = None,
      max_workers: int = 4,
      timeout_seconds: int | None = None,
  ) -> Iterator[launcher_base.FixOutcome]:
    del shard, timeout_seconds
    assert self.cache is not None
    requested_ids = tuple(finding_ids or ())
    self.fix_calls.append((requested_ids, max_workers))
    for finding_id, diff_payload in self._fix_diffs.items():
      self.cache.put_bytes(
          f"tasks/fix-{finding_id}/output/{finding_id}.diff", diff_payload
      )
    if self._fix_outcomes is not None:
      yield from self._fix_outcomes
      return
    for finding_id in requested_ids:
      patch = helpers.single_hunk_diff(
          "app.py",
          1,
          old_lines=("x = 2",),
          new_lines=("x = 3",),
      )
      self.cache.put_bytes(
          f"tasks/fix-{finding_id}/output/{finding_id}.diff",
          patch.encode(),
      )
      yield helpers.make_fix_outcome(finding_id, patch)


class _GcsUriLocalCache(launcher_cache.LocalArtifactCache):
  """LocalArtifactCache exposing a `gs://` URI for real CloudRunLauncher."""

  def __init__(self, root: Path, gs_uri: str) -> None:
    super().__init__(root)
    self._gs_uri = gs_uri

  @property
  def uri(self) -> str:
    return self._gs_uri


class TestGitLabFindWorkflow(gitlab_helpers.IsolatedEnvironTestCase):
  """Behavioral tests for `gitlab_workflow.run_find` over real Launcher.find."""

  def _temp_root(self) -> Path:
    return Path(self.enterContext(tempfile.TemporaryDirectory()))

  def _make_repo_and_cache(
      self, root: Path, suffix: str = ""
  ) -> tuple[
      Path,
      str,
      str,
      launcher_cache.LocalArtifactCache,
  ]:
    case_root = root / f"case{suffix}"
    case_root.mkdir(parents=True, exist_ok=True)
    repo_dir, base_sha, head_sha, _ = gitlab_helpers.create_merged_results_repo(
        case_root
    )
    gitlab_helpers.run_git(repo_dir, "checkout", "--detach", head_sha)
    scan_cache = launcher_cache.LocalArtifactCache(case_root / "scan_cache")
    return repo_dir, base_sha, head_sha, scan_cache

  def test_clean_scan_posts_gitlab_summary_and_exports_artifacts(
      self,
  ) -> None:
    repo_dir, base_sha, head_sha, scan_cache = self._make_repo_and_cache(
        self._temp_root()
    )
    posted_urls: list[str] = []
    posted_bodies: list[str] = []

    fake_session = mock.MagicMock(spec=requests.Session)
    fake_session.get.side_effect = [
        _make_json_response({"id": 701, "username": "codemender-bot"}),
        _make_json_response([]),
    ]

    def _handle_post(url: str, **kwargs: Any) -> requests.Response:
      posted_urls.append(url)
      posted_bodies.append(kwargs["json"]["body"])
      return _make_json_response({"id": 9001}, status_code=201)

    fake_session.post.side_effect = _handle_post
    host = gitlab_repo_host.GitLabRepoHost(
        token=gitlab_helpers.SAMPLE_GITLAB_TOKEN,
        env={
            "CI_API_V4_URL": "https://gitlab.example.com/api/v4",
            "CI_PROJECT_ID": "4242",
            "CI_PROJECT_PATH": "group/project",
            "CI_MERGE_REQUEST_PROJECT_ID": "4242",
            "CI_MERGE_REQUEST_SOURCE_PROJECT_ID": "4242",
            "CI_MERGE_REQUEST_IID": "19",
            "CI_MERGE_REQUEST_DIFF_BASE_SHA": base_sha,
            "CI_MERGE_REQUEST_SOURCE_BRANCH_SHA": head_sha,
            "CI_JOB_TOKEN": gitlab_helpers.SAMPLE_JOB_TOKEN,
        },
        session=fake_session,
    )

    exit_code = gitlab_workflow.run_find(
        _make_config(),
        host=host,
        launcher=_StubWorkerLauncher(scan_cache),
        scan_cache=scan_cache,
        workspace_dir=repo_dir,
    )

    self.assertEqual(exit_code, 0)
    # Real Launcher.find() archived the repo and wrote manifest + scan metadata.
    self.assertEqual(scan_cache.get_manifest("find").command, "find-diff")
    self.assertEqual(scan_cache.get_scan_meta().head_sha, head_sha)
    self.assertEqual(
        posted_urls,
        [
            "https://gitlab.example.com/api/v4/projects/group%2Fproject/"
            "merge_requests/19/notes"
        ],
    )
    self.assertIn(formatting.STICKY_SUMMARY_MARKER, posted_bodies[0])
    self.assertIn("runs", (repo_dir / "report.sarif").read_text("utf-8"))
    self.assertEqual((repo_dir / "report.md").read_bytes(), b"# Raw Report\n")
    self.assertFalse((repo_dir / "cm-logs").exists())

  def test_actionable_scan_runs_fixes_and_gates_exit_code(self) -> None:
    root = self._temp_root()
    for fail_flag, expected_code in (("true", 1), ("false", 0)):
      with self.subTest(fail_on_findings=fail_flag):
        repo_dir, base_sha, head_sha, scan_cache = self._make_repo_and_cache(
            root, f"_{fail_flag}"
        )
        host = _make_host(base_sha=base_sha, head_sha=head_sha)
        launcher = _StubWorkerLauncher(scan_cache, sarif_payload=_FINDING_SARIF)
        log_context = (
            self.assertLogs(gitlab_workflow.logger, level="ERROR")
            if fail_flag == "true"
            else self.assertNoLogs(gitlab_workflow.logger, level="ERROR")
        )
        with log_context as captured_logs:
          exit_code = gitlab_workflow.run_find(
              _make_config(
                  CODEMENDER_FAIL_ON_FINDINGS=fail_flag,
                  CODEMENDER_FIX_ENABLED="true",
              ),
              host=host,
              launcher=launcher,
              scan_cache=scan_cache,
              workspace_dir=repo_dir,
          )
        if fail_flag == "true":
          self.assertIn(
              "CODEMENDER_FAIL_ON_FINDINGS=true",
              "\n".join(captured_logs.output),
          )
        self.assertEqual(exit_code, expected_code)
        self.assertEqual(launcher.fix_calls, [(("finding-001",), 4)])
        summary_body = host.current_summary or ""
        self.assertIn(
            formatting.CELL_SUGGESTED,
            helpers.summary_cell(summary_body, "fp0011223344"),
        )
        self.assertTrue(
            (repo_dir / "findings" / "finding-001.sarif").is_file()
        )
        self.assertTrue((repo_dir / "fixes" / "finding-001.diff").is_file())
        self.assertFalse((repo_dir / "cm-logs").exists())

  def test_fix_disabled_skips_launcher_fix(self) -> None:
    repo_directory, base_sha, head_sha, scan_cache = self._make_repo_and_cache(
        self._temp_root(), "_disabled"
    )
    host = _make_host(base_sha=base_sha, head_sha=head_sha)
    launcher = _StubWorkerLauncher(scan_cache, sarif_payload=_FINDING_SARIF)

    exit_code = gitlab_workflow.run_find(
        _make_config(
            CODEMENDER_FIX_ENABLED="false",
            CODEMENDER_FAIL_ON_FINDINGS="true",
        ),
        host=host,
        launcher=launcher,
        scan_cache=scan_cache,
        workspace_dir=repo_directory,
    )

    self.assertEqual(exit_code, 1)
    self.assertEqual(launcher.fix_calls, [])
    summary_body = host.current_summary or ""
    self.assertIn(formatting.CELL_NO_FIX, summary_body)
    self.assertNotIn(formatting.CELL_WORKING, summary_body)

  def test_empty_token_still_runs_fixes_and_exports_artifacts(self) -> None:
    repo_directory, base_sha, head_sha, scan_cache = self._make_repo_and_cache(
        self._temp_root(), "_no_token"
    )
    fake_session = mock.MagicMock(spec=requests.Session)
    host = gitlab_repo_host.GitLabRepoHost(
        token="",
        env={
            "CI_PROJECT_ID": "4242",
            "CI_MERGE_REQUEST_PROJECT_ID": "4242",
            "CI_MERGE_REQUEST_SOURCE_PROJECT_ID": "4242",
            "CI_MERGE_REQUEST_IID": "19",
            "CI_MERGE_REQUEST_DIFF_BASE_SHA": base_sha,
            "CI_MERGE_REQUEST_SOURCE_BRANCH_SHA": head_sha,
        },
        session=fake_session,
    )
    launcher = _StubWorkerLauncher(scan_cache, sarif_payload=_FINDING_SARIF)

    exit_code = gitlab_workflow.run_find(
        _make_config(
            CODEMENDER_GITLAB_TOKEN="",
            CODEMENDER_FIX_ENABLED="true",
            CODEMENDER_FAIL_ON_FINDINGS="false",
        ),
        host=host,
        launcher=launcher,
        scan_cache=scan_cache,
        workspace_dir=repo_directory,
    )

    self.assertEqual(exit_code, 0)
    self.assertEqual(launcher.fix_calls, [(("finding-001",), 4)])
    fake_session.get.assert_not_called()
    fake_session.post.assert_not_called()
    self.assertTrue(
        (repo_directory / "findings" / "finding-001.sarif").is_file()
    )
    self.assertTrue((repo_directory / "fixes" / "finding-001.diff").is_file())
    self.assertFalse((repo_directory / "cm-logs").exists())

  def test_exports_findings_and_non_blank_fix_diffs(self) -> None:
    repo, base_sha, head_sha, scan_cache = self._make_repo_and_cache(
        self._temp_root(), "_fix_artifacts"
    )
    two_findings_sarif = helpers.make_sarif([
        {"finding_id": "fp-1", "path": "app.py", "line": 1},
        {"finding_id": "fp-2", "path": "app.py", "line": 2},
    ])
    fix_diff = b"--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-bad()\n+good()\n"
    launcher = _StubWorkerLauncher(
        scan_cache,
        sarif_payload=two_findings_sarif,
        fix_outcomes=(),
        fix_diffs={"finding-001": fix_diff, "finding-002": b" \n"},
    )

    exit_code = gitlab_workflow.run_find(
        _make_config(
            CODEMENDER_FIX_ENABLED="true",
            CODEMENDER_FAIL_ON_FINDINGS="false",
        ),
        host=_make_host(base_sha=base_sha, head_sha=head_sha),
        launcher=launcher,
        scan_cache=scan_cache,
        workspace_dir=repo,
    )

    self.assertEqual(exit_code, 0)
    self.assertEqual(
        sorted(path.name for path in (repo / "findings").iterdir()),
        ["finding-001.sarif", "finding-002.sarif"],
    )
    self.assertEqual(
        {path.name: path.read_bytes() for path in (repo / "fixes").iterdir()},
        {"finding-001.diff": fix_diff},
    )
    self.assertFalse((repo / "cm-logs").exists())

  def test_rejects_unsafe_finding_ids_during_artifact_export(self) -> None:
    repo, base_sha, head_sha, scan_cache = self._make_repo_and_cache(
        self._temp_root(), "_unsafe_ids"
    )
    scan_cache.put_bytes("tasks/find/output/report.md", b"# Raw Report\n")
    scan_cache.put_json(
        scan_cache.SCAN_META_KEY,
        {
            "base_ref": base_sha,
            "head_sha": head_sha,
            "finding_ids": ["../escape", "finding-001"],
            "fingerprints": {},
        },
    )
    scan_cache.put_bytes("findings/finding-001.sarif", b'{"finding":1}')
    scan_cache.put_bytes(
        "tasks/fix-finding-001/output/finding-001.diff", b"+ok\n"
    )
    launcher = _StubWorkerLauncher(
        scan_cache,
        dispatch_error=RuntimeError("boom"),
    )

    with self.assertLogs(workflow.logger, level="WARNING") as logs:
      exit_code = gitlab_workflow.run_find(
          _make_config(),
          host=_make_host(base_sha=base_sha, head_sha=head_sha),
          launcher=launcher,
          scan_cache=scan_cache,
          workspace_dir=repo,
      )

    self.assertEqual(exit_code, 1)
    # Tampered scan metadata is rejected as a whole; top-level reports still
    # export while per-finding SARIF and fix diffs are skipped.
    self.assertEqual((repo / "report.md").read_bytes(), b"# Raw Report\n")
    self.assertFalse((repo / "findings").exists())
    self.assertFalse((repo / "fixes").exists())
    self.assertIn("scan metadata", "\n".join(logs.output))

  def test_summary_without_token_skips_network_and_stays_best_effort(
      self,
  ) -> None:
    repo_dir, base_sha, head_sha, scan_cache = self._make_repo_and_cache(
        self._temp_root()
    )
    fake_session = mock.MagicMock(spec=requests.Session)
    no_token_host = gitlab_repo_host.GitLabRepoHost(
        token="",
        env={
            "CI_PROJECT_ID": "4242",
            "CI_MERGE_REQUEST_PROJECT_ID": "4242",
            "CI_MERGE_REQUEST_SOURCE_PROJECT_ID": "4242",
            "CI_MERGE_REQUEST_IID": "19",
            "CI_MERGE_REQUEST_DIFF_BASE_SHA": base_sha,
            "CI_MERGE_REQUEST_SOURCE_BRANCH_SHA": head_sha,
            "CI_JOB_TOKEN": gitlab_helpers.SAMPLE_JOB_TOKEN,
        },
        session=fake_session,
    )
    with self.assertLogs("codemender-workflow", level="WARNING") as logs:
      exit_code = gitlab_workflow.run_find(
          _make_config(CODEMENDER_GITLAB_TOKEN=""),
          host=no_token_host,
          launcher=_StubWorkerLauncher(scan_cache),
          scan_cache=scan_cache,
          workspace_dir=repo_dir,
      )
    self.assertEqual(exit_code, 0)
    fake_session.get.assert_not_called()
    fake_session.post.assert_not_called()
    self.assertIn("CODEMENDER_GITLAB_TOKEN", "\n".join(logs.output))

  def test_failed_worker_or_invalid_sarif_skips_note_and_exits_one(
      self,
  ) -> None:
    empty_runs = {"version": "2.1.0", "runs": []}
    cases = (
        ("dispatch_error", {"dispatch_error": RuntimeError("boom")}, "boom"),
        ("failed_receipt", {"fail_receipt": True}, "worker failed"),
        (
            "missing_sarif",
            {"write_sarif": False},
            "Failed to parse output SARIF",
        ),
        ("bad_json_sarif", {"sarif_bytes": b"{not-json"}, "SARIF"),
        ("empty_runs_sarif", {"sarif_payload": empty_runs}, "no runs"),
    )
    root = self._temp_root()
    for label, launcher_kwargs, expected_error in cases:
      with self.subTest(case=label):
        repo_dir, base_sha, head_sha, scan_cache = self._make_repo_and_cache(
            root, f"_{label}"
        )
        host = _make_host(base_sha=base_sha, head_sha=head_sha)
        with self.assertLogs(gitlab_workflow.logger, level="ERROR") as logs:
          exit_code = gitlab_workflow.run_find(
              _make_config(),
              host=host,
              launcher=_StubWorkerLauncher(scan_cache, **launcher_kwargs),
              scan_cache=scan_cache,
              workspace_dir=repo_dir,
          )
        self.assertEqual(exit_code, 1)
        joined_logs = "\n".join(logs.output)
        self.assertIn(expected_error, joined_logs)
        self.assertIn("CI job log", joined_logs)
        self.assertIsNone(host.current_summary)
        self.assertFalse((repo_dir / "cm-logs").exists())
        if label != "dispatch_error":
          self.assertTrue((repo_dir / "report.md").is_file())

  def test_artifact_export_guards_block_symlinks_and_resolve_workspace(
      self,
  ) -> None:
    root = self._temp_root()
    outside_sarif = root / "outside.sarif"
    outside_sarif.write_text('{"runs":[{}]}', encoding="utf-8")
    outside_findings = root / "outside_findings"
    outside_findings.mkdir()
    outside_fixes = root / "outside_fixes"
    outside_fixes.mkdir()
    repo, base_sha, head_sha, scan_cache = self._make_repo_and_cache(
        root, "_symlinks"
    )

    def _plant_symlinks() -> None:
      (repo / "report.sarif").symlink_to(outside_sarif)
      (repo / "findings").symlink_to(outside_findings)
      (repo / "fixes").symlink_to(outside_fixes)

    with self.assertLogs(workflow.logger, level="WARNING") as workflow_logs:
      exit_code = gitlab_workflow.run_find(
          _make_config(
              CODEMENDER_FIX_ENABLED="true",
              CODEMENDER_FAIL_ON_FINDINGS="false",
          ),
          host=_make_host(base_sha=base_sha, head_sha=head_sha),
          launcher=_StubWorkerLauncher(
              scan_cache,
              sarif_payload=_FINDING_SARIF,
              on_dispatch=_plant_symlinks,
          ),
          scan_cache=scan_cache,
          workspace_dir=repo,
      )

    self.assertEqual(exit_code, 0)
    self.assertEqual(outside_sarif.read_text("utf-8"), '{"runs":[{}]}')
    self.assertEqual(list(outside_findings.iterdir()), [])
    self.assertEqual(list(outside_fixes.iterdir()), [])
    joined_export_warnings = "\n".join(workflow_logs.output)
    self.assertIn("report.sarif", joined_export_warnings)
    self.assertIn("findings/finding-001.sarif", joined_export_warnings)
    self.assertIn("fixes/finding-001.diff", joined_export_warnings)

    # Top-level workspace symlinks (such as /var -> /private/var) are resolved
    # before export so valid checkouts still write reports, findings, and diffs.
    alias_repo, alias_base, alias_head, alias_cache = (
        self._make_repo_and_cache(root, "_workspace_alias")
    )
    workspace_alias = root / "workspace_alias"
    workspace_alias.symlink_to(alias_repo)
    alias_exit_code = gitlab_workflow.run_find(
        _make_config(
            CODEMENDER_FIX_ENABLED="true",
            CODEMENDER_FAIL_ON_FINDINGS="false",
        ),
        host=_make_host(base_sha=alias_base, head_sha=alias_head),
        launcher=_StubWorkerLauncher(
            alias_cache, sarif_payload=_FINDING_SARIF
        ),
        scan_cache=alias_cache,
        workspace_dir=workspace_alias,
    )
    self.assertEqual(alias_exit_code, 0)
    self.assertTrue((alias_repo / "report.sarif").is_file())
    self.assertTrue((alias_repo / "report.md").is_file())
    self.assertTrue(
        (alias_repo / "findings" / "finding-001.sarif").is_file()
    )
    self.assertTrue((alias_repo / "fixes" / "finding-001.diff").is_file())


class TestCmGitLabCliWiring(gitlab_helpers.IsolatedEnvironTestCase):
  """End-to-end CLI tests driving real `CloudRunLauncher` to the SDK."""

  def _temp_root(self) -> Path:
    return Path(self.enterContext(tempfile.TemporaryDirectory()))

  def _scan_env(
      self,
      workspace_dir: Path,
      base_sha: str = helpers.VALID_BASE_SHA,
      head_sha: str = helpers.VALID_HEAD_SHA,
      **overrides: str,
  ) -> dict[str, str]:
    env = gitlab_helpers.valid_env(
        CI_PROJECT_DIR=str(workspace_dir),
        CI_PROJECT_PATH="group/subgroup/project",
        CI_PROJECT_ID="4242",
        CI_MERGE_REQUEST_PROJECT_ID="4242",
        CI_MERGE_REQUEST_SOURCE_PROJECT_ID="4242",
        CI_MERGE_REQUEST_IID="19",
        CI_MERGE_REQUEST_DIFF_BASE_SHA=base_sha,
        CI_MERGE_REQUEST_SOURCE_BRANCH_SHA=head_sha,
    )
    env.update(overrides)
    return env

  def _make_cli_fixture(
      self, **env_overrides: str
  ) -> tuple[
      Path,
      Path,
      str,
      str,
      dict[str, str],
  ]:
    root = self._temp_root()
    repo_dir, base_sha, head_sha, merged_sha = (
        gitlab_helpers.create_merged_results_repo(root)
    )
    env = self._scan_env(
        repo_dir, base_sha, head_sha, CI_COMMIT_SHA=merged_sha, **env_overrides
    )
    return root, repo_dir, base_sha, head_sha, env

  def _patch_cloudrun_sdk(
      self,
      root: Path,
      *,
      on_result: Callable[[int | None, _GcsUriLocalCache], Any],
  ) -> dict[str, Any]:
    """Patches only GCS cache opening and Google Cloud Run SDK clients."""
    opened_caches: dict[str, _GcsUriLocalCache] = {}
    state: dict[str, Any] = {
        "opened_uris": [],
        "run_job_request": None,
        "observed_adc_path": "",
        "observed_adc_exists": False,
        "observed_timeout": None,
    }

    def _open_local_cache(uri: str, **_kwargs: Any) -> _GcsUriLocalCache:
      state["opened_uris"].append(uri)
      prefix = uri.removeprefix("gs://cm-transit-bucket-01/")
      cache = _GcsUriLocalCache(root / "gcs" / prefix, uri)
      opened_caches[uri] = cache
      return cache

    execution_name = (
        "projects/example-project-01/locations/us-central1/"
        "jobs/codemender-runner/executions/exec-1"
    )
    fake_operation = mock.MagicMock()
    fake_operation.metadata = types.SimpleNamespace(name=execution_name)

    def _run_job(*, request: Any) -> Any:
      state["run_job_request"] = request
      adc_path = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "")
      state["observed_adc_path"] = adc_path
      state["observed_adc_exists"] = bool(adc_path and Path(adc_path).is_file())
      return fake_operation

    def _wait_result(*, timeout: int | None = None) -> Any:
      state["observed_timeout"] = timeout
      scan_cache = opened_caches[state["opened_uris"][-1]]
      return on_result(timeout, scan_cache)

    fake_operation.result.side_effect = _wait_result
    fake_jobs_client = mock.MagicMock()
    fake_jobs_client.run_job.side_effect = _run_job
    fake_executions_client = mock.MagicMock()
    state["operation"] = fake_operation
    state["executions_client"] = fake_executions_client

    self.enterContext(
        mock.patch.object(
            launcher_cache, "open_artifact_cache", side_effect=_open_local_cache
        )
    )
    self.enterContext(
        mock.patch.object(
            cloudrun_client.run_v2, "JobsClient", return_value=fake_jobs_client
        )
    )
    self.enterContext(
        mock.patch.object(
            cloudrun_client.run_v2,
            "ExecutionsClient",
            return_value=fake_executions_client,
        )
    )
    return state

  def test_find_cli_runs_end_to_end_through_cloudrun_launcher(self) -> None:
    root, repo_dir, _, head_sha, env = self._make_cli_fixture()
    del env["CODEMENDER_GITLAB_TOKEN"]

    def _complete_scan(_timeout: int | None, cache: _GcsUriLocalCache) -> Any:
      _stage_worker_outputs(cache)
      return types.SimpleNamespace(succeeded_count=1)

    state = self._patch_cloudrun_sdk(root, on_result=_complete_scan)
    exit_code, stdout, stderr = gitlab_helpers.run_cli(["find"], env)

    self.assertEqual((exit_code, stdout), (0, ""))
    # Checkout detached to MR source commit before real Launcher archived it.
    self.assertEqual(
        gitlab_helpers.run_git(repo_dir, "rev-parse", "HEAD"), head_sha
    )
    # WIF credentials existed during Cloud Run dispatch and were wiped after.
    self.assertTrue(state["observed_adc_exists"])
    self.assertTrue(state["observed_adc_path"].endswith("adc.json"))
    self.assertFalse(Path(state["observed_adc_path"]).exists())
    # Real CloudRunLauncher dispatched the right job, cache URI, and 35m cap.
    expected_prefix = f"gs://cm-transit-bucket-01/gitlab/4242/prs/19/{head_sha}"
    self.assertEqual(state["opened_uris"], [expected_prefix])
    self.assertEqual(
        state["run_job_request"].name,
        "projects/example-project-01/locations/us-central1/"
        "jobs/codemender-runner",
    )
    container_override = (
        state["run_job_request"].overrides.container_overrides[0]
    )
    container_env = {var.name: var.value for var in container_override.env}
    self.assertEqual(container_env["CM_WORKER_TASK_ID"], "find")
    self.assertEqual(container_env["CM_WORKER_CACHE_URI"], expected_prefix)
    self.assertEqual(
        list(container_override.args),
        ["--cache-uri", expected_prefix, "--task-id", "find"],
    )
    self.assertEqual(
        state["observed_timeout"], launcher_base.DEFAULT_FIND_TIMEOUT_SECONDS
    )
    # Cross-package logs reached stderr, snapshot + metadata staged, exported.
    self.assertIn("Dispatching Cloud Run Job execution", stderr)
    cache_dir = root / "gcs" / "gitlab" / "4242" / "prs" / "19" / head_sha
    self.assertTrue((cache_dir / "shared" / "repo.bundle").is_file())
    self.assertTrue((cache_dir / "shared" / "scan-meta.json").is_file())
    self.assertTrue((repo_dir / "report.sarif").is_file())
    self.assertTrue((repo_dir / "report.md").is_file())
    self.assertFalse((repo_dir / "cm-logs").exists())

  def test_retry_on_same_mr_and_commit_reuses_cached_repo_bundle(self) -> None:
    root, repo_dir, _, head_sha, env = self._make_cli_fixture()
    del env["CODEMENDER_GITLAB_TOKEN"]
    worker_runs = 0

    def _complete_scan(_timeout: int | None, cache: _GcsUriLocalCache) -> Any:
      nonlocal worker_runs
      worker_runs += 1
      # First run finds zero issues; retry refreshes SARIF with one finding.
      sarif_payload = (
          helpers.SARIF_CLEAN if worker_runs == 1 else _FINDING_SARIF
      )
      _stage_worker_outputs(
          cache,
          sarif_payload=sarif_payload,
          report_markdown=f"# Report Run {worker_runs}\n".encode(),
      )
      return types.SimpleNamespace(succeeded_count=1)

    state = self._patch_cloudrun_sdk(root, on_result=_complete_scan)
    with mock.patch.object(
        launcher_base,
        "create_repo_bundle",
        wraps=launcher_base.create_repo_bundle,
    ) as mock_create_bundle:
      first_code, _, _ = gitlab_helpers.run_cli(["find"], env)
      second_code, _, _ = gitlab_helpers.run_cli(
          ["find"],
          {
              **env,
              "CODEMENDER_FAIL_ON_FINDINGS": "false",
              "CODEMENDER_FIX_ENABLED": "false",
          },
      )

    expected_prefix = f"gs://cm-transit-bucket-01/gitlab/4242/prs/19/{head_sha}"
    self.assertEqual((first_code, second_code), (0, 0))
    self.assertEqual(state["opened_uris"], [expected_prefix, expected_prefix])
    mock_create_bundle.assert_called_once()
    cache_dir = root / "gcs" / "gitlab" / "4242" / "prs" / "19" / head_sha
    self.assertTrue((cache_dir / "shared" / "repo.bundle").is_file())
    scan_meta = json.loads(
        (cache_dir / "shared" / "scan-meta.json").read_text("utf-8")
    )
    self.assertEqual(scan_meta["head_sha"], head_sha)
    self.assertEqual(len(scan_meta["finding_ids"]), 1)
    exported_sarif = json.loads((repo_dir / "report.sarif").read_text("utf-8"))
    self.assertEqual(len(exported_sarif["runs"][0]["results"]), 1)
    self.assertEqual(
        (repo_dir / "report.md").read_bytes(), b"# Report Run 2\n"
    )
    self.assertTrue((repo_dir / "findings" / "finding-001.sarif").is_file())
    self.assertFalse((repo_dir / "cm-logs").exists())

  def test_find_cli_cancels_cloudrun_on_worker_timeout(self) -> None:
    root, _, _, _, env = self._make_cli_fixture()
    del env["CODEMENDER_GITLAB_TOKEN"]

    def _timeout_scan(_timeout: int | None, _cache: _GcsUriLocalCache) -> Any:
      raise TimeoutError("worker timed out")

    state = self._patch_cloudrun_sdk(root, on_result=_timeout_scan)
    exit_code, stdout, stderr = gitlab_helpers.run_cli(["find"], env)

    self.assertEqual((exit_code, stdout), (1, ""))
    self.assertEqual(
        state["observed_timeout"], launcher_base.DEFAULT_FIND_TIMEOUT_SECONDS
    )
    state["operation"].cancel.assert_called_once_with()
    state["executions_client"].cancel_execution.assert_called_once()
    self.assertIn("timed out", stderr)

  def test_find_cli_honors_custom_ca_on_gitlab_api_calls(self) -> None:
    os.environ.pop("REQUESTS_CA_BUNDLE", None)
    os.environ.pop("CURL_CA_BUNDLE", None)
    root, _, base_sha, head_sha, env = self._make_cli_fixture()
    ca_file = root / "corp-ca.pem"
    ca_file.write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")
    env["CI_SERVER_TLS_CA_FILE"] = str(ca_file)
    del env["CI_PROJECT_PATH"]
    del env["CODEMENDER_GITLAB_TOKEN"]
    del env["CI_MERGE_REQUEST_DIFF_BASE_SHA"]
    observed_verify: list[Any] = []

    def _fake_send(
        _session: requests.Session, _request: Any, **kwargs: Any
    ) -> requests.Response:
      observed_verify.append(kwargs.get("verify"))
      return _make_json_response({
          "iid": 19,
          "target_branch": "main",
          "source_branch": "feat/demo",
          "source_project_id": 4242,
          "target_project_id": 4242,
          "diff_refs": {"base_sha": base_sha, "head_sha": head_sha},
      })

    def _complete_scan(_timeout: int | None, cache: _GcsUriLocalCache) -> Any:
      _stage_worker_outputs(cache)
      return types.SimpleNamespace(succeeded_count=1)

    state = self._patch_cloudrun_sdk(root, on_result=_complete_scan)
    with mock.patch.object(requests.Session, "send", _fake_send):
      exit_code, _, _ = gitlab_helpers.run_cli(["find"], env)
    self.assertEqual((exit_code, observed_verify), (0, [str(ca_file)]))
    # Cache URI always uses numeric CI_PROJECT_ID even without CI_PROJECT_PATH.
    self.assertEqual(
        state["opened_uris"],
        [f"gs://cm-transit-bucket-01/gitlab/4242/prs/19/{head_sha}"],
    )

  def test_cli_fails_fast_on_fork_mr_and_invalid_mr_identifiers(self) -> None:
    _, repo_dir, base_sha, head_sha, fork_env = self._make_cli_fixture(
        CI_MERGE_REQUEST_SOURCE_PROJECT_ID="9999"
    )
    with mock.patch.object(
        launcher_cache, "open_artifact_cache"
    ) as mock_open_cache:
      fork_exit_code, _, fork_stderr = gitlab_helpers.run_cli(
          ["find"], fork_env
      )
    self.assertEqual(fork_exit_code, 1)
    self.assertIn("fork merge requests are not supported", fork_stderr)
    mock_open_cache.assert_not_called()

    invalid_cases = (
        (
            "missing_project_id",
            {"CI_PROJECT_ID": ""},
            "CI_PROJECT_ID",
        ),
        (
            "invalid_project_id_segment",
            {
                "CI_PROJECT_ID": "bad/id",
                "CI_MERGE_REQUEST_PROJECT_ID": "bad/id",
                "CI_MERGE_REQUEST_SOURCE_PROJECT_ID": "bad/id",
            },
            "repo",
        ),
        (
            "missing_project",
            {"CI_PROJECT_PATH": "", "CI_PROJECT_ID": ""},
            "CI_PROJECT_PATH",
        ),
        (
            "invalid_mr_iid",
            {"CI_MERGE_REQUEST_IID": "abc"},
            "CI_MERGE_REQUEST_IID",
        ),
    )
    for label, overrides, expected_message in invalid_cases:
      with self.subTest(case=label):
        invalid_env = self._scan_env(
            repo_dir,
            base_sha,
            head_sha,
            CI_COMMIT_SHA=fork_env["CI_COMMIT_SHA"],
            **overrides,
        )
        with mock.patch.object(
            launcher_cache, "open_artifact_cache"
        ) as mock_open:
          exit_code, _, stderr = gitlab_helpers.run_cli(["find"], invalid_env)
        self.assertEqual(exit_code, 1)
        self.assertIn(expected_message, stderr)
        mock_open.assert_not_called()

  def test_cli_formats_cache_and_launcher_errors_without_traceback(
      self,
  ) -> None:
    root, _, _, _, env = self._make_cli_fixture()
    cases = (
        (
            "cache_error",
            launcher_cache,
            "open_artifact_cache",
            launcher_cache.ArtifactCacheError("403 Forbidden on bucket."),
            "CODEMENDER_GCS_TRANSIT_BUCKET",
        ),
        (
            "launcher_error",
            workflow,
            "create_cloudrun_launcher",
            launcher_base.LauncherError("Cloud Run job not found."),
            "CODEMENDER_CLOUD_RUN_JOB_NAME",
        ),
    )
    for label, target, attr, exc, expected_hint in cases:
      with self.subTest(error=label):
        self._patch_cloudrun_sdk(
            root,
            on_result=lambda _t, _c: types.SimpleNamespace(succeeded_count=1),
        )
        with mock.patch.object(target, attr, side_effect=exc):
          exit_code, stdout, stderr = gitlab_helpers.run_cli(["find"], env)
        self.assertEqual((exit_code, stdout), (1, ""))
        self.assertIn(expected_hint, stderr)
        self.assertNotIn("..", stderr)
        self.assertNotIn("Traceback", stderr)

  def test_cli_sigterm_cancels_running_cloudrun_execution_and_exits_one(
      self,
  ) -> None:
    root, _, _, _, env = self._make_cli_fixture()
    del env["CODEMENDER_GITLAB_TOKEN"]

    def _raise_sigterm(_timeout: int | None, _cache: _GcsUriLocalCache) -> Any:
      signal.raise_signal(signal.SIGTERM)
      return types.SimpleNamespace(succeeded_count=1)

    self._patch_cloudrun_sdk(root, on_result=_raise_sigterm)
    with mock.patch.object(
        cloudrun_client.CloudRunClient,
        "cancel",
        autospec=True,
        wraps=cloudrun_client.CloudRunClient.cancel,
    ) as mock_client_cancel:
      exit_code, _, stderr = gitlab_helpers.run_cli(["find"], env)

    self.assertEqual(exit_code, 1)
    mock_client_cancel.assert_called_once()
    self.assertIn("interrupted or cancelled. Check", stderr)

  def test_open_scan_resources_forwards_models_to_cloudrun_launcher(
      self,
  ) -> None:
    from repohost.gitlab import __main__ as gitlab_main

    config = _make_config(
        CODEMENDER_INPUT_MODEL="gemini-4-neon",
        CM_FIND_MODEL="gemini-3.8-flash",
    )
    change_context = models.ChangeContext(
        repo_id="group/project",
        change_id="19",
        head_sha="a" * 40,
        base_sha="b" * 40,
        base_ref="main",
        head_ref="feat/mr",
        is_fork=False,
    )
    fake_cache = mock.MagicMock()
    fake_launcher = mock.MagicMock()
    with (
        mock.patch.object(
            launcher_cache, "open_artifact_cache", return_value=fake_cache
        ),
        mock.patch.object(
            workflow, "create_cloudrun_launcher", return_value=fake_launcher
        ) as mock_create,
    ):
      gitlab_main._open_scan_resources(
          config,
          change_context=change_context,
          env={"CI_PROJECT_ID": "4242"},
      )
    mock_create.assert_called_once()
    self.assertEqual(mock_create.call_args.kwargs.get("models"), config.models)


if __name__ == "__main__":
  unittest.main()
