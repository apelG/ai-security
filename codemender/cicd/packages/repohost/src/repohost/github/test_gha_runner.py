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
# Governing: docs/openspec/specs/tech/components/runner-attribution/spec.md#req-0002

"""Unit tests for the gha_runner entry point (`Workflow` + `ArtifactCache`)."""

import datetime
import io
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import MagicMock, patch

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.abspath(
    os.path.join(_THIS_DIR, "..", "..", "..", "..", "..")
)
for _pkg in ("artifactstore", "codemender", "launcher", "repohost"):
  _pkg_src = os.path.join(_REPO_ROOT, "packages", _pkg, "src")
  if os.path.isdir(_pkg_src) and _pkg_src not in sys.path:
    sys.path.insert(0, _pkg_src)

from launcher.base import Launcher  # pylint: disable=g-import-not-at-top
from launcher.cache import (  # pylint: disable=g-import-not-at-top
    ExecutionReceipt,
    LocalArtifactCache,
    ScanMetadata,
)
from launcher.cloudrun import CloudRunLauncher  # pylint: disable=g-import-not-at-top
from launcher.local import LocalDockerLauncher  # pylint: disable=g-import-not-at-top
from repohost.formatting import finding_tag, verify_tag  # pylint: disable=g-import-not-at-top
from repohost.github import __main__ as github_main  # pylint: disable=g-import-not-at-top
from repohost.github import gha_runner  # pylint: disable=g-import-not-at-top
from repohost.models import (  # pylint: disable=g-import-not-at-top
    ChangeContext,
    Comment,
    RepoHostError,
    SecurityGateState,
)
from repohost.store import ArtifactStoreError  # pylint: disable=g-import-not-at-top
from repohost.testing import InMemoryArtifactStore, InMemoryRepoHost  # pylint: disable=g-import-not-at-top

_BASE_SHA = "1" * 40
_HEAD_SHA = "a" * 40
_FP_SAMPLE = "aabbcc112233"

_SARIF_CLEAN = {
    "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
    "version": "2.1.0",
    "runs": [{"tool": {"driver": {"name": "CodeMender"}}, "results": []}],
}

_SARIF_WITH_FINDINGS = {
    "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
    "version": "2.1.0",
    "runs": [
        {
            "tool": {"driver": {"name": "CodeMender"}},
            "results": [
                {
                    "ruleId": "CWE-78",
                    "level": "error",
                    "partialFingerprints": {
                        "primaryLocationLineHash": "fp-cwe-78-001"
                    },
                    "message": {
                        "text": (
                            "OS Command Injection in archive extractor:"
                            " Untrusted filename user_archive is passed"
                            " directly to os.system('/bin/sh -c')."
                        )
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "src/archive/unpack.py"},
                                "region": {"startLine": 18, "endLine": 19},
                            }
                        }
                    ],
                },
                {
                    "ruleId": "CWE-89",
                    "level": "warning",
                    "partialFingerprints": {
                        "primaryLocationLineHash": "fp-cwe-89-002"
                    },
                    "message": {
                        "text": (
                            "SQL Injection in user lookup query:"
                            " User-supplied user_id is interpolated directly."
                        )
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "src/db/users.py"},
                                "region": {"startLine": 42, "endLine": 42},
                            }
                        }
                    ],
                },
            ],
        }
    ],
}

_ENV = {
    "GITHUB_EVENT_NAME": "pull_request",
    "GITHUB_REPOSITORY": "o/r",
    "GITHUB_TOKEN": "tok",
    "GITHUB_SERVER_URL": "https://github.com",
    "GITHUB_RUN_ID": "123",
    "CODEMENDER_BACKEND": "local",
    "CODEMENDER_RUNNER_IMAGE": "img:sha",
    "GOOGLE_CLOUD_PROJECT": "my-gcp-project",
    "GOOGLE_GHA_CREDS_PATH": "/tmp/adc.json",
    "CODEMENDER_FIX": "false",
}


def _init_git_repo(repo_dir):
  """Creates a minimal two-commit Git repo returning `(base_sha, head_sha)`."""
  repo = Path(repo_dir)
  repo.mkdir(parents=True, exist_ok=True)
  git_env = {
      "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
      "HOME": str(repo),
      "GIT_CONFIG_NOSYSTEM": "1",
      "GIT_CONFIG_GLOBAL": "/dev/null",
  }

  def _git(*args):
    return subprocess.check_output(
        ["git", "-c", "commit.gpgsign=false", *args],
        cwd=repo,
        env=git_env,
        text=True,
    ).strip()

  _git("init", "-b", "main")
  _git("config", "user.name", "Test")
  _git("config", "user.email", "test@example.com")
  (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
  _git("add", "app.py")
  _git("commit", "-m", "base")
  base_sha = _git("rev-parse", "HEAD")
  (repo / "app.py").write_text("x = eval(input())\n", encoding="utf-8")
  _git("add", "app.py")
  _git("commit", "-m", "head")
  head_sha = _git("rev-parse", "HEAD")
  return base_sha, head_sha


def _pr_event(
    head_repo="o/r",
    base_repo="o/r",
    number=7,
    base_sha=_BASE_SHA,
    head_sha=_HEAD_SHA,
):
  return {
      "pull_request": {
          "number": number,
          "head": {"sha": head_sha, "repo": {"full_name": head_repo}},
          "base": {"sha": base_sha, "repo": {"full_name": base_repo}},
      }
  }


def _in_memory_host(event=None, **kwargs):
  event_data = event if event is not None else _pr_event()
  pr = event_data.get("pull_request") or {}
  ctx = ChangeContext(
      repo_id="o/r",
      change_id=str(pr.get("number") or 7),
      base_sha=(
          ((pr.get("base") or {}).get("sha") or "").strip()
          or ((pr.get("base") or {}).get("ref") or "").strip()
          or _BASE_SHA
      ),
      head_sha=(
          ((pr.get("head") or {}).get("sha") or "").strip() or _HEAD_SHA
      ),
      base_ref="main",
      head_ref="feature",
      is_fork=gha_runner.is_fork_pr(event_data),
  )
  return InMemoryRepoHost(change_context=ctx, **kwargs)


class _SimulatedLauncher(Launcher):
  """In-memory Launcher executing find/fix/verify over a real LocalArtifactCache."""

  def __init__(
      self,
      cache,
      *,
      sarif=None,
      diff_by_fp=None,
      verify_doc=None,
      fail_find=False,
      raise_on_find=None,
      fail_verify=False,
  ):
    super().__init__(cache=cache)
    self._sarif = sarif if sarif is not None else _SARIF_CLEAN
    self._diff_by_fp = dict(diff_by_fp or {})
    self._verify_doc = verify_doc
    self._fail_find = fail_find
    self._raise_on_find = raise_on_find
    self._fail_verify = fail_verify
    self.find_calls = []
    self.fix_calls = []
    self.verify_calls = []
    self.stop_calls = 0

  def stop(self):
    self.stop_calls += 1

  def find(
      self,
      repo_dir,
      base_ref,
      *,
      diff_workers=None,
      timeout_seconds=None,
      find_diff_timeout_seconds=None,
  ):
    self.find_calls.append({
        "repo_dir": str(repo_dir),
        "base_ref": base_ref,
        "diff_workers": diff_workers,
        "find_diff_timeout_seconds": find_diff_timeout_seconds,
    })
    return super().find(
        repo_dir,
        base_ref,
        diff_workers=diff_workers,
        timeout_seconds=timeout_seconds,
        find_diff_timeout_seconds=find_diff_timeout_seconds,
    )

  def fix(self, finding_ids=None, shard=None, max_workers=4, timeout_seconds=None):
    self.fix_calls.append({
        "finding_ids": list(finding_ids or ()),
        "max_workers": max_workers,
    })
    return super().fix(
        finding_ids=finding_ids,
        shard=shard,
        max_workers=max_workers,
        timeout_seconds=timeout_seconds,
    )

  def _dispatch_worker(self, task_id, timeout_seconds=None):
    del timeout_seconds
    now = "2026-11-24T00:00:00Z"
    if task_id == "find":
      if self._raise_on_find is not None:
        raise self._raise_on_find
      if self._fail_find:
        self.cache.put_receipt(
            task_id,
            ExecutionReceipt(
                status="FAILURE",
                exit_code=2,
                command="find-diff",
                task_id=task_id,
                started_at=now,
                completed_at=now,
                duration_seconds=0.1,
                error="find-diff failed",
            ),
        )
        return 2
      self.cache.put_bytes(
          "tasks/find/output/report.sarif",
          json.dumps(self._sarif, indent=2).encode("utf-8"),
      )
      self.cache.put_bytes(
          "tasks/find/output/report.md", b"# CodeMender Report\n"
      )
      self.cache.put_receipt(
          task_id,
          ExecutionReceipt(
              status="SUCCESS",
              exit_code=0,
              command="find-diff",
              task_id=task_id,
              started_at=now,
              completed_at=now,
              duration_seconds=0.1,
              finding_count=len(self._sarif["runs"][0]["results"]),
              artifacts={"sarif": "tasks/find/output/report.sarif"},
          ),
      )
      return 0

    if task_id.startswith("fix-"):
      fid = task_id.removeprefix("fix-")
      staged = json.loads(
          self.cache.get_bytes(f"findings/{fid}.sarif").decode("utf-8")
      )
      fp = (
          staged["runs"][0]["results"][0]
          .get("partialFingerprints", {})
          .get("primaryLocationLineHash", fid)
      )
      diff = self._diff_by_fp.get(fp, "")
      if not diff:
        self.cache.put_receipt(
            task_id,
            ExecutionReceipt(
                status="FAILURE",
                exit_code=3,
                command="fix",
                task_id=task_id,
                started_at=now,
                completed_at=now,
                duration_seconds=0.1,
                error="no fix",
            ),
        )
        return 3
      out_key = f"tasks/{task_id}/output/{fid}.diff"
      self.cache.put_bytes(out_key, diff.encode("utf-8"))
      self.cache.put_receipt(
          task_id,
          ExecutionReceipt(
              status="SUCCESS",
              exit_code=0,
              command="fix",
              task_id=task_id,
              started_at=now,
              completed_at=now,
              duration_seconds=0.1,
              finding_count=1,
              artifacts={"diff": out_key},
          ),
      )
      return 0

    if task_id.startswith("verify-"):
      fid = task_id.removeprefix("verify-")
      assert self.cache.exists("shared/repo.bundle"), (
          "Expected shared/repo.bundle to be staged before verify dispatch"
      )
      assert self.cache.exists(f"findings/{fid}.sarif"), (
          f"Expected findings/{fid}.sarif to be staged before verify"
      )
      self.verify_calls.append(
          json.loads(
              self.cache.get_bytes(f"findings/{fid}.sarif").decode("utf-8")
          )
      )
      if self._fail_verify:
        self.cache.put_receipt(
            task_id,
            ExecutionReceipt(
                status="FAILURE",
                exit_code=3,
                command="verify",
                task_id=task_id,
                started_at=now,
                completed_at=now,
                duration_seconds=0.1,
                error="verify failed",
            ),
        )
        return 3
      doc = self._verify_doc or {
          "version": "2.1.0",
          "runs": [{
              "tool": {"driver": {"name": "CodeMender"}},
              "results": [{
                  "ruleId": "CWE-78",
                  "level": "error",
                  "message": {"text": "Cmd Inj"},
                  "properties": {"status": "VERIFIED"},
              }],
          }],
      }
      out_key = f"tasks/{task_id}/output/{fid}.sarif"
      self.cache.put_bytes(out_key, json.dumps(doc, indent=2).encode("utf-8"))
      self.cache.put_receipt(
          task_id,
          ExecutionReceipt(
              status="SUCCESS",
              exit_code=0,
              command="verify",
              task_id=task_id,
              started_at=now,
              completed_at=now,
              duration_seconds=0.1,
              finding_count=1,
              artifacts={"sarif": out_key},
          ),
      )
      return 0

    raise AssertionError(f"Unexpected task_id: {task_id!r}")


class TestRunPr(unittest.TestCase):

  def setUp(self):
    super().setUp()
    self._temp_dir = tempfile.mkdtemp(prefix="gha-runpr-test-")
    self._repo_dir = os.path.join(self._temp_dir, "repo")
    self._base_sha, self._head_sha = _init_git_repo(self._repo_dir)
    self._cache = LocalArtifactCache(os.path.join(self._temp_dir, "cache"))
    self._event = _pr_event(base_sha=self._base_sha, head_sha=self._head_sha)
    self._host = _in_memory_host(self._event)
    self._env = dict(_ENV, GITHUB_WORKSPACE=self._repo_dir)

  def tearDown(self):
    shutil.rmtree(self._temp_dir, ignore_errors=True)
    super().tearDown()

  def test_clean_scan_posts_no_vulnerabilities_comment(self):
    launcher = _SimulatedLauncher(self._cache)
    out_dir = os.path.join(self._temp_dir, "out")
    self.assertEqual(
        gha_runner.run_pr(
            self._event, self._env, launcher, host=self._host, out_dir=out_dir
        ),
        0,
    )
    self.assertEqual(len(launcher.find_calls), 1)
    self.assertEqual(launcher.find_calls[0]["diff_workers"], 8)
    self.assertIn(
        "https://github.com/o/r/actions/runs/123",
        self._host.current_summary or "",
    )
    self.assertEqual(
        self._host.latest_security_gate.state, SecurityGateState.SUCCESS
    )
    self.assertTrue(os.path.isfile(os.path.join(out_dir, "report.sarif")))
    self.assertTrue(os.path.isfile(os.path.join(out_dir, "report.md")))

  def test_custom_diff_workers_is_passed_to_find_diff(self):
    launcher = _SimulatedLauncher(self._cache)
    env = dict(self._env, CODEMENDER_DIFF_WORKERS="4")
    self.assertEqual(
        gha_runner.run_pr(self._event, env, launcher, host=self._host), 0
    )
    self.assertEqual(launcher.find_calls[0]["diff_workers"], 4)

  def test_invalid_diff_workers_in_run_pr_fails_before_dispatch(self):
    launcher = _SimulatedLauncher(self._cache)
    env = dict(self._env, CODEMENDER_DIFF_WORKERS="99")
    self.assertEqual(
        gha_runner.run_pr(self._event, env, launcher, host=self._host), 1
    )
    self.assertEqual(launcher.find_calls, [])

  def test_custom_find_diff_timeout_seconds_passed_to_find_diff(self):
    launcher = _SimulatedLauncher(self._cache)
    env = dict(self._env, CODEMENDER_FIND_DIFF_TIMEOUT_SECONDS="2700")
    buf = io.StringIO()
    with patch("sys.stdout", buf):
      rc = gha_runner.run_pr(self._event, env, launcher, host=self._host)
    self.assertEqual(rc, 0)
    self.assertEqual(
        launcher.find_calls[0]["find_diff_timeout_seconds"], 2700
    )
    self.assertNotIn("::warning::", buf.getvalue())

  def test_large_find_diff_timeout_seconds_emits_layer3_warning(self):
    launcher = _SimulatedLauncher(self._cache)
    env = dict(self._env, CODEMENDER_FIND_DIFF_TIMEOUT_SECONDS="3600")
    buf = io.StringIO()
    with patch("sys.stdout", buf):
      rc = gha_runner.run_pr(self._event, env, launcher, host=self._host)
    self.assertEqual(rc, 0)
    self.assertEqual(
        launcher.find_calls[0]["find_diff_timeout_seconds"], 3600
    )
    self.assertIn("::warning::CODEMENDER_FIND_DIFF_TIMEOUT_SECONDS=3600s", buf.getvalue())
    self.assertIn("runner_timeout", buf.getvalue())

  def test_invalid_find_diff_timeout_seconds_in_run_pr_fails_before_dispatch(
      self,
  ):
    for bad_val in ("0", "-10", "86401", "not-an-int"):
      with self.subTest(val=bad_val):
        launcher = _SimulatedLauncher(self._cache)
        env = dict(self._env, CODEMENDER_FIND_DIFF_TIMEOUT_SECONDS=bad_val)
        self.assertEqual(
            gha_runner.run_pr(self._event, env, launcher, host=self._host), 1
        )
        self.assertEqual(launcher.find_calls, [])

  def test_findings_posts_summary_table_and_exports_sarif(self):
    launcher = _SimulatedLauncher(self._cache, sarif=_SARIF_WITH_FINDINGS)
    out_dir = os.path.join(self._temp_dir, "out")
    self.assertEqual(
        gha_runner.run_pr(
            self._event, self._env, launcher, host=self._host, out_dir=out_dir
        ),
        0,
    )
    body = self._host.current_summary or ""
    self.assertIn("CWE-78", body)
    self.assertIn("CWE-89", body)
    self.assertEqual(
        self._host.latest_security_gate.state, SecurityGateState.FAILURE
    )
    self.assertTrue(
        os.path.isfile(os.path.join(out_dir, "findings", "finding-001.sarif"))
    )

  def test_pr_comment_header_rendered_before_findings_table(self):
    launcher = _SimulatedLauncher(self._cache, sarif=_SARIF_WITH_FINDINGS)
    env = dict(
        self._env,
        CODEMENDER_PR_COMMENT_HEADER=(
            "Security Pilot Banner — [FAQ](https://example.com/faq)"
        ),
    )
    self.assertEqual(
        gha_runner.run_pr(self._event, env, launcher, host=self._host), 0
    )
    body = self._host.current_summary or ""
    self.assertTrue(body.startswith("<!-- codemender-summary -->\n"))
    self.assertIn(
        "Security Pilot Banner — [FAQ](https://example.com/faq)", body
    )
    self.assertLess(
        body.index("Security Pilot Banner"),
        body.index("| Finding ID |"),
    )

  def test_oversized_pr_comment_header_warns_and_truncates(self):
    launcher = _SimulatedLauncher(self._cache, sarif=_SARIF_WITH_FINDINGS)
    long_header = "A" * 2500
    env = dict(self._env, CODEMENDER_PR_COMMENT_HEADER=long_header)
    buf = io.StringIO()
    with patch("sys.stdout", buf):
      rc = gha_runner.run_pr(self._event, env, launcher, host=self._host)
    self.assertEqual(rc, 0)
    self.assertIn(
        "::warning::CODEMENDER_PR_COMMENT_HEADER exceeds 2000 characters",
        buf.getvalue(),
    )
    body = self._host.current_summary or ""
    self.assertIn("A" * 1999 + "…", body)
    self.assertNotIn("A" * 2000, body)

  def test_nul_byte_in_pr_comment_header_fails_before_dispatch(self):
    launcher = _SimulatedLauncher(self._cache)
    env = dict(self._env, CODEMENDER_PR_COMMENT_HEADER="bad\x00header")
    self.assertEqual(
        gha_runner.run_pr(self._event, env, launcher, host=self._host), 1
    )
    self.assertEqual(launcher.find_calls, [])

  def test_fork_pr_handles_comment_failure_with_diagnostic(self):
    fork_event = _pr_event(
        head_repo="fork-owner/r",
        base_sha=self._base_sha,
        head_sha=self._head_sha,
    )
    host = _in_memory_host(fork_event)
    host.upsert_summary = MagicMock(side_effect=RepoHostError("403 Forbidden"))
    launcher = _SimulatedLauncher(self._cache)
    out_dir = os.path.join(self._temp_dir, "out")
    buf = io.StringIO()
    with patch("sys.stdout", buf):
      rc = gha_runner.run_pr(
          fork_event, self._env, launcher, host=host, out_dir=out_dir
      )
    self.assertEqual(rc, 1)
    self.assertIn("Fork pull request workflows", buf.getvalue())
    self.assertTrue(os.path.isfile(os.path.join(out_dir, "report.sarif")))

  def test_scan_signal_interruption_stops_launcher_and_sets_error_gate(self):
    launcher = _SimulatedLauncher(
        self._cache, raise_on_find=KeyboardInterrupt()
    )
    rc = gha_runner.run_pr(self._event, self._env, launcher, host=self._host)
    self.assertEqual(rc, 1)
    self.assertEqual(launcher.stop_calls, 1)
    self.assertEqual(
        self._host.latest_security_gate.state, SecurityGateState.ERROR
    )

  def test_stop_on_signal_raises_once_without_blocking_in_handler(self):
    launcher = _SimulatedLauncher(self._cache)
    prev = signal.getsignal(signal.SIGTERM)
    with gha_runner._stop_on_signal(launcher):
      handler = signal.getsignal(signal.SIGTERM)
      with self.assertRaises(KeyboardInterrupt):
        handler(signal.SIGTERM, None)
      # Second signal is a no-op and handler never calls launcher.stop() directly.
      handler(signal.SIGTERM, None)
    self.assertEqual(launcher.stop_calls, 0)
    self.assertEqual(signal.getsignal(signal.SIGTERM), prev)

  def test_find_diff_failure_exits_1_and_sets_error_gate(self):
    launcher = _SimulatedLauncher(self._cache, fail_find=True)
    rc = gha_runner.run_pr(self._event, self._env, launcher, host=self._host)
    self.assertEqual(rc, 1)
    self.assertEqual(
        self._host.latest_security_gate.state, SecurityGateState.ERROR
    )


class TestMain(unittest.TestCase):

  def setUp(self):
    super().setUp()
    self._temp_dir = tempfile.mkdtemp(prefix="gha-test-")
    self._workspace = os.path.join(self._temp_dir, "src-repo")
    self._base_sha, self._head_sha = _init_git_repo(self._workspace)
    self._event_file = os.path.join(self._temp_dir, "event.json")
    with open(self._event_file, "w", encoding="utf-8") as f:
      json.dump(
          _pr_event(base_sha=self._base_sha, head_sha=self._head_sha), f
      )

  def tearDown(self):
    shutil.rmtree(self._temp_dir, ignore_errors=True)
    super().tearDown()

  def _env(self, **overrides):
    base = dict(
        _ENV,
        GITHUB_EVENT_PATH=self._event_file,
        GITHUB_WORKSPACE=self._workspace,
        RUNNER_TEMP=self._temp_dir,
    )
    base.update(overrides)
    return base

  def test_validation_and_non_pr_skip(self):
    self.assertEqual(gha_runner.main(self._env(GITHUB_EVENT_NAME="push")), 0)
    env = self._env()
    del env["CODEMENDER_RUNNER_IMAGE"]
    self.assertEqual(gha_runner.main(env), 1)
    env2 = self._env(GOOGLE_GHA_CREDS_PATH="", GOOGLE_APPLICATION_CREDENTIALS="")
    self.assertEqual(gha_runner.main(env2), 1)

  @patch.object(gha_runner, "run_pr", return_value=0)
  def test_ephemeral_local_cache_cleaned_up_and_single_parallel_warning(
      self, mock_run_pr
  ):
    observed = {}

    def _capture(event, env, launcher, out_dir=None, **kwargs):
      del event, env, kwargs
      observed["cache_dir"] = Path(launcher.cache.uri.removeprefix("file://"))
      observed["exists_during"] = observed["cache_dir"].is_dir()
      observed["out_dir"] = out_dir
      return 0

    mock_run_pr.side_effect = _capture
    out_dir = os.path.join(self._temp_dir, "custom-out")
    buf = io.StringIO()
    with patch("sys.stdout", buf):
      rc = gha_runner.main(
          self._env(
              CODEMENDER_LOG_LEVEL="debug",
              CODEMENDER_OUT_DIR=out_dir,
              CODEMENDER_MAX_PARALLEL_FIXES="0",
          )
      )
    self.assertEqual(rc, 0)
    self.assertTrue(observed["exists_during"])
    self.assertFalse(observed["cache_dir"].exists())
    self.assertEqual(observed["out_dir"], out_dir)
    self.assertEqual(buf.getvalue().count("Invalid max_parallel_fixes"), 1)

  @patch.object(gha_runner, "run_pr")
  def test_invalid_diff_workers_fails_before_running(self, mock_run_pr):
    self.assertEqual(
        gha_runner.main(self._env(CODEMENDER_DIFF_WORKERS="99")), 1
    )
    mock_run_pr.assert_not_called()

  @patch.object(gha_runner, "run_pr")
  def test_invalid_find_diff_timeout_seconds_fails_before_running(
      self, mock_run_pr
  ):
    self.assertEqual(
        gha_runner.main(self._env(CODEMENDER_FIND_DIFF_TIMEOUT_SECONDS="0")), 1
    )
    mock_run_pr.assert_not_called()

  def test_preflight_rejects_invalid_find_diff_timeout_seconds(self):
    host = _in_memory_host(
        _pr_event(base_sha=self._base_sha, head_sha=self._head_sha)
    )
    rc = gha_runner.run_preflight(
        self._env(CODEMENDER_FIND_DIFF_TIMEOUT_SECONDS="99999"),
        host=host,
    )
    self.assertEqual(rc, 1)
    self.assertEqual(host.emitted_outputs.get("should_run"), "false")

  @patch.object(gha_runner, "run_pr")
  def test_nul_byte_pr_comment_header_fails_before_running(self, mock_run_pr):
    self.assertEqual(
        gha_runner.main(self._env(CODEMENDER_PR_COMMENT_HEADER="bad\x00hdr")),
        1,
    )
    mock_run_pr.assert_not_called()

  def test_preflight_rejects_nul_byte_pr_comment_header(self):
    host = _in_memory_host(
        _pr_event(base_sha=self._base_sha, head_sha=self._head_sha)
    )
    rc = gha_runner.run_preflight(
        self._env(CODEMENDER_PR_COMMENT_HEADER="bad\x00hdr"),
        host=host,
    )
    self.assertEqual(rc, 1)
    self.assertEqual(host.emitted_outputs.get("should_run"), "false")

  @patch.object(gha_runner, "run_pr", return_value=0)
  def test_launcher_factory_cloudrun_default(self, mock_run_pr):
    env = self._env()
    env.pop("CODEMENDER_BACKEND", None)
    fake_cache = LocalArtifactCache(os.path.join(self._temp_dir, "fake_gcs"))
    with patch.object(
        gha_runner, "open_artifact_cache", return_value=fake_cache
    ) as mock_open:
      self.assertEqual(gha_runner.main(env), 0)

    mock_open.assert_called_once_with(
        f"gs://codemender-reports-my-gcp-project/o/r/prs/7/{self._head_sha}",
        project="my-gcp-project",
    )
    launcher = mock_run_pr.call_args.args[2]
    self.assertIsInstance(launcher, CloudRunLauncher)

  @patch.object(gha_runner, "run_pr", return_value=0)
  def test_launcher_factory_local_explicit_without_cloudrun_sdk(
      self, mock_run_pr
  ):
    env = self._env(CODEMENDER_BACKEND="local")
    with patch.dict(sys.modules, {"launcher.cloudrun": None}):
      self.assertEqual(gha_runner.main(env), 0)

    launcher = mock_run_pr.call_args.args[2]
    self.assertIsInstance(launcher, LocalDockerLauncher)
    self.assertEqual(launcher.image, "img:sha")

  @patch.object(gha_runner, "run_pr")
  def test_launcher_factory_missing_runner_image_in_local_mode_fails(
      self, mock_run_pr
  ):
    env = self._env()
    del env["CODEMENDER_RUNNER_IMAGE"]
    with patch("builtins.print") as mock_print:
      rc = gha_runner.main(env)

    self.assertEqual(rc, 1)
    mock_run_pr.assert_not_called()
    printed = " ".join(str(c.args[0]) for c in mock_print.call_args_list)
    self.assertIn(
        "Missing required environment variable CODEMENDER_RUNNER_IMAGE", printed
    )

  @patch.object(gha_runner, "run_pr", return_value=0)
  def test_launcher_factory_cloudrun_and_alias(self, mock_run_pr):
    fake_cache = LocalArtifactCache(os.path.join(self._temp_dir, "fake_gcs"))
    for backend in ("cloudrun", "cloud_run"):
      with self.subTest(backend=backend):
        mock_run_pr.reset_mock()
        env = self._env(
            CODEMENDER_BACKEND=backend,
            GOOGLE_CLOUD_PROJECT="my-gcp-project",
            GCS_TRANSIT_BUCKET="my-transit-bucket",
            CLOUD_RUN_JOB_NAME="codemender-runner",
            CLOUD_RUN_REGION="us-central1",
        )
        env.pop("CODEMENDER_RUNNER_IMAGE", None)
        with (
            patch("launcher.cloudrun.CloudRunClient") as mock_client_cls,
            patch("launcher.cloudrun.CloudRunConfig") as mock_config_cls,
            patch.object(
                gha_runner, "open_artifact_cache", return_value=fake_cache
            ),
        ):
          rc = gha_runner.main(env)
        self.assertEqual(rc, 0)
        launcher = mock_run_pr.call_args.args[2]
        self.assertIsInstance(launcher, CloudRunLauncher)
        self.assertEqual(launcher.client, mock_client_cls.return_value)
        mock_config_cls.assert_called_once_with(
            project="my-gcp-project",
            bucket="my-transit-bucket",
            job_name="codemender-runner",
            region="us-central1",
            team_id=None,
        )

  @patch.object(gha_runner, "run_pr")
  def test_launcher_factory_unsupported_backend_fails(self, mock_run_pr):
    env = self._env(CODEMENDER_BACKEND="unsupported_engine")
    with patch("builtins.print") as mock_print:
      rc = gha_runner.main(env)
    self.assertEqual(rc, 1)
    mock_run_pr.assert_not_called()
    printed = " ".join(str(c.args[0]) for c in mock_print.call_args_list)
    self.assertIn(
        "Unsupported CODEMENDER_BACKEND: 'unsupported_engine'", printed
    )

  def test_create_launcher_cloudrun_explicit_config(self):
    fake_cache = LocalArtifactCache(os.path.join(self._temp_dir, "fake_gcs"))
    env = {
        "CODEMENDER_BACKEND": "cloudrun",
        "GOOGLE_CLOUD_PROJECT": "p",
        "GCS_TRANSIT_BUCKET": "b",
        "GITHUB_REPOSITORY": "o/r",
        "GITHUB_SHA": self._head_sha,
        "GITHUB_REF_NAME": "main",
        "CLOUD_RUN_JOB_NAME": "custom-job",
        "CLOUD_RUN_REGION": "europe-west1",
        "CODEMENDER_LOG_LEVEL": "debug",
        "CODEMENDER_MAX_PARALLEL_FIXES": "6",
    }
    with patch.object(
        gha_runner, "open_artifact_cache", return_value=fake_cache
    ) as mock_open:
      launcher = gha_runner.create_launcher(env)
    mock_open.assert_called_once_with(
        gha_runner.build_gcs_cache_uri(
            "b", "o", "r", self._head_sha, branch="main"
        ),
        project="p",
    )
    self.assertIsInstance(launcher, CloudRunLauncher)
    self.assertEqual(launcher.client.config.job_name, "custom-job")
    self.assertEqual(launcher.client.config.region, "europe-west1")
    self.assertEqual(launcher.config.max_parallel, 6)

  def test_create_launcher_forwards_cm_team_id_from_its_env_only(self):
    fake_cache = LocalArtifactCache(os.path.join(self._temp_dir, "fake_gcs"))
    cases = (
        ({"CM_TEAM_ID": "acme-security"}, "acme-security"),
        ({"CM_TEAM_ID": ""}, ""),
        ({}, None),
    )
    for backend in ("local", "cloudrun"):
      for overrides, expected in cases:
        with self.subTest(backend=backend, overrides=overrides):
          env = self._env(
              CODEMENDER_BACKEND=backend,
              GITHUB_SHA=self._head_sha,
              GITHUB_REF_NAME="main",
              **overrides,
          )
          with (
              # An ambient value must not leak in: only `env` is consulted.
              patch.dict(os.environ, {"CM_TEAM_ID": "ambient-team"}),
              patch.object(
                  gha_runner, "open_artifact_cache", return_value=fake_cache
              ),
          ):
            launcher = gha_runner.create_launcher(
                env, local_cache_dir=self._temp_dir
            )
          if backend == "local":
            self.assertIsInstance(launcher, LocalDockerLauncher)
            self.assertEqual(launcher.team_id, expected)
          else:
            self.assertIsInstance(launcher, CloudRunLauncher)
            self.assertEqual(launcher.client.config.team_id, expected)

  @patch.object(gha_runner, "run_pr")
  def test_invalid_cm_team_id_fails_before_running(self, mock_run_pr):
    fake_cache = LocalArtifactCache(os.path.join(self._temp_dir, "fake_gcs"))
    for backend in ("local", "cloudrun"):
      with self.subTest(backend=backend):
        env = self._env(CODEMENDER_BACKEND=backend, CM_TEAM_ID="bad space!")
        with (
            patch.object(
                gha_runner, "open_artifact_cache", return_value=fake_cache
            ),
            patch("builtins.print") as mock_print,
        ):
          rc = gha_runner.main(env)
        self.assertEqual(rc, 1)
        printed = " ".join(str(c.args[0]) for c in mock_print.call_args_list)
        self.assertIn("::error::Invalid CM_TEAM_ID 'bad space!'", printed)
    mock_run_pr.assert_not_called()

  def test_create_launcher_forwards_models_from_env_only(self):
    fake_cache = LocalArtifactCache(os.path.join(self._temp_dir, "fake_gcs"))
    for backend in ("local", "cloudrun"):
      with self.subTest(backend=backend):
        env = self._env(
            CODEMENDER_BACKEND=backend,
            GITHUB_SHA=self._head_sha,
            GITHUB_REF_NAME="main",
            CM_MODEL="gemini-3.8-flash",
            CODEMENDER_MODEL="gemini-4-neon",
            CM_FIND_MODEL="gemini-4-hydrogen",
            CODEMENDER_FIND_MODEL="",
            CODEMENDER_VERIFY_MODEL="gemini-4-carbon-cyber-permissive",
        )
        with (
            patch.dict(os.environ, {"CM_MODEL": "ambient-model"}),
            patch.object(
                gha_runner, "open_artifact_cache", return_value=fake_cache
            ),
        ):
          launcher = gha_runner.create_launcher(
              env, local_cache_dir=self._temp_dir
          )
        self.assertEqual(
            launcher.config.models.for_command("find-diff"),
            "gemini-4-hydrogen",
        )
        self.assertEqual(
            launcher.config.models.for_command("fix"),
            "gemini-4-neon",
        )
        self.assertEqual(
            launcher.config.models.for_command("verify"),
            "gemini-4-carbon-cyber-permissive",
        )

  @patch.object(gha_runner, "run_pr")
  def test_invalid_model_fails_before_running(self, mock_run_pr):
    fake_cache = LocalArtifactCache(os.path.join(self._temp_dir, "fake_gcs"))
    for backend in ("local", "cloudrun"):
      with self.subTest(backend=backend):
        env = self._env(
            CODEMENDER_BACKEND=backend, CODEMENDER_FIND_MODEL="bad model!"
        )
        with (
            patch.object(
                gha_runner, "open_artifact_cache", return_value=fake_cache
            ),
            patch("builtins.print") as mock_print,
        ):
          rc = gha_runner.main(env)
        self.assertEqual(rc, 1)
        printed = " ".join(str(c.args[0]) for c in mock_print.call_args_list)
        self.assertIn("::error::Invalid CODEMENDER_FIND_MODEL", printed)
    mock_run_pr.assert_not_called()

  @patch.object(gha_runner, "Workflow")
  def test_preflight_rejects_invalid_model_before_verify_lock(
      self, mock_workflow
  ):
    fake_host = MagicMock()
    # 1. pull_request event fails fast in preflight
    pr_env = self._env(
        GITHUB_EVENT_NAME="pull_request",
        CODEMENDER_MODEL="bad model!",
    )
    with patch("builtins.print") as mock_print:
      rc = gha_runner.run_preflight(pr_env, host=fake_host)
    self.assertEqual(rc, 1)
    fake_host.emit_ci_outputs.assert_called_with({"should_run": "false"})
    printed = " ".join(str(c.args[0]) for c in mock_print.call_args_list)
    self.assertIn("::error::Invalid CODEMENDER_MODEL", printed)

    # 2. pull_request_review_comment fails before acquiring verify lock
    fake_host.reset_mock()
    event_path = os.path.join(self._temp_dir, "verify_event.json")
    with open(event_path, "w", encoding="utf-8") as f:
      json.dump(
          {
              "action": "created",
              "pull_request": {
                  "number": 7,
                  "head": {"repo": {"full_name": "acme/repo"}},
                  "base": {"repo": {"full_name": "acme/repo"}},
              },
              "comment": {
                  "id": 99,
                  "in_reply_to_id": 50,
                  "author_association": "MEMBER",
                  "user": {"login": "alice", "type": "User"},
                  "body": "@codemender verify",
              },
          },
          f,
      )
    verify_env = self._env(
        GITHUB_EVENT_NAME="pull_request_review_comment",
        GITHUB_EVENT_PATH=event_path,
        GITHUB_REPOSITORY="acme/repo",
        GITHUB_TOKEN="tok",
        CODEMENDER_VERIFY_MODEL="bad verify!",
    )
    with patch("builtins.print") as mock_print:
      rc = gha_runner.run_preflight(verify_env, host=fake_host)
    self.assertEqual(rc, 1)
    fake_host.emit_ci_outputs.assert_called_with({"should_run": "false"})
    mock_workflow.assert_not_called()


class TestM2FixConfigAndOrchestration(unittest.TestCase):

  def test_fix_enabled_and_max_parallel_fixes_parsing(self):
    for off in ("false", "FALSE", " 0 ", "No", "no"):
      self.assertFalse(gha_runner.fix_enabled({"CODEMENDER_FIX": off}))
    for on in ("", "true", "TRUE", "1", "yes"):
      self.assertTrue(gha_runner.fix_enabled({"CODEMENDER_FIX": on}))
    self.assertEqual(gha_runner.max_parallel_fixes({}), 4)
    self.assertEqual(
        gha_runner.max_parallel_fixes({"CODEMENDER_MAX_PARALLEL_FIXES": " 8 "}), 8
    )
    with patch("builtins.print"):
      self.assertEqual(
          gha_runner.max_parallel_fixes({"CODEMENDER_MAX_PARALLEL_FIXES": "0"}), 4
      )

  def test_run_pr_with_fixes_updates_sticky_comment_in_place(self):
    with tempfile.TemporaryDirectory() as temp_dir:
      repo_dir = os.path.join(temp_dir, "repo")
      base_sha, head_sha = _init_git_repo(repo_dir)
      cache = LocalArtifactCache(os.path.join(temp_dir, "cache"))
      out_dir = os.path.join(temp_dir, "out")
      event = _pr_event(base_sha=base_sha, head_sha=head_sha)
      host = _in_memory_host(event)
      env = dict(
          _ENV,
          CODEMENDER_FIX="true",
          CODEMENDER_MAX_PARALLEL_FIXES="3",
          GITHUB_WORKSPACE=repo_dir,
          RUNNER_TEMP=temp_dir,
      )
      diff = (
          "diff --git a/app.py b/app.py\n"
          "--- a/app.py\n"
          "+++ b/app.py\n"
          "@@ -1 +1 @@\n"
          "-x = eval(input())\n"
          "+x = 2\n"
      )
      launcher = _SimulatedLauncher(
          cache,
          sarif=_SARIF_WITH_FINDINGS,
          diff_by_fp={"fp-cwe-78-001": diff},
      )
      rc = gha_runner.run_pr(event, env, launcher, out_dir=out_dir, host=host)

      self.assertEqual(rc, 0)
      self.assertEqual(launcher.fix_calls[0]["max_workers"], 3)
      self.assertTrue(
          os.path.isfile(os.path.join(out_dir, "findings", "finding-001.sarif"))
      )
      self.assertTrue(
          os.path.isfile(os.path.join(out_dir, "fixes", "finding-001.diff"))
      )
      self.assertGreaterEqual(len(host.summaries), 2)
      self.assertEqual(
          host.latest_security_gate.state, SecurityGateState.FAILURE
      )

  def test_run_pr_fixes_disabled_sets_security_gate_failure(self):
    with tempfile.TemporaryDirectory() as temp_dir:
      repo_dir = os.path.join(temp_dir, "repo")
      base_sha, head_sha = _init_git_repo(repo_dir)
      cache = LocalArtifactCache(os.path.join(temp_dir, "cache"))
      event = _pr_event(base_sha=base_sha, head_sha=head_sha)
      host = _in_memory_host(event)
      launcher = _SimulatedLauncher(cache, sarif=_SARIF_WITH_FINDINGS)
      env = dict(
          _ENV,
          CODEMENDER_FIX="false",
          GITHUB_WORKSPACE=repo_dir,
          RUNNER_TEMP=temp_dir,
      )
      rc = gha_runner.run_pr(event, env, launcher, host=host)

    self.assertEqual(rc, 0)
    self.assertEqual(launcher.fix_calls, [])
    self.assertEqual(
        host.latest_security_gate.state, SecurityGateState.FAILURE
    )


# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0002
# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0007
class TestWorkflowConfigGuard(unittest.TestCase):

  def _git_root(self) -> str:
    cur = _REPO_ROOT
    while True:
      if os.path.isdir(os.path.join(cur, ".github", "workflows")):
        return cur
      parent = os.path.dirname(cur)
      if parent == cur:
        return _REPO_ROOT
      cur = parent

  def test_cm_merge_scan_check_config_behavior(self):
    workflow_path = os.path.join(
        self._git_root(), ".github", "workflows", "codemender-cicd-scan.yml"
    )
    with open(workflow_path, "r", encoding="utf-8") as f:
      content = f.read()

    self.assertIn(
        "github.event.pull_request.head.repo.full_name == github.repository",
        content,
    )
    self.assertNotIn("workflow_call", content)
    umbrella_root = next(
        (
            p
            for p in Path(_REPO_ROOT).parents
            if (p / ".github" / "workflows" / "codemender-cicd-scan.yml").is_file()
        ),
        None,
    )
    if umbrella_root is not None:
      root_wf = (
          umbrella_root / ".github" / "workflows" / "codemender-cicd-scan.yml"
      ).read_text(encoding="utf-8")
      self.assertIn("github.event_name == 'workflow_call'", root_wf)

    import re
    import subprocess
    import textwrap

    match = re.search(
        r"- name: Check CodeMender configuration\n(.*?)(?=\n      - |\Z)",
        content,
        re.DOTALL,
    )
    self.assertIsNotNone(match, "Check CodeMender configuration step not found")
    run_match = re.search(
        r"        run: \|\n((?:          .*\n?)+)", match.group(1)
    )
    self.assertIsNotNone(run_match, "run: | block not found in check-config")
    run_script = textwrap.dedent(run_match.group(1))

    with tempfile.TemporaryDirectory() as tmp:
      # 1. Unconfigured repository (missing credentials): exits 0, emits notice, sets configured=false
      for missing_case in (
          {"GCP_PROJECT_ID": "", "GCP_WIF_PROVIDER": "p", "GCP_SERVICE_ACCOUNT": "sa"},
          {"GCP_PROJECT_ID": "proj", "GCP_WIF_PROVIDER": "   ", "GCP_SERVICE_ACCOUNT": "sa"},
          {"GCP_PROJECT_ID": "proj", "GCP_WIF_PROVIDER": "p", "GCP_SERVICE_ACCOUNT": ""},
      ):
        with self.subTest(env_vars=missing_case):
          gh_out = os.path.join(tmp, "gh_out_unconfigured.txt")
          with open(gh_out, "w", encoding="utf-8"):
            pass
          env = dict(os.environ, GITHUB_OUTPUT=gh_out, **missing_case)
          res = subprocess.run(
              ["bash", "-c", run_script],
              env=env,
              capture_output=True,
              text=True,
              check=False,
          )
          self.assertEqual(res.returncode, 0, msg=res.stderr)
          self.assertIn("::notice::", res.stdout)
          with open(gh_out, "r", encoding="utf-8") as f:
            self.assertEqual(f.read().strip(), "configured=false")

      # 2. Configured repository (all credentials present): exits 0, sets configured=true
      gh_out_ok = os.path.join(tmp, "gh_out_configured.txt")
      with open(gh_out_ok, "w", encoding="utf-8"):
        pass
      env_ok = dict(
          os.environ,
          GITHUB_OUTPUT=gh_out_ok,
          GCP_PROJECT_ID="my-project",
          GCP_WIF_PROVIDER="projects/123/locations/global/workloadIdentityPools/p/providers/prov",
          GCP_SERVICE_ACCOUNT="cm@my-project.iam.gserviceaccount.com",
      )
      res_ok = subprocess.run(
          ["bash", "-c", run_script],
          env=env_ok,
          capture_output=True,
          text=True,
          check=False,
      )
      self.assertEqual(res_ok.returncode, 0, msg=res_ok.stderr)
      with open(gh_out_ok, "r", encoding="utf-8") as f:
        self.assertEqual(f.read().strip(), "configured=true")

  def test_cm_github_entrypoint_and_pyproject_contract(self):
    """Verify repohost.github.__main__.main delegates to gha_runner.main and pyproject.toml contract (GitHub Component Specification)."""
    with patch.object(gha_runner, "main", return_value=0) as mock_main:
      rc = github_main.main({"GITHUB_EVENT_NAME": "push"})
    self.assertEqual(rc, 0)
    mock_main.assert_called_once_with({"GITHUB_EVENT_NAME": "push"})

    pyproject_path = os.path.join(_REPO_ROOT, "packages", "repohost", "pyproject.toml")
    with open(pyproject_path, "rb") as f:
      pyproject = tomllib.load(f)
    deps = pyproject.get("project", {}).get("dependencies", [])
    self.assertIn("codemender-launcher", deps)
    scripts = pyproject.get("project", {}).get("scripts", {})
    self.assertEqual(scripts.get("cm-github"), "repohost.github.__main__:main")

  def test_composite_actions_and_workflow_contracts(self):
    """Verify composite action manifests and workflow template contracts (GitHub Component Specification)."""
    cloudrun_action_path = os.path.join(
        _REPO_ROOT, ".github", "actions", "codemender", "action.yml"
    )
    local_action_path = os.path.join(
        _REPO_ROOT, ".github", "actions", "codemender-local", "action.yml"
    )
    workflow_path = os.path.join(
        self._git_root(), ".github", "workflows", "codemender-cicd-scan.yml"
    )

    with open(cloudrun_action_path, "r", encoding="utf-8") as f:
      cloudrun_yml = f.read()
    with open(local_action_path, "r", encoding="utf-8") as f:
      local_yml = f.read()
    with open(workflow_path, "r", encoding="utf-8") as f:
      workflow_yml = f.read()

    # Neither action defines a `backend:` input under `inputs:`
    self.assertNotRegex(cloudrun_yml, r"(?m)^  backend\s*:")
    self.assertNotRegex(local_yml, r"(?m)^  backend\s*:")

    # .github/actions/codemender/action.yml contract
    self.assertRegex(cloudrun_yml, r"(?m)^  max_parallel_fixes\s*:")
    self.assertIn("CODEMENDER_MAX_PARALLEL_FIXES", cloudrun_yml)
    self.assertRegex(
        cloudrun_yml, r'CODEMENDER_BACKEND:\s*["\']cloudrun["\']'
    )
    self.assertIn('"${PKG_DIR}/launcher[cloudrun]"', cloudrun_yml)
    self.assertIn("cm-github", cloudrun_yml)
    self.assertNotIn("gha_runner.py", cloudrun_yml)
    self.assertNotIn("requirements.txt", cloudrun_yml)
    self.assertNotIn("docker pull", cloudrun_yml)
    self.assertNotIn("runsc", cloudrun_yml)

    # .github/actions/codemender-local/action.yml contract
    self.assertRegex(local_yml, r"(?m)^  runner_image\s*:")
    self.assertRegex(local_yml, r"(?m)^  max_parallel_fixes\s*:")
    self.assertRegex(local_yml, r'CODEMENDER_BACKEND:\s*["\']local["\']')
    self.assertIn('"${PKG_DIR}/launcher"', local_yml)
    self.assertNotIn("launcher[cloudrun]", local_yml)
    self.assertIn("cm-github", local_yml)
    self.assertNotIn("gha_runner.py", local_yml)
    self.assertNotIn("requirements.txt", local_yml)

    # Neither action directory contains a requirements.txt
    self.assertFalse(
        os.path.exists(
            os.path.join(
                _REPO_ROOT, ".github", "actions", "codemender", "requirements.txt"
            )
        )
    )
    self.assertFalse(
        os.path.exists(
            os.path.join(
                _REPO_ROOT,
                ".github",
                "actions",
                "codemender-local",
                "requirements.txt",
            )
        )
    )

    # .github/workflows/cm-merge-scan.yml does not pass `backend:` in `with:`
    self.assertNotRegex(workflow_yml, r"(?m)^\s*#?\s*backend\s*:")

    # Governing: docs/openspec/specs/tech/components/github/spec.md#req-0008
    # Workflow and composite actions use only `@codemender verify`, not legacy aliases.
    self.assertIn(
        "contains(github.event.comment.body, '@codemender verify')",
        workflow_yml,
    )
    for manifest_yml in (workflow_yml, cloudrun_yml, local_yml):
      self.assertNotIn("@cm-runner", manifest_yml)
      self.assertNotIn("@codemender-runner", manifest_yml)


class TestM3OnDemandVerify(unittest.TestCase):

  def setUp(self):
    super().setUp()
    self._temp_dir = tempfile.mkdtemp(prefix="gha-verify-test-")
    self._repo_dir = os.path.join(self._temp_dir, "repo")
    self._base_sha, self._head_sha = _init_git_repo(self._repo_dir)
    self._cache = LocalArtifactCache(os.path.join(self._temp_dir, "cache"))
    self._host = _in_memory_host(
        _pr_event(base_sha=self._base_sha, head_sha=self._head_sha)
    )
    self._out_file = os.path.join(self._temp_dir, "github_output.txt")
    self._event_file = os.path.join(self._temp_dir, "event.json")

  def tearDown(self):
    shutil.rmtree(self._temp_dir, ignore_errors=True)
    super().tearDown()

  def _write_event(self, body="@codemender verify", assoc="MEMBER", parent_id=100):
    event = {
        "action": "created",
        "pull_request": {
            "number": 7,
            "head": {"sha": self._head_sha, "repo": {"full_name": "o/r"}},
            "base": {"sha": self._base_sha, "repo": {"full_name": "o/r"}},
        },
        "comment": {
            "id": 200,
            "in_reply_to_id": parent_id,
            "body": body,
            "author_association": assoc,
            "user": {"login": "alice", "type": "User"},
        },
    }
    with open(self._event_file, "w", encoding="utf-8") as f:
      json.dump(event, f)
    return event

  def _env(self, **overrides):
    env = dict(
        _ENV,
        GITHUB_EVENT_NAME="pull_request_review_comment",
        GITHUB_EVENT_PATH=self._event_file,
        GITHUB_WORKSPACE=self._repo_dir,
        GITHUB_OUTPUT=self._out_file,
        RUNNER_TEMP=self._temp_dir,
    )
    env.update(overrides)
    return env

  def _read_outputs(self):
    if not os.path.isfile(self._out_file):
      return {}
    out = {}
    with open(self._out_file, encoding="utf-8") as f:
      for line in f:
        if "=" in line:
          k, v = line.rstrip("\n").split("=", 1)
          out[k] = v
    return out

  def test_is_fork_pr_handles_fork_and_deleted_fork_repo(self):
    self.assertFalse(
        gha_runner.is_fork_pr({
            "pull_request": {
                "head": {"repo": {"full_name": "o/r"}},
                "base": {"repo": {"full_name": "o/r"}},
            }
        })
    )
    self.assertTrue(
        gha_runner.is_fork_pr({
            "pull_request": {
                "head": {"repo": {"full_name": "fork/r"}},
                "base": {"repo": {"full_name": "o/r"}},
            }
        })
    )
    self.assertTrue(
        gha_runner.is_fork_pr({
            "pull_request": {
                "head": {"repo": None},
                "base": {"repo": {"full_name": "o/r"}},
            }
        })
    )

  def test_preflight_gates_auth_dedup_single_pass_and_concurrency_cap(self):
    bot_parent = Comment(
        comment_id="100",
        url="https://github.com/o/r/pull/7#discussion_r100",
        finding_id=_FP_SAMPLE,
        kind="suggestion",
        body=f"{finding_tag(_FP_SAMPLE)}\nFix for CWE-78",
        is_bot_comment=True,
    )
    human_parent = Comment(
        comment_id="100",
        url="https://github.com/o/r/pull/7#discussion_r100",
        finding_id=_FP_SAMPLE,
        kind="suggestion",
        body=f"{finding_tag(_FP_SAMPLE)}\nSpoofed",
        is_bot_comment=False,
    )

    # 1. Unauthorized contributor and non-verify comments make 0 list calls.
    for body, assoc in (
        ("@codemender verify", "CONTRIBUTOR"),
        ("@alice please verify", "MEMBER"),
        ("@cm-runner verify", "MEMBER"),
    ):
      host = _in_memory_host(existing_comments=[bot_parent])
      self._write_event(body=body, assoc=assoc)
      with patch.object(
          host, "list_existing_comments", wraps=host.list_existing_comments
      ) as spy_list:
        self.assertEqual(gha_runner.run_preflight(self._env(), host=host), 0)
        spy_list.assert_not_called()
      self.assertEqual(host.emitted_outputs.get("should_run"), "false")
      self.assertEqual(host.reactions, ())

    # 1b. Non-bot parent comment with spoofed finding tag is skipped.
    host_spoof = _in_memory_host(existing_comments=[human_parent])
    self._write_event(assoc="MEMBER")
    self.assertEqual(gha_runner.run_preflight(self._env(), host=host_spoof), 0)
    self.assertEqual(host_spoof.emitted_outputs.get("should_run"), "false")
    self.assertEqual(host_spoof.reactions, ())

    # 2. Authorized member on bot parent comment acquires lock in 1 list call.
    host_ok = _in_memory_host(existing_comments=[bot_parent])
    with patch.object(
        host_ok, "list_existing_comments", wraps=host_ok.list_existing_comments
    ) as spy_list:
      self.assertEqual(gha_runner.run_preflight(self._env(), host=host_ok), 0)
      spy_list.assert_called_once_with()
    self.assertEqual(host_ok.emitted_outputs.get("should_run"), "true")
    self.assertTrue(host_ok.emitted_outputs.get("verify_reply_id"))
    self.assertEqual(host_ok.reactions, (("200", "eyes"),))

    # 3. Active fresh in-progress lock skips without reacting or replying.
    now = datetime.datetime.now(datetime.timezone.utc)
    host_locked = _in_memory_host(
        existing_comments=[
            bot_parent,
            Comment(
                comment_id="301",
                url="https://c/301",
                finding_id=_FP_SAMPLE,
                kind="reply",
                body=f"{verify_tag('in-progress', _FP_SAMPLE)}\nWorking",
                is_bot_comment=True,
                created_at=now,
                updated_at=now,
            ),
        ]
    )
    self.assertEqual(gha_runner.run_preflight(self._env(), host=host_locked), 0)
    self.assertEqual(host_locked.emitted_outputs.get("should_run"), "false")
    self.assertEqual(host_locked.replies, ())

    # 4. Already-completed verdicts (DISMISSED, VERIFIED, OPEN) are rejected
    #    with an eyes reaction and thread reply linking to the existing verdict.
    for verdict in ("DISMISSED", "VERIFIED", "OPEN"):
      with self.subTest(verdict=verdict):
        host_done = _in_memory_host(
            existing_comments=[
                bot_parent,
                Comment(
                    comment_id="301",
                    url="https://github.com/o/r/pull/7#discussion_r301",
                    finding_id=_FP_SAMPLE,
                    kind="reply",
                    body=f"{verify_tag('done', _FP_SAMPLE, verdict)}\nDone",
                    is_bot_comment=True,
                ),
            ]
        )
        self.assertEqual(gha_runner.run_preflight(self._env(), host=host_done), 0)
        self.assertEqual(host_done.emitted_outputs.get("should_run"), "false")
        self.assertEqual(host_done.reactions, (("200", "eyes"),))
        self.assertEqual(len(host_done.replies), 1)
        self.assertEqual(host_done.replies[0][0], "100")
        self.assertIn(f"already verified (`{verdict}`)", host_done.replies[0][1])
        self.assertIn(
            "https://github.com/o/r/pull/7#discussion_r301",
            host_done.replies[0][1],
        )

    # 5. Concurrency cap (MAX_CONCURRENT_VERIFIES = 4) blocks 5th active verify
    #    with an eyes reaction and thread reply advising retry.
    host_cap = _in_memory_host(
        existing_comments=[bot_parent]
        + [
            Comment(
                comment_id=str(400 + i),
                url=f"https://github.com/o/r/pull/7#discussion_r{400 + i}",
                finding_id=f"f{i:011d}",
                kind="reply",
                body=f"{verify_tag('in-progress', f'f{i:011d}')}\nWorking",
                is_bot_comment=True,
                created_at=now,
                updated_at=now,
            )
            for i in range(gha_runner.MAX_CONCURRENT_VERIFIES)
        ]
    )
    self.assertEqual(gha_runner.run_preflight(self._env(), host=host_cap), 0)
    self.assertEqual(host_cap.emitted_outputs.get("should_run"), "false")
    self.assertEqual(host_cap.reactions, (("200", "eyes"),))
    self.assertEqual(len(host_cap.replies), 1)
    self.assertEqual(host_cap.replies[0][0], "100")
    self.assertIn("Maximum concurrent verifications", host_cap.replies[0][1])

  def test_run_verify_reconstructs_sarif_posts_verdict_and_exports(self):
    event = self._write_event()
    parent = Comment(
        comment_id="100",
        url="https://github.com/o/r/pull/7#discussion_r100",
        finding_id=_FP_SAMPLE,
        kind="suggestion",
        body=(
            f"{finding_tag(_FP_SAMPLE)}\n"
            "**CodeMender fix for finding 1:** 🔴 High / Critical · `CWE-78`"
        ),
        is_bot_comment=True,
    )
    host = _in_memory_host(event, existing_comments=[parent])
    verified_doc = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "CodeMender"}},
            "results": [{
                "ruleId": "CWE-78",
                "level": "error",
                "message": {"text": "Cmd Inj"},
                "properties": {
                    "status": "DISMISSED",
                    "dismiss_reason": "Input is sanitized upstream.",
                },
            }],
        }],
    }
    launcher = _SimulatedLauncher(self._cache, verify_doc=verified_doc)
    out_dir = os.path.join(self._temp_dir, "out")

    rc = gha_runner.run_verify(
        event,
        self._env(CODEMENDER_VERIFY_REPLY_ID="301"),
        launcher,
        out_dir=out_dir,
        host=host,
        store=InMemoryArtifactStore(),
    )
    self.assertEqual(rc, 0)
    self.assertEqual(host.emitted_outputs.get("dismissed"), "true")
    self.assertTrue(
        os.path.isfile(
            os.path.join(out_dir, "verified", f"finding-{_FP_SAMPLE}.sarif")
        )
    )
    self.assertEqual(len(host.replies), 1)
    self.assertIn(
        verify_tag("done", _FP_SAMPLE, "DISMISSED"), host.replies[0][1]
    )
    self.assertIn("Input is sanitized upstream.", host.replies[0][1])

  def test_run_verify_handled_failure_and_cancellation_release_lock_and_exit_0(
      self,
  ):
    event = self._write_event()
    parent = Comment(
        comment_id="100",
        url="https://github.com/o/r/pull/7#discussion_r100",
        finding_id=_FP_SAMPLE,
        kind="suggestion",
        body=f"{finding_tag(_FP_SAMPLE)}\nFix",
        is_bot_comment=True,
    )

    # 1. Handled verification worker failure posts failed tag and exits 0.
    host_fail = _in_memory_host(event, existing_comments=[parent])
    rc_fail = gha_runner.run_verify(
        event,
        self._env(CODEMENDER_VERIFY_REPLY_ID="301"),
        _SimulatedLauncher(self._cache, fail_verify=True),
        host=host_fail,
        store=InMemoryArtifactStore(),
    )
    self.assertEqual(rc_fail, 0)
    self.assertEqual(host_fail.emitted_outputs.get("dismissed"), "false")
    self.assertEqual(len(host_fail.replies), 1)
    self.assertIn(verify_tag("failed", _FP_SAMPLE), host_fail.replies[0][1])

    # 2. Escaped KeyboardInterrupt stops launcher, posts failed reply, exits 0.
    host_cancel = _in_memory_host(event, existing_comments=[parent])
    launcher_cancel = _SimulatedLauncher(self._cache)
    with patch.object(
        gha_runner.Workflow, "run_verify", side_effect=KeyboardInterrupt
    ):
      rc_cancel = gha_runner.run_verify(
          event,
          self._env(CODEMENDER_VERIFY_REPLY_ID="301"),
          launcher_cancel,
          host=host_cancel,
          store=InMemoryArtifactStore(),
      )
    self.assertEqual(rc_cancel, 0)
    self.assertEqual(launcher_cancel.stop_calls, 1)
    self.assertEqual(host_cancel.emitted_outputs.get("dismissed"), "false")
    self.assertEqual(len(host_cancel.replies), 1)
    self.assertEqual(host_cancel.replies[0][0], "100")
    self.assertIn(verify_tag("failed", _FP_SAMPLE), host_cancel.replies[0][1])
    self.assertIn("cancelled", host_cancel.replies[0][1].lower())

    # 3. Escaped KeyboardInterrupt exits 1 if failure reply cannot be posted.
    host_cancel_err = _in_memory_host(event, existing_comments=[parent])
    with (
        patch.object(
            gha_runner.Workflow, "run_verify", side_effect=KeyboardInterrupt
        ),
        patch.object(
            host_cancel_err,
            "reply_to_comment",
            side_effect=RepoHostError("API down"),
        ),
    ):
      rc_cancel_err = gha_runner.run_verify(
          event,
          self._env(CODEMENDER_VERIFY_REPLY_ID="301"),
          _SimulatedLauncher(self._cache),
          host=host_cancel_err,
          store=InMemoryArtifactStore(),
      )
    self.assertEqual(rc_cancel_err, 1)

    # 4. Unposted failure reply (reply_posted=False) still exits 1.
    host_reply_err = _in_memory_host(event, existing_comments=[parent])
    with patch.object(
        host_reply_err,
        "reply_to_comment",
        side_effect=RepoHostError("API down"),
    ):
      rc_reply_err = gha_runner.run_verify(
          event,
          self._env(CODEMENDER_VERIFY_REPLY_ID="301"),
          _SimulatedLauncher(self._cache, fail_verify=True),
          host=host_reply_err,
          store=InMemoryArtifactStore(),
      )
    self.assertEqual(rc_reply_err, 1)

  def test_run_verify_cold_local_cache_stages_bundle_for_real_worker(self):
    """Real Worker run_task succeeds on cold LocalArtifactCache via #189."""
    from codemender.cm import CmAdapter  # pylint: disable=import-outside-toplevel
    from codemender.runner.commands import init as init_cmd  # pylint: disable=import-outside-toplevel
    from codemender.runner.commands import verify as verify_cmd  # pylint: disable=import-outside-toplevel
    from launcher.worker import Worker  # pylint: disable=import-outside-toplevel

    cold_cache = LocalArtifactCache(os.path.join(self._temp_dir, "cold_cache"))
    worker_work = os.path.join(self._temp_dir, "worker_work")
    self.assertFalse(cold_cache.exists("shared/repo.bundle"))
    adapter = CmAdapter("/fake/bin/cm")
    adapter._version = "0.9.0"  # pylint: disable=protected-access

    class _RealWorkerLauncher(Launcher):

      def _dispatch_worker(self, task_id, timeout_seconds=None):
        del timeout_seconds
        return Worker(
            cache=cold_cache, work_dir=worker_work, adapter=adapter
        ).run_task(task_id)

    observed_files = []

    def _fake_verify(cfg, cm_adapter, emitter=None):
      del cm_adapter, emitter
      observed_files.append((cfg.repo / "app.py").is_file())
      cfg.out.mkdir(parents=True, exist_ok=True)
      verified = {
          "version": "2.1.0",
          "runs": [{
              "tool": {"driver": {"name": "CodeMender"}},
              "results": [{
                  "ruleId": "CWE-78",
                  "level": "error",
                  "message": {"text": "Cmd Inj"},
                  "properties": {
                      "status": "DISMISSED",
                      "dismiss_reason": "Verified on real bundle.",
                  },
              }],
          }],
      }
      (cfg.out / cfg.sarif_file_name).write_text(
          json.dumps(verified), encoding="utf-8"
      )
      return 0

    event = self._write_event()
    parent = Comment(
        comment_id="100",
        url="https://github.com/o/r/pull/7#discussion_r100",
        finding_id=_FP_SAMPLE,
        kind="suggestion",
        body=f"{finding_tag(_FP_SAMPLE)}\nFix",
        is_bot_comment=True,
    )
    host = _in_memory_host(event, existing_comments=[parent])
    store = InMemoryArtifactStore(
        findings_sarif={_FP_SAMPLE: _SARIF_WITH_FINDINGS},
        default_change_id="7",
    )
    out_dir = os.path.join(self._temp_dir, "cold_out")
    with (
        patch.object(init_cmd, "run", return_value=0),
        patch.object(verify_cmd, "run", side_effect=_fake_verify),
    ):
      rc = gha_runner.main(
          self._env(
              CODEMENDER_VERIFY_REPLY_ID="301", CODEMENDER_OUT_DIR=out_dir
          ),
          argv=[],
          host=host,
          store=store,
          launcher=_RealWorkerLauncher(cache=cold_cache),
      )

    self.assertEqual(rc, 0)
    self.assertTrue(cold_cache.exists("shared/repo.bundle"))
    self.assertEqual(observed_files, [True])
    self.assertEqual(host.emitted_outputs.get("dismissed"), "true")
    self.assertTrue(
        os.path.isfile(
            os.path.join(out_dir, "verified", f"finding-{_FP_SAMPLE}.sarif")
        )
    )

  @patch.object(gha_runner, "safe_git_run")
  def test_preflight_pull_request_verifies_base_commit_present(self, mock_git):
    mock_git.return_value = subprocess.CompletedProcess(args=[], returncode=0)
    env = self._env(GITHUB_EVENT_NAME="pull_request", BASE_SHA=_BASE_SHA)
    rc = gha_runner.run_preflight(env)
    self.assertEqual(rc, 0)
    self.assertEqual(self._read_outputs().get("should_run"), "true")
    mock_git.assert_called_once_with(
        ["cat-file", "-e", f"{_BASE_SHA}^{{commit}}"],
        cwd=self._repo_dir,
        check=False,
    )

  @patch.object(gha_runner, "safe_git_run")
  def test_preflight_pull_request_fetches_missing_base_commit(self, mock_git):
    # First cat-file fails, subsequent fetch succeeds
    mock_git.side_effect = [
        subprocess.CompletedProcess(args=[], returncode=1),
        subprocess.CompletedProcess(args=[], returncode=0),
    ]
    env = self._env(GITHUB_EVENT_NAME="pull_request", BASE_SHA=_BASE_SHA)
    rc = gha_runner.run_preflight(env)
    self.assertEqual(rc, 0)
    self.assertEqual(self._read_outputs().get("should_run"), "true")
    self.assertEqual(mock_git.call_count, 2)
    mock_git.assert_any_call(
        ["fetch", "--no-tags", "--depth=1", "origin", _BASE_SHA],
        cwd=self._repo_dir,
        check=False,
    )

  @patch.object(gha_runner, "safe_git_run")
  def test_preflight_pull_request_fails_when_base_commit_unreachable(self, mock_git):
    # Both cat-file and fetch fail
    mock_git.side_effect = [
        subprocess.CompletedProcess(args=[], returncode=1),
        subprocess.CompletedProcess(args=[], returncode=1),
    ]
    env = self._env(GITHUB_EVENT_NAME="pull_request", BASE_SHA=_BASE_SHA)
    rc = gha_runner.run_preflight(env)
    self.assertEqual(rc, 1)
    self.assertEqual(self._read_outputs().get("should_run"), "false")

  def test_preflight_pull_request_rejects_flag_like_base_sha(self):
    env = self._env(GITHUB_EVENT_NAME="pull_request", BASE_SHA="--upload-pack=evil")
    self.assertEqual(gha_runner.run_preflight(env), 1)
    self.assertEqual(self._read_outputs().get("should_run"), "false")

  def test_preflight_pull_request_no_base_sha_succeeds(self):
    env = self._env(GITHUB_EVENT_NAME="pull_request")
    rc = gha_runner.run_preflight(env)
    self.assertEqual(rc, 0)
    self.assertEqual(self._read_outputs().get("should_run"), "true")

  def test_main_chmods_credentials_file_if_present(self):
    creds_file = os.path.join(self._temp_dir, "fake_creds.json")
    with open(creds_file, "w", encoding="utf-8") as f:
      f.write("{}")
    os.chmod(creds_file, 0o600)
    env = self._env(
        GITHUB_EVENT_NAME="other_event",
        GOOGLE_GHA_CREDS_PATH=creds_file,
    )
    gha_runner.main(env)
    self.assertEqual(os.stat(creds_file).st_mode & 0o777, 0o644)


class TestGhaRunnerRepoHostWiring(unittest.TestCase):
  """Unit tests for RepoHost dependency injection into gha_runner."""

  def setUp(self):
    super().setUp()
    self._temp_dir = tempfile.mkdtemp(prefix="repohost-wiring-test-")
    self._workspace = os.path.join(self._temp_dir, "workspace")
    self._base_sha, self._head_sha = _init_git_repo(self._workspace)
    self._cache = LocalArtifactCache(os.path.join(self._temp_dir, "cache"))
    self._output_file = os.path.join(self._temp_dir, "outputs")
    with open(self._output_file, "w", encoding="utf-8") as f:
      f.write("")
    self._event_file = os.path.join(self._temp_dir, "event.json")
    with open(self._event_file, "w", encoding="utf-8") as f:
      json.dump(
          _pr_event(base_sha=self._base_sha, head_sha=self._head_sha), f
      )
    self._env = dict(
        _ENV,
        GITHUB_EVENT_PATH=self._event_file,
        GITHUB_WORKSPACE=self._workspace,
        GITHUB_OUTPUT=self._output_file,
        RUNNER_TEMP=self._temp_dir,
    )

  def tearDown(self):
    shutil.rmtree(self._temp_dir, ignore_errors=True)
    super().tearDown()

  def test_run_pr_clean_scan_wires_repohost_summary_and_gate(self):
    host = InMemoryRepoHost(
        change_context=ChangeContext(
            repo_id="o/r",
            change_id="7",
            base_sha=self._base_sha,
            head_sha=self._head_sha,
            base_ref="main",
            head_ref="feat",
        )
    )
    launcher = _SimulatedLauncher(self._cache)
    rc = gha_runner.run_pr(
        _pr_event(base_sha=self._base_sha, head_sha=self._head_sha),
        self._env,
        launcher,
        host=host,
    )
    self.assertEqual(rc, 0)
    self.assertIsNotNone(host.current_summary)
    self.assertEqual(
        host.latest_security_gate.state, SecurityGateState.SUCCESS
    )

  def test_run_pr_findings_fix_disabled_wires_security_gate_failure(self):
    host = InMemoryRepoHost(
        change_context=ChangeContext(
            repo_id="o/r",
            change_id="7",
            base_sha=self._base_sha,
            head_sha=self._head_sha,
            base_ref="main",
            head_ref="feat",
        )
    )
    launcher = _SimulatedLauncher(self._cache, sarif=_SARIF_WITH_FINDINGS)
    env = dict(self._env, CODEMENDER_FIX="false")
    rc = gha_runner.run_pr(
        _pr_event(base_sha=self._base_sha, head_sha=self._head_sha),
        env,
        launcher,
        host=host,
    )
    self.assertEqual(rc, 0)
    self.assertIn("CWE-78", host.current_summary or "")
    self.assertEqual(
        host.latest_security_gate.state, SecurityGateState.FAILURE
    )

  def test_run_pr_wires_change_context_shas_to_launcher(self):
    host = InMemoryRepoHost(
        change_context=ChangeContext(
            repo_id="custom/repo",
            change_id="99",
            base_sha=self._base_sha,
            head_sha=self._head_sha,
            base_ref="main",
            head_ref="feature",
        )
    )
    launcher = _SimulatedLauncher(self._cache)
    rc = gha_runner.run_pr(
        _pr_event(base_sha=self._base_sha, head_sha=self._head_sha),
        self._env,
        launcher,
        host=host,
    )
    self.assertEqual(rc, 0)
    self.assertEqual(launcher.find_calls[0]["base_ref"], self._base_sha)

  @patch("subprocess.run")
  def test_run_preflight_wires_repohost_emit_ci_outputs(self, mock_run):
    mock_run.return_value = subprocess.CompletedProcess(args=[], returncode=0)
    host = InMemoryRepoHost()
    env = dict(self._env, GITHUB_EVENT_NAME="pull_request")
    rc = gha_runner.run_preflight(env, host=host)
    self.assertEqual(rc, 0)
    self.assertEqual(host.emitted_outputs.get("should_run"), "true")

  def test_run_preflight_skips_non_pr_and_emits_output(self):
    host = InMemoryRepoHost()
    env = dict(self._env, GITHUB_EVENT_NAME="push")
    rc = gha_runner.run_preflight(env, host=host)
    self.assertEqual(rc, 0)
    self.assertEqual(host.emitted_outputs.get("should_run"), "false")

  def test_run_preflight_wires_repohost_add_reaction(self):
    parent = Comment(
        comment_id="100",
        url="https://github.com/o/r/pull/7#discussion_r100",
        finding_id=_FP_SAMPLE,
        kind="suggestion",
        body=f"{finding_tag(_FP_SAMPLE)}\nFix",
        is_bot_comment=True,
    )
    temp_dir = tempfile.mkdtemp(prefix="preflight-react-")
    event_file = os.path.join(temp_dir, "event.json")
    event = {
        "action": "created",
        "pull_request": {"number": 7},
        "comment": {
            "id": 555,
            "in_reply_to_id": 100,
            "body": "@codemender verify",
            "author_association": "MEMBER",
            "user": {"login": "alice", "type": "User"},
        },
    }
    with open(event_file, "w", encoding="utf-8") as f:
      json.dump(event, f)
    host = InMemoryRepoHost(existing_comments=[parent])
    env = dict(
        self._env,
        GITHUB_EVENT_NAME="pull_request_review_comment",
        GITHUB_EVENT_PATH=event_file,
    )
    try:
      rc = gha_runner.run_preflight(env, host=host)
      self.assertEqual(rc, 0)
      self.assertIn(("555", "eyes"), host.reactions)
    finally:
      shutil.rmtree(temp_dir, ignore_errors=True)

  @patch.object(gha_runner, "run_pr", return_value=0)
  def test_main_cli_passes_injected_host_to_run_pr(self, mock_run_pr):
    host = InMemoryRepoHost()
    rc = gha_runner.main(self._env, host=host)
    self.assertEqual(rc, 0)
    mock_run_pr.assert_called_once()
    self.assertIs(mock_run_pr.call_args.kwargs.get("host"), host)

  @patch.object(gha_runner, "main", return_value=0)
  def test_github_main_forwards_host_to_gha_runner(self, mock_main):
    host = InMemoryRepoHost()
    rc = github_main.main(self._env, host=host)
    self.assertEqual(rc, 0)
    mock_main.assert_called_once_with(self._env, host=host)

  def test_run_verify_wires_repohost_reply_to_comment(self):
    parent = Comment(
        comment_id="100",
        url="https://github.com/o/r/pull/7#discussion_r100",
        finding_id=_FP_SAMPLE,
        kind="suggestion",
        body=f"{finding_tag(_FP_SAMPLE)}\n**CodeMender fix for finding 1:** `CWE-78`",
        is_bot_comment=True,
    )
    host = _in_memory_host(
        _pr_event(base_sha=self._base_sha, head_sha=self._head_sha),
        existing_comments=[parent],
    )
    event = {
        "action": "created",
        "pull_request": {"number": 7},
        "comment": {
            "id": 200,
            "in_reply_to_id": 100,
            "body": "@codemender verify",
        },
    }
    launcher = _SimulatedLauncher(self._cache)
    out_dir = os.path.join(self._temp_dir, "verify_out")
    rc = gha_runner.run_verify(
        event,
        self._env,
        launcher,
        out_dir=out_dir,
        host=host,
        store=InMemoryArtifactStore(),
    )
    self.assertEqual(rc, 0)
    self.assertGreaterEqual(len(host.replies), 2)
    self.assertEqual(host.replies[0][0], "100")
    self.assertIn(verify_tag("in-progress", _FP_SAMPLE), host.replies[0][1])
    self.assertIn(verify_tag("done", _FP_SAMPLE, "VERIFIED"), host.replies[-1][1])

  def test_run_verify_uses_artifact_store_when_available(self):
    parent = Comment(
        comment_id="100",
        url="https://github.com/o/r/pull/7#discussion_r100",
        finding_id=_FP_SAMPLE,
        kind="suggestion",
        body=f"{finding_tag(_FP_SAMPLE)}\nFix",
        is_bot_comment=True,
    )
    host = _in_memory_host(
        _pr_event(base_sha=self._base_sha, head_sha=self._head_sha),
        existing_comments=[parent],
    )
    store = InMemoryArtifactStore()
    canonical_sarif = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "CodeMenderCanonical"}},
            "results": [{
                "ruleId": "CWE-78",
                "level": "error",
                "message": {"text": "Canonical SARIF finding"},
                "partialFingerprints": {"primaryLocationLineHash": _FP_SAMPLE},
            }],
        }],
    }
    store.seed_finding_sarif(_FP_SAMPLE, canonical_sarif, change_id="7")
    event = {
        "action": "created",
        "pull_request": {"number": 7},
        "comment": {
            "id": 200,
            "in_reply_to_id": 100,
            "body": "@codemender verify",
        },
    }
    launcher = _SimulatedLauncher(self._cache)
    rc = gha_runner.run_verify(
        event, self._env, launcher, host=host, store=store
    )
    self.assertEqual(rc, 0)
    self.assertEqual(
        launcher.verify_calls[0]["runs"][0]["tool"]["driver"]["name"],
        "CodeMenderCanonical",
    )

  def test_run_verify_falls_back_when_artifact_store_fails(self):
    parent = Comment(
        comment_id="100",
        url="https://github.com/o/r/pull/7#discussion_r100",
        finding_id=_FP_SAMPLE,
        kind="suggestion",
        body=(
            f"{finding_tag(_FP_SAMPLE)}\n"
            "**CodeMender fix for finding 1:** 🔴 High · `CWE-78`"
        ),
        is_bot_comment=True,
    )
    host = _in_memory_host(
        _pr_event(base_sha=self._base_sha, head_sha=self._head_sha),
        existing_comments=[parent],
    )
    mock_store = MagicMock()
    mock_store.get_finding_sarif.side_effect = ArtifactStoreError(
        "Simulated download failure"
    )
    event = {
        "action": "created",
        "pull_request": {"number": 7},
        "comment": {
            "id": 200,
            "in_reply_to_id": 100,
            "body": "@codemender verify",
        },
    }
    launcher = _SimulatedLauncher(self._cache)
    rc = gha_runner.run_verify(
        event, self._env, launcher, host=host, store=mock_store
    )
    self.assertEqual(rc, 0)
    self.assertEqual(
        launcher.verify_calls[0]["runs"][0]["tool"]["driver"]["name"],
        "CodeMender",
    )

  def test_create_artifact_store_returns_github_actions_store(self):
    store = gha_runner.create_artifact_store(
        {"GITHUB_REPOSITORY": "o/r", "GITHUB_TOKEN": "tok"}
    )
    self.assertIsInstance(store, gha_runner.GitHubActionsArtifactStore)
    self.assertEqual(store._repo, "o/r")
    self.assertEqual(store._token, "tok")

  def test_create_artifact_store_extracts_context_from_event(self):
    event = {
        "repository": {"full_name": "event-owner/event-repo"},
        "pull_request": {"number": 99},
    }
    store = gha_runner.create_artifact_store(
        {"GITHUB_TOKEN": "tok"}, event=event
    )
    self.assertIsInstance(store, gha_runner.GitHubActionsArtifactStore)
    self.assertEqual(store._repo, "event-owner/event-repo")
    self.assertEqual(store._pr_number, 99)

  def test_create_artifact_store_respects_explicit_overrides(self):
    event = {
        "repository": {"full_name": "event-owner/event-repo"},
        "pull_request": {"number": 99},
    }
    store = gha_runner.create_artifact_store(
        {"GITHUB_REPOSITORY": "env-owner/env-repo", "GITHUB_TOKEN": "tok"},
        event=event,
        repo="custom-owner/custom-repo",
        pr_number=123,
    )
    self.assertIsInstance(store, gha_runner.GitHubActionsArtifactStore)
    self.assertEqual(store._repo, "custom-owner/custom-repo")
    self.assertEqual(store._pr_number, 123)

  def test_create_repo_host_and_artifact_store_resolve_ghes_api_url(self):
    env_with_api = {
        "GITHUB_REPOSITORY": "o/r",
        "GITHUB_TOKEN": "tok",
        "GITHUB_API_URL": "https://ghes.example.com/api/v3/",
    }
    host = gha_runner.create_repo_host(env_with_api)
    store = gha_runner.create_artifact_store(env_with_api)
    self.assertEqual(host._api_url, "https://ghes.example.com/api/v3")
    self.assertEqual(store._api_url, "https://ghes.example.com/api/v3")

    env_with_server = {
        "GITHUB_REPOSITORY": "o/r",
        "GITHUB_TOKEN": "tok",
        "GITHUB_SERVER_URL": "https://ghes.example.com/",
    }
    host_srv = gha_runner.create_repo_host(env_with_server)
    store_srv = gha_runner.create_artifact_store(env_with_server)
    self.assertEqual(host_srv._api_url, "https://ghes.example.com/api/v3")
    self.assertEqual(store_srv._api_url, "https://ghes.example.com/api/v3")

  def test_run_url_returns_empty_on_invalid_server_url(self):
    for bad_server in (
        "http://ghes.example.com",
        "https://user:pass@ghes.example.com",
        "ghes.example.com",
        " / ",
    ):
      with self.subTest(bad_server=bad_server):
        env = {
            "GITHUB_SERVER_URL": bad_server,
            "GITHUB_REPOSITORY": "o/r",
            "GITHUB_RUN_ID": "12345",
        }
        self.assertEqual(gha_runner._run_url(env), "")
    self.assertEqual(
        gha_runner._run_url({
            "GITHUB_SERVER_URL": "https://ghes.example.com/",
            "GITHUB_REPOSITORY": "o/r",
            "GITHUB_RUN_ID": "12345",
        }),
        "https://ghes.example.com/o/r/actions/runs/12345",
    )

  def test_export_scan_artifacts_exports_per_finding_bundle_and_warns(self):
    with tempfile.TemporaryDirectory() as tmp_str:
      root = Path(tmp_str)
      cache = LocalArtifactCache(root / "cache")
      cache.put_bytes("tasks/find/output/report.sarif", b'{"runs":[{}]}')
      cache.put_bytes("tasks/find/output/report.md", b"# Summary\n")
      cache.put_scan_meta(
          ScanMetadata(
              base_ref="a" * 40,
              head_sha="b" * 40,
              finding_ids=("finding-001",),
              fingerprints={"finding-001": "fp1"},
          )
      )
      cache.put_bytes("findings/finding-001.sarif", b'{"finding":1}')
      cache.put_bytes("tasks/fix-finding-001/output/finding-001.diff", b"+ok\n")

      out_dir = root / "out"
      gha_runner._export_scan_artifacts(cache, str(out_dir))
      self.assertEqual(
          (out_dir / "findings" / "finding-001.sarif").read_bytes(),
          b'{"finding":1}',
      )
      self.assertEqual(
          (out_dir / "fixes" / "finding-001.diff").read_bytes(), b"+ok\n"
      )

      outside = root / "outside"
      outside.mkdir()
      sym_out = root / "sym_out"
      sym_out.symlink_to(outside)
      gha_runner._export_scan_artifacts(cache, str(sym_out))
      self.assertFalse((outside / "report.sarif").exists())

      file_blocker = root / "blocker"
      file_blocker.write_text("x", encoding="utf-8")
      buf = io.StringIO()
      with patch("sys.stdout", buf):
        gha_runner._export_scan_artifacts(cache, str(file_blocker / "sub"))
      self.assertIn(
          "::warning::Could not create artifact output", buf.getvalue()
      )


if __name__ == "__main__":
  unittest.main()
