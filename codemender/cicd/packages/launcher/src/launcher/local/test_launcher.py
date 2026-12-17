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

# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0001
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0003
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0007
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0008
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0009
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0010
# Governing: docs/openspec/specs/tech/components/runner-attribution/spec.md#req-0002
"""Unit tests for launcher interface, LocalDockerLauncher, and CloudRunLauncher."""

import io
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import MagicMock, patch

from launcher.base import LauncherError, ParallelTask, RunResult
from launcher.cache import (
    ArtifactNotFoundError,
    ExecutionReceipt,
    LocalArtifactCache,
    RunManifest,
)
from launcher.cloudrun.cloud_run import (
    CloudRunError,
    CloudRunLauncher,
    CloudRunTimeoutError,
)
from launcher.local.local_docker import LocalDockerLauncher
from launcher.timeouts import VERIFY_CONTAINER_TIMEOUT_SECONDS
from launcher.validators import ValidationError

_WAIT_SECONDS = 5

_VERSION_EVENT = {
    "event": "version",
    "orchestrator": "0.1.0",
    "cm": {"found": True, "version": "0.9.0", "path": "/usr/local/bin/cm"},
    "contract": "cm-0.9.x",
}


def _name_flag(argv):
  return argv[argv.index("--name") + 1]


class TestLocalDockerLauncher(unittest.TestCase):

  _ALLOWED_ENV_KEYS = frozenset({
      "CM_TEAM_ID",
      "CM_MODEL",
      "GIT_CONFIG_COUNT",
      "GIT_CONFIG_KEY_0",
      "GIT_CONFIG_VALUE_0",
      "GOOGLE_APPLICATION_CREDENTIALS",
      "GOOGLE_CLOUD_PROJECT",
  })

  def assert_no_host_env_or_escalation(self, argv):
    self.assertNotIn("--env", argv)
    self.assertNotIn("--env-file", argv)
    self.assertFalse(any("TOKEN" in a for a in argv))
    for i, token in enumerate(argv):
      if token == "-e":
        self.assertLess(i + 1, len(argv))
        kv = argv[i + 1]
        self.assertIn("=", kv, "Every -e flag must be explicit KEY=VALUE")
        key, _ = kv.split("=", 1)
        self.assertIn(key, self._ALLOWED_ENV_KEYS)
    self.assertFalse(any(a.startswith("--privileged") for a in argv))
    self.assertFalse(any(a.startswith("--security-opt") for a in argv))
    self.assertFalse(any("unconfined" in a for a in argv))

  def test_requires_image_and_valid_runtime(self):
    with self.assertRaises(ValueError):
      LocalDockerLauncher(image="")
    for runtime in ("", "kata", "RUNSC", "runsc --privileged"):
      with self.subTest(runtime=runtime):
        with self.assertRaises(ValueError):
          LocalDockerLauncher(image="img:sha", runtime=runtime)

  def test_build_command_runsc_and_runc(self):
    runsc = LocalDockerLauncher(
        image="img:sha", log_level="debug", runtime="runsc"
    ).build_command("find-diff", container_name="cm-test")
    self.assertEqual(
        runsc,
        [
            "docker", "run", "--rm", "--name", "cm-test",
            "--runtime=runsc", "--cap-add", "SYS_ADMIN",
            "img:sha", "--log-level", "debug", "find-diff",
        ],
    )
    self.assert_no_host_env_or_escalation(runsc)

    runc = LocalDockerLauncher(
        image="img:sha", log_level="debug", runtime="runc"
    ).build_command("find-diff", container_name="cm-test")
    self.assertEqual(
        runc,
        [
            "docker", "run", "--rm", "--name", "cm-test",
            "img:sha", "--log-level", "debug", "find-diff",
        ],
    )
    self.assertNotIn("--cap-add", runc)
    self.assert_no_host_env_or_escalation(runc)

  def test_build_command_with_mounts_and_gcp_auth(self):
    launcher = LocalDockerLauncher(
        image="img:sha",
        log_level="info",
        runtime="runsc",
        workspace_dir="/tmp/work/workspace",
        cm_home_dir="/tmp/work/cm-home",
        out_dir="/tmp/work/out",
        gcp_credentials_file="/tmp/creds/adc.json",
        gcp_project="my-gcp-proj",
        team_id="acme-security",
    )
    argv = launcher.build_command(
        "find-diff",
        ["--repo", "/workspace", "--base", "abc1234", "--out", "/out"],
        container_name="cm-test",
    )
    image_at = argv.index("img:sha")
    for idx, tok in enumerate(argv):
      if tok in ("-v", "-e", "--name", "--runtime=runsc"):
        self.assertLess(idx, image_at)
    self.assertIn("/tmp/work/workspace:/workspace", argv)
    self.assertIn("/tmp/work/cm-home:/root/.codemender", argv)
    self.assertIn("/tmp/work/out:/out", argv)
    self.assertIn("/tmp/creds/adc.json:/creds/adc.json:ro", argv)
    self.assertIn("CM_TEAM_ID=acme-security", argv)
    self.assert_no_host_env_or_escalation(argv)

    child = launcher.with_dirs(workspace_dir="/tmp/work/ws2")
    child_argv = child.build_command("fix", container_name="cm-child")
    self.assertIn("CM_TEAM_ID=acme-security", child_argv)
    self.assert_no_host_env_or_escalation(child_argv)

    # Explicit empty-string opt-out forwards `-e CM_TEAM_ID=` across Zone 1->2
    opt_out_launcher = LocalDockerLauncher(image="img:sha", team_id="")
    self.assertEqual(opt_out_launcher.team_id, "")
    opt_out_argv = opt_out_launcher.build_command(
        "find-diff", container_name="cm-opt-out"
    )
    self.assertIn("CM_TEAM_ID=", opt_out_argv)
    self.assert_no_host_env_or_escalation(opt_out_argv)

    # Unset (None) omits CM_TEAM_ID so the container applies the runner default
    unset_launcher = LocalDockerLauncher(image="img:sha")
    self.assertIsNone(unset_launcher.team_id)
    unset_argv = unset_launcher.build_command("find-diff", container_name="c")
    self.assertFalse(any("CM_TEAM_ID" in tok for tok in unset_argv))

    # Invalid non-empty team_id fails fast instead of silently falling back
    with self.assertRaises(ValueError):
      LocalDockerLauncher(image="img:sha", team_id="invalid team!")

  def test_build_worker_command_forwards_validated_model(self):
    from launcher.base import ModelConfig
    from launcher.cache import LocalArtifactCache

    with tempfile.TemporaryDirectory() as tmp:
      launcher = LocalDockerLauncher(
          image="img:sha", cache=LocalArtifactCache(tmp)
      )
      unset_argv = launcher.build_worker_command("find", "file:///cache")
      self.assertFalse(any("CM_MODEL" in tok for tok in unset_argv))

      set_argv = launcher.build_worker_command(
          "find", "file:///cache", model="gemini-4-neon"
      )
      self.assertIn("CM_MODEL=gemini-4-neon", set_argv)
      self.assert_no_host_env_or_escalation(set_argv)

      with self.assertRaises(ValueError):
        launcher.build_worker_command(
            "find", "file:///cache", model="bad model!"
        )

  @patch("launcher.local.local_docker.subprocess.run")
  def test_run_worker_dispatches_per_mode_model_in_docker_argv(self, mock_run):
    from launcher.base import LauncherConfig, ModelConfig
    from launcher.cache import LocalArtifactCache, RunManifest

    mock_run.return_value = MagicMock(returncode=0)
    with tempfile.TemporaryDirectory() as tmp:
      cache = LocalArtifactCache(tmp)
      models = ModelConfig(
          default="gemini-4-neon",
          find="gemini-3.8-flash",
          verify="gemini-4-carbon-cyber-permissive",
      )
      launcher = LocalDockerLauncher(
          image="img:sha",
          cache=cache,
          config=LauncherConfig(models=models),
      )
      for task_id, manifest, expected_model in (
          (
              "find",
              RunManifest(
                  command="find-diff", task_id="find", base_ref="origin/main"
              ),
              "gemini-3.8-flash",
          ),
          (
              "fix-f1",
              RunManifest(
                  command="fix",
                  task_id="fix-f1",
                  finding_key="findings/f1.sarif",
              ),
              "gemini-4-neon",
          ),
          (
              "verify-f1",
              RunManifest(
                  command="verify",
                  task_id="verify-f1",
                  finding_key="findings/f1.sarif",
              ),
              "gemini-4-carbon-cyber-permissive",
          ),
      ):
        with self.subTest(command=manifest.command):
          mock_run.reset_mock()
          cache.put_manifest(task_id, manifest)
          launcher.run_worker(task_id)
          argv = mock_run.call_args.args[0]
          self.assertIn(f"CM_MODEL={expected_model}", argv)
          self.assert_no_host_env_or_escalation(argv)

      # Unset ModelConfig omits CM_MODEL from docker run argv
      mock_run.reset_mock()
      unset_launcher = LocalDockerLauncher(image="img:sha", cache=cache)
      unset_launcher.run_worker("find")
      unset_argv = mock_run.call_args.args[0]
      self.assertFalse(any("CM_MODEL" in tok for tok in unset_argv))

  @patch("launcher.local.local_docker.subprocess.run")
  def test_run_returns_raw_stdout_bytes_without_parsing(self, mock_run):
    diff = (
        b"diff --git a/app.py b/app.py\r\n"
        b"@@ -1 +1 @@\r\n-print('caf\xe9')\r\n+print('ok')\r\n"
    )
    mock_run.return_value = MagicMock(returncode=0, stdout=diff)

    result = LocalDockerLauncher(image="img:sha").run(
        "fix", ["--repo", "/workspace", "--finding", "/out/finding-001.sarif"]
    )

    self.assertTrue(result.ok)
    self.assertEqual(result.stdout, diff)
    kwargs = mock_run.call_args.kwargs
    for text_mode in ("text", "universal_newlines", "encoding", "errors"):
      self.assertNotIn(text_mode, kwargs)

  @patch("launcher.local.local_docker.subprocess.run")
  def test_log_path_receives_stderr_and_unopenable_raises(self, mock_run):
    def _fake_run(argv, **kwargs):
      del argv
      kwargs["stderr"].write(b"cm-runner log line\n")
      return MagicMock(returncode=0, stdout=b"")

    mock_run.side_effect = _fake_run
    with tempfile.TemporaryDirectory() as temp_dir:
      log_path = os.path.join(temp_dir, "fix-001.log")
      LocalDockerLauncher(image="img:sha").run("fix", log_path=log_path)
      with open(log_path, "rb") as f:
        self.assertEqual(f.read(), b"cm-runner log line\n")

      bad_log = os.path.join(temp_dir, "missing", "fix.log")
      with self.assertRaisesRegex(LauncherError, "log file"):
        LocalDockerLauncher(image="img:sha").run("fix", log_path=bad_log)

  @patch("launcher.local.local_docker.subprocess.run")
  def test_timeout_kills_the_container(self, mock_run):
    mock_run.side_effect = [
        subprocess.TimeoutExpired(cmd="docker", timeout=1),
        MagicMock(returncode=0, stderr=b""),
    ]
    launcher = LocalDockerLauncher(image="img:sha", timeout_seconds=1)
    with self.assertRaises(LauncherError):
      launcher.run("fix")
    run_call, kill_call = mock_run.call_args_list
    self.assertEqual(
        kill_call.args[0], ["docker", "kill", _name_flag(run_call.args[0])]
    )

  @patch("launcher.local.local_docker.subprocess.run")
  def test_stop_kills_running_containers_including_with_dirs_children(
      self, mock_run
  ):
    launcher = LocalDockerLauncher(image="img:sha")
    child = launcher.with_dirs(
        workspace_dir="/tmp/f/w", cm_home_dir="/tmp/f/h", out_dir="/tmp/f/o"
    )
    started = threading.Semaphore(0)
    killed = threading.Event()

    def _fake_run(argv, **kwargs):
      del kwargs
      if argv[1] in ("stop", "kill"):
        killed.set()
        return MagicMock(returncode=0, stderr=b"")
      started.release()
      killed.wait(_WAIT_SECONDS)
      return MagicMock(returncode=137, stdout=b"")

    mock_run.side_effect = _fake_run
    workers = [
        threading.Thread(target=lambda l=l: l.run("fix"), daemon=True)
        for l in (launcher, child)
    ]
    for w in workers:
      w.start()
    for _ in workers:
      self.assertTrue(started.acquire(timeout=_WAIT_SECONDS))

    launcher.stop()
    for w in workers:
      w.join(_WAIT_SECONDS)
      self.assertFalse(w.is_alive())

    calls = [c.args[0] for c in mock_run.call_args_list]
    run_names = sorted(_name_flag(argv) for argv in calls if argv[1] == "run")
    self.assertEqual(
        [argv for argv in calls if argv[1] == "stop"],
        [["docker", "stop", "-t", "5", *run_names]],
    )

  @patch("launcher.local.local_docker.subprocess.run")
  def test_run_parallel_stages_isolated_folders_and_runs_tasks(self, mock_run):
    staged_workspaces = []

    def _fake_run(argv, **kwargs):
      for idx, tok in enumerate(argv):
        if tok == "-v" and argv[idx + 1].endswith(":/workspace"):
          ws = argv[idx + 1].split(":")[0]
          staged_workspaces.append(sorted(os.listdir(ws)))
        if tok == "-v" and argv[idx + 1].endswith(":/out"):
          out = argv[idx + 1].split(":")[0]
          for f in os.listdir(out):
            if f.endswith(".sarif"):
              stem = f[:-6]
              with open(os.path.join(out, f"{stem}.diff"), "wb") as df:
                df.write(f"patch-{stem}".encode("utf-8"))
      kwargs["stderr"].write(b"fix log\n")
      return MagicMock(returncode=0, stdout=b"")

    mock_run.side_effect = _fake_run
    temp_dir = tempfile.mkdtemp(prefix="launcher-parallel-test-")
    try:
      src_ws = os.path.join(temp_dir, "src")
      os.makedirs(src_ws)
      for name in ("app.py", "gha-creds-secret.json", ".cm_project"):
        with open(os.path.join(src_ws, name), "w", encoding="utf-8") as f:
          f.write("x")

      launcher = LocalDockerLauncher(image="img:sha")
      tasks = [
          ParallelTask(
              key=f"finding-{i:03d}",
              command="fix",
              args=["--repo", "/workspace"],
              input_files={f"finding-{i:03d}.sarif": b"{}"},
              output_file=f"finding-{i:03d}.diff",
          )
          for i in (1, 2)
      ]
      results = list(
          launcher.run_parallel(
              tasks,
              src_workspace=src_ws,
              temp_root=temp_dir,
              timeout_seconds=60,
              max_workers=2,
          )
      )
      self.assertEqual(sorted(r.key for r in results), ["finding-001", "finding-002"])
      self.assertEqual(staged_workspaces, [["app.py"], ["app.py"]])
      for r in results:
        self.assertTrue(r.ok)
        self.assertEqual(r.output, f"patch-{r.key}".encode("utf-8"))
        self.assertEqual(r.log, "fix log\n")
    finally:
      shutil.rmtree(temp_dir, ignore_errors=True)

  def test_cache_validation_with_local_artifact_cache_succeeds(self):
    """Verifies that resolving cache with LocalArtifactCache returns root dir."""
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      launcher = LocalDockerLauncher(image="img:sha", cache=cache)
      resolved = launcher._resolve_local_cache_dir()
      self.assertEqual(resolved, os.path.abspath(os.path.realpath(temp_dir)))
      self.assertTrue(os.path.isdir(resolved))

  def test_cache_validation_with_gcs_cache_raises_launcher_error(self):
    """Verifies that non-local cache (e.g. gs://) raises LauncherError."""
    mock_cache = MagicMock()
    mock_cache.uri = "gs://bucket/path"
    launcher = LocalDockerLauncher(image="img:sha", cache=mock_cache)
    with self.assertRaises(LauncherError) as ctx:
      launcher._resolve_local_cache_dir()
    self.assertIn(
        "LocalDockerLauncher requires a local filesystem ArtifactCache with a"
        " file:// URI",
        str(ctx.exception),
    )
    self.assertIn("gs://bucket/path", str(ctx.exception))

  def test_cache_validation_without_cache_raises_launcher_error(self):
    """Verifies that unconfigured cache raises LauncherError."""
    launcher = LocalDockerLauncher(image="img:sha", cache=None)
    with self.assertRaises(LauncherError) as ctx:
      launcher._resolve_local_cache_dir()
    self.assertIn("Launcher requires an active ArtifactCache", str(ctx.exception))

  def test_cache_validation_with_file_uri_mock_cache(self):
    """Verifies that a mock cache with file:// URI resolves properly."""
    with tempfile.TemporaryDirectory() as temp_dir:
      mock_cache = MagicMock(spec=["uri"])
      mock_cache.uri = f"file://{temp_dir}"
      launcher = LocalDockerLauncher(image="img:sha", cache=mock_cache)
      resolved = launcher._resolve_local_cache_dir()
      self.assertEqual(resolved, os.path.abspath(os.path.realpath(temp_dir)))

  def test_build_worker_command_runtimes(self):
    """Verifies that runsc adds runtime/cap flags while runc omits cap-add."""
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      runsc_launcher = LocalDockerLauncher(
          image="img:sha", runtime="runsc", cache=cache
      )
      cmd_runsc = runsc_launcher.build_worker_command(
          "task-123", "file:///cache", container_name="worker-runsc"
      )
      self.assertIn("--runtime=runsc", cmd_runsc)
      self.assertIn("--cap-add", cmd_runsc)
      cap_idx = cmd_runsc.index("--cap-add")
      self.assertEqual(cmd_runsc[cap_idx + 1], "SYS_ADMIN")
      self.assert_no_host_env_or_escalation(cmd_runsc)

      runc_launcher = LocalDockerLauncher(
          image="img:sha", runtime="runc", cache=cache
      )
      cmd_runc = runc_launcher.build_worker_command(
          "task-123", "file:///cache", container_name="worker-runc"
      )
      self.assertNotIn("--runtime=runsc", cmd_runc)
      self.assertNotIn("--cap-add", cmd_runc)
      self.assertNotIn("SYS_ADMIN", cmd_runc)
      self.assert_no_host_env_or_escalation(cmd_runc)

  def test_build_worker_command_entrypoint_position(self):
    """Verifies that --entrypoint cm-worker is positioned before the image."""
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      launcher = LocalDockerLauncher(image="img:sha", cache=cache)
      cmd = launcher.build_worker_command("task-123", "file:///cache")
      self.assertIn("--entrypoint", cmd)
      entrypoint_idx = cmd.index("--entrypoint")
      self.assertEqual(cmd[entrypoint_idx + 1], "cm-worker")
      image_idx = cmd.index("img:sha")
      self.assertLess(entrypoint_idx, image_idx)
      self.assertEqual(entrypoint_idx + 2, image_idx)

  def test_build_worker_command_mounts_strictly_no_workspace(self):
    """Verifies single /cache mount and strictly zero /workspace mounts."""
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      launcher = LocalDockerLauncher(
          image="img:sha",
          workspace_dir="/tmp/repo/workspace",
          cm_home_dir="/tmp/repo/cm-home",
          out_dir="/tmp/repo/out",
          cache=cache,
      )
      cmd = launcher.build_worker_command("task-123", "file:///cache")
      resolved_cache = os.path.abspath(os.path.realpath(temp_dir))
      self.assertIn(f"{resolved_cache}:/cache", cmd)
      # Zero workspace mounts, zero cm_home mounts, zero out mounts
      self.assertFalse(any(":/workspace" in tok for tok in cmd))
      self.assertFalse(any("/workspace" in tok for tok in cmd))
      self.assertFalse(any("/root/.codemender" in tok for tok in cmd))
      self.assertFalse(any(":/out" in tok for tok in cmd))
      # Exactly one -v flag pair when no creds configured
      v_indices = [i for i, tok in enumerate(cmd) if tok == "-v"]
      self.assertEqual(len(v_indices), 1)
      self.assertEqual(cmd[v_indices[0] + 1], f"{resolved_cache}:/cache")

  def test_build_worker_command_gcp_credentials_and_project(self):
    """Verifies optional credentials mount and GCP environment variables."""
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      creds_file = os.path.join(temp_dir, "adc.json")
      with open(creds_file, "w") as f:
        f.write("{}")

      launcher = LocalDockerLauncher(
          image="img:sha",
          gcp_credentials_file=creds_file,
          gcp_project="my-gcp-project",
          cache=cache,
          team_id="acme-security",
      )
      cmd = launcher.build_worker_command("task-123", "file:///cache")
      self.assertIn(f"{creds_file}:/creds/adc.json:ro", cmd)
      self.assertIn("GOOGLE_APPLICATION_CREDENTIALS=/creds/adc.json", cmd)
      self.assertIn("GOOGLE_CLOUD_PROJECT=my-gcp-project", cmd)
      self.assertIn("CM_TEAM_ID=acme-security", cmd)
      self.assert_no_host_env_or_escalation(cmd)

      opt_out_launcher = LocalDockerLauncher(
          image="img:sha",
          cache=cache,
          team_id="",
      )
      opt_out_cmd = opt_out_launcher.build_worker_command(
          "task-opt-out", "file:///cache"
      )
      self.assertIn("CM_TEAM_ID=", opt_out_cmd)
      self.assert_no_host_env_or_escalation(opt_out_cmd)

  def test_build_worker_command_forbidden_flags_and_tokens(self):
    """Verifies absence of forbidden flags, net=host, and repository tokens."""
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      launcher = LocalDockerLauncher(
          image="img:sha",
          gcp_credentials_file="/creds/adc.json",
          gcp_project="proj-123",
          cache=cache,
      )
      cmd = launcher.build_worker_command(
          "task-123", "file:///cache", container_name="test-worker"
      )
      self.assertNotIn("--privileged", cmd)
      self.assertNotIn("--net=host", cmd)
      self.assertNotIn("--network=host", cmd)
      self.assertNotIn("--security-opt", cmd)
      self.assertNotIn("--env-file", cmd)
      self.assertNotIn("--env", cmd)
      self.assertFalse(any("TOKEN" in a for a in cmd))
      self.assertFalse(any("GITHUB" in a for a in cmd))
      self.assertFalse(any("CI_JOB" in a for a in cmd))
      self.assertFalse(any("ACTIONS_" in a for a in cmd))
      self.assert_no_host_env_or_escalation(cmd)

  def test_build_worker_command_worker_arguments(self):
    """Verifies trailing worker arguments passed to cm-worker."""
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      launcher = LocalDockerLauncher(image="img:sha", cache=cache)
      cmd = launcher.build_worker_command(
          "task-123", "file:///cache", container_name="test-container"
      )
      image_idx = cmd.index("img:sha")
      self.assertEqual(
          cmd[image_idx + 1:],
          ["--cache-uri", "file:///cache", "--task-id", "task-123"],
      )

  def test_build_worker_command_default_container_name(self):
    """Verifies default worker container name formatting when omitted."""
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      launcher = LocalDockerLauncher(image="img:sha", cache=cache)
      cmd = launcher.build_worker_command("task-xyz", "file:///cache")
      name_idx = cmd.index("--name")
      container_name = cmd[name_idx + 1]
      self.assertTrue(container_name.startswith("codemender-worker-task-xyz-"))

  @patch("launcher.local.local_docker.subprocess.run")
  def test_dispatch_worker_execution_success(self, mock_run):
    """Verifies that _dispatch_worker executes subprocess and returns exit code 0."""
    mock_run.return_value = MagicMock(returncode=0, stdout=b"", stderr=b"")
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      launcher = LocalDockerLauncher(image="img:sha", cache=cache)
      ret = launcher._dispatch_worker("task-001", timeout_seconds=120)
      self.assertEqual(ret, 0)
      mock_run.assert_called_once()
      call_args, call_kwargs = mock_run.call_args
      argv = call_args[0]
      container_name = _name_flag(argv)
      expected_argv = launcher.build_worker_command(
          "task-001", "file:///cache", container_name=container_name
      )
      self.assertEqual(argv, expected_argv)
      self.assertEqual(call_kwargs["timeout"], 120)
      self.assertEqual(call_kwargs["check"], False)
      self.assertNotIn(container_name, launcher._running)

  @patch("launcher.local.local_docker.subprocess.run")
  def test_dispatch_worker_execution_timeout(self, mock_run):
    """Verifies that timeout calls _kill with container name and returns 124."""
    mock_run.side_effect = subprocess.TimeoutExpired(cmd="docker", timeout=10)
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      launcher = LocalDockerLauncher(image="img:sha", cache=cache)
      with patch.object(launcher, "_kill") as mock_kill:
        ret = launcher._dispatch_worker("task-001", timeout_seconds=10)
        self.assertEqual(ret, 124)
        mock_run.assert_called_once()
        container_name = _name_flag(mock_run.call_args[0][0])
        mock_kill.assert_called_once_with([container_name])
        self.assertNotIn(container_name, launcher._running)

  def test_dispatch_worker_execution_stopped_raises_error(self):
    """Verifies that stopped launcher immediately raises LauncherError."""
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      launcher = LocalDockerLauncher(image="img:sha", cache=cache)
      launcher._stopped = True
      with self.assertRaises(LauncherError) as ctx:
        launcher._dispatch_worker("task-001")
      self.assertEqual(str(ctx.exception), "Launcher was stopped.")

  @patch("launcher.local.local_docker.subprocess.run")
  def test_dispatch_worker_execution_missing_docker_raises_error(self, mock_run):
    """Verifies that missing Docker CLI raises LauncherError."""
    mock_run.side_effect = FileNotFoundError(
        "No such file or directory: 'docker'"
    )
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      launcher = LocalDockerLauncher(image="img:sha", cache=cache)
      with self.assertRaises(LauncherError) as ctx:
        launcher._dispatch_worker("task-001")
      self.assertIn(
          "Docker CLI 'docker' not found on this runner.", str(ctx.exception)
      )

  @patch("launcher.local.local_docker.subprocess.run")
  def test_dispatch_worker_exit_code_reconciliation_3_no_fix(self, mock_run):
    """Verifies that non-zero proc.returncode reconciles to 3 when receipt has exit_code=3 (NO_FIX)."""
    mock_run.return_value = MagicMock(returncode=1, stdout=b"", stderr=b"")
    receipt = ExecutionReceipt(
        status="FAILURE",
        exit_code=3,
        command="fix",
        task_id="task-001",
        started_at="2026-11-16T19:00:00Z",
        completed_at="2026-11-16T19:01:00Z",
        duration_seconds=60.0,
    )
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      cache.put_receipt("task-001", receipt)
      launcher = LocalDockerLauncher(image="img:sha", cache=cache)
      exit_code = launcher._dispatch_worker("task-001")
      self.assertEqual(exit_code, 3)

  @patch("launcher.local.local_docker.subprocess.run")
  def test_dispatch_worker_exit_code_reconciliation_2_validation_error(
      self, mock_run
  ):
    """Verifies that non-zero proc.returncode reconciles to 2 when receipt has exit_code=2."""
    mock_run.return_value = MagicMock(returncode=1, stdout=b"", stderr=b"")
    receipt = ExecutionReceipt(
        status="FAILURE",
        exit_code=2,
        command="find-diff",
        task_id="task-002",
        started_at="2026-11-16T19:00:00Z",
        completed_at="2026-11-16T19:01:00Z",
        duration_seconds=60.0,
        error="Invalid arguments",
    )
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      cache.put_receipt("task-002", receipt)
      launcher = LocalDockerLauncher(image="img:sha", cache=cache)
      exit_code = launcher._dispatch_worker("task-002")
      self.assertEqual(exit_code, 2)

  @patch("launcher.local.local_docker.subprocess.run")
  def test_dispatch_worker_exit_code_reconciliation_missing_receipt_returns_proc_returncode(
      self, mock_run
  ):
    """Verifies that non-zero proc.returncode is returned when cache.get_receipt raises ArtifactNotFoundError."""
    mock_run.return_value = MagicMock(returncode=1, stdout=b"", stderr=b"")
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      launcher = LocalDockerLauncher(image="img:sha", cache=cache)
      # No receipt has been written to cache, so get_receipt will raise ArtifactNotFoundError
      exit_code = launcher._dispatch_worker("task-003")
      self.assertEqual(exit_code, 1)

  @patch("launcher.local.local_docker.subprocess.run")
  def test_dispatch_worker_exit_code_reconciliation_unhandled_code_returns_proc_returncode(
      self, mock_run
  ):
    """Verifies that non-zero proc.returncode is returned when receipt has an unhandled exit code."""
    mock_run.return_value = MagicMock(returncode=1, stdout=b"", stderr=b"")
    receipt = ExecutionReceipt(
        status="FAILURE",
        exit_code=99,
        command="fix",
        task_id="task-004",
        started_at="2026-11-16T19:00:00Z",
        completed_at="2026-11-16T19:01:00Z",
        duration_seconds=60.0,
        error="Unhandled failure",
    )
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      cache.put_receipt("task-004", receipt)
      launcher = LocalDockerLauncher(image="img:sha", cache=cache)
      exit_code = launcher._dispatch_worker("task-004")
      self.assertEqual(exit_code, 1)

  @patch("launcher.local.local_docker.subprocess.run")
  def test_dispatch_worker_exit_code_reconciliation_timeout_124_skipped(
      self, mock_run
  ):
    """Verifies that timeout exit code 124 skips reconciliation and returns 124."""
    # Test 1: proc.returncode is 124
    mock_run.return_value = MagicMock(returncode=124, stdout=b"", stderr=b"")
    receipt = ExecutionReceipt(
        status="FAILURE",
        exit_code=3,
        command="fix",
        task_id="task-005",
        started_at="2026-11-16T19:00:00Z",
        completed_at="2026-11-16T19:01:00Z",
        duration_seconds=60.0,
    )
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      cache.put_receipt("task-005", receipt)
      with patch.object(
          cache, "get_receipt", wraps=cache.get_receipt
      ) as mock_get_receipt:
        launcher = LocalDockerLauncher(image="img:sha", cache=cache)
        exit_code = launcher._dispatch_worker("task-005")
        self.assertEqual(exit_code, 124)
        mock_get_receipt.assert_not_called()

    # Test 2: subprocess.TimeoutExpired occurs
    mock_run.side_effect = subprocess.TimeoutExpired(cmd="docker", timeout=10)
    receipt_b = ExecutionReceipt(
        status="FAILURE",
        exit_code=3,
        command="fix",
        task_id="task-005b",
        started_at="2026-11-16T19:00:00Z",
        completed_at="2026-11-16T19:01:00Z",
        duration_seconds=60.0,
    )
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      cache.put_receipt("task-005b", receipt_b)
      with patch.object(
          cache, "get_receipt", wraps=cache.get_receipt
      ) as mock_get_receipt:
        launcher = LocalDockerLauncher(image="img:sha", cache=cache)
        with patch.object(launcher, "_kill"):
          exit_code = launcher._dispatch_worker("task-005b", timeout_seconds=10)
          self.assertEqual(exit_code, 124)
          mock_get_receipt.assert_not_called()

  @patch("launcher.local.local_docker.subprocess.run")
  def test_dispatch_worker_exit_code_reconciliation_signals_130_and_143(
      self, mock_run
  ):
    """Verifies that non-zero proc.returncode reconciles to 130 (SIGINT) and 143 (SIGTERM)."""
    mock_run.return_value = MagicMock(returncode=1, stdout=b"", stderr=b"")
    for sig_code in (130, 143):
      receipt = ExecutionReceipt(
          status="FAILURE",
          exit_code=sig_code,
          command="fix",
          task_id=f"task-sig-{sig_code}",
          started_at="2026-11-16T19:00:00Z",
          completed_at="2026-11-16T19:01:00Z",
          duration_seconds=60.0,
          error=f"Terminated by signal {sig_code}",
      )
      with tempfile.TemporaryDirectory() as temp_dir:
        cache = LocalArtifactCache(temp_dir)
        cache.put_receipt(f"task-sig-{sig_code}", receipt)
        launcher = LocalDockerLauncher(image="img:sha", cache=cache)
        exit_code = launcher._dispatch_worker(f"task-sig-{sig_code}")
        self.assertEqual(exit_code, sig_code)

  @patch("launcher.local.local_docker.subprocess.run")
  def test_active_container_tracking(self, mock_run):
    """Verifies thread-safe active container tracking and cleanup on interruption or exception."""
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      launcher = LocalDockerLauncher(image="img:sha", cache=cache)

      # 1. In-flight tracking: while container is running, it must be present in launcher._running
      observed_in_flight = []

      def _fake_run_inflight(argv, **kwargs):
        del kwargs
        name = _name_flag(argv)
        with launcher._running_lock:
          observed_in_flight.append((name, name in launcher._running))
        return MagicMock(returncode=0, stdout=b"", stderr=b"")

      mock_run.side_effect = _fake_run_inflight
      ret = launcher._dispatch_worker("task-inflight")
      self.assertEqual(ret, 0)
      self.assertEqual(len(observed_in_flight), 1)
      inflight_name, was_present = observed_in_flight[0]
      self.assertTrue(
          inflight_name.startswith("codemender-worker-task-inflight-")
      )
      self.assertTrue(was_present)
      with launcher._running_lock:
        self.assertNotIn(inflight_name, launcher._running)

      # 2. Interruption with KeyboardInterrupt: _kill must be called before exception propagates
      kill_called_with = []

      def _fake_run_ki(argv, **kwargs):
        del argv, kwargs
        raise KeyboardInterrupt("Simulated Ctrl+C")

      mock_run.side_effect = _fake_run_ki

      def _fake_kill(names):
        with launcher._running_lock:
          # Verify container is still tracked when _kill is invoked
          kill_called_with.append(
              (list(names), [n in launcher._running for n in names])
          )

      with patch.object(launcher, "_kill", side_effect=_fake_kill):
        with self.assertRaises(KeyboardInterrupt):
          launcher._dispatch_worker("task-ki")

      self.assertEqual(len(kill_called_with), 1)
      killed_names, was_tracked = kill_called_with[0]
      self.assertEqual(len(killed_names), 1)
      self.assertTrue(killed_names[0].startswith("codemender-worker-task-ki-"))
      self.assertTrue(was_tracked[0])
      with launcher._running_lock:
        self.assertNotIn(killed_names[0], launcher._running)

      # 3. Unexpected exception (e.g. RuntimeError): _kill must be called before exception propagates
      kill_called_with.clear()

      def _fake_run_err(argv, **kwargs):
        del argv, kwargs
        raise RuntimeError("Subprocess execution crashed")

      mock_run.side_effect = _fake_run_err
      with patch.object(launcher, "_kill", side_effect=_fake_kill):
        with self.assertRaises(RuntimeError):
          launcher._dispatch_worker("task-err")

      self.assertEqual(len(kill_called_with), 1)
      killed_names, was_tracked = kill_called_with[0]
      self.assertEqual(len(killed_names), 1)
      self.assertTrue(killed_names[0].startswith("codemender-worker-task-err-"))
      self.assertTrue(was_tracked[0])
      with launcher._running_lock:
        self.assertNotIn(killed_names[0], launcher._running)

      # 4. Interruption with GeneratorExit: _kill must be called before exception propagates
      kill_called_with.clear()

      def _fake_run_genexit(argv, **kwargs):
        del argv, kwargs
        raise GeneratorExit()

      mock_run.side_effect = _fake_run_genexit
      with patch.object(launcher, "_kill", side_effect=_fake_kill):
        with self.assertRaises(GeneratorExit):
          launcher._dispatch_worker("task-genexit")

      self.assertEqual(len(kill_called_with), 1)
      killed_names, was_tracked = kill_called_with[0]
      self.assertEqual(len(killed_names), 1)
      self.assertTrue(
          killed_names[0].startswith("codemender-worker-task-genexit-")
      )
      self.assertTrue(was_tracked[0])
      with launcher._running_lock:
        self.assertNotIn(killed_names[0], launcher._running)

  @patch("launcher.local.local_docker.subprocess.run")
  def test_active_container_tracking_concurrent(self, mock_run):
    """Verifies that multiple concurrent worker containers are tracked simultaneously in _running."""
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      launcher = LocalDockerLauncher(image="img:sha", cache=cache)

      barrier = threading.Barrier(2)
      active_snapshot = set()

      def _fake_run_concurrent(argv, **kwargs):
        del kwargs
        barrier.wait()
        with launcher._running_lock:
          active_snapshot.update(launcher._running)
        return MagicMock(returncode=0, stdout=b"", stderr=b"")

      mock_run.side_effect = _fake_run_concurrent

      t1 = threading.Thread(target=lambda: launcher._dispatch_worker("task-c1"))
      t2 = threading.Thread(target=lambda: launcher._dispatch_worker("task-c2"))
      t1.start()
      t2.start()
      t1.join(timeout=_WAIT_SECONDS)
      t2.join(timeout=_WAIT_SECONDS)

      self.assertFalse(t1.is_alive())
      self.assertFalse(t2.is_alive())
      self.assertEqual(len(active_snapshot), 2)
      self.assertTrue(any("task-c1" in n for n in active_snapshot))
      self.assertTrue(any("task-c2" in n for n in active_snapshot))
      with launcher._running_lock:
        self.assertEqual(len(launcher._running), 0)

  @patch("launcher.local.local_docker.subprocess.run")
  def test_stop_two_stage_escalation(self, mock_run):
    """Verifies that stop() executes two-stage escalation: stop -t 5 then kill on failure."""
    launcher = LocalDockerLauncher(image="img:sha")
    with launcher._running_lock:
      launcher._running.add("container-a")
      launcher._running.add("container-b")

    # 1. Success case: docker stop succeeds with exit 0 -> docker kill is NOT invoked
    mock_run.return_value = MagicMock(returncode=0, stdout=b"", stderr=b"")
    launcher.stop()

    self.assertTrue(launcher._stopped)
    self.assertEqual(len(launcher._running), 0)
    mock_run.assert_called_once_with(
        ["docker", "stop", "-t", "5", "container-a", "container-b"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        timeout=10,
        check=False,
    )

    # 2. Idempotence: calling stop() again does not re-invoke stop or kill
    mock_run.reset_mock()
    launcher.stop()
    mock_run.assert_not_called()
    self.assertTrue(launcher._stopped)

    # 3. Failure escalation: docker stop exits non-zero -> escalates to docker kill
    launcher2 = LocalDockerLauncher(image="img:sha")
    with launcher2._running_lock:
      launcher2._running.add("container-fail")

    mock_run.reset_mock()
    mock_run.side_effect = [
        MagicMock(returncode=1, stdout=b"", stderr=b"failed to stop gracefully"),
        MagicMock(returncode=0, stdout=b"", stderr=b""),
    ]
    launcher2.stop()

    self.assertEqual(mock_run.call_count, 2)
    self.assertEqual(
        mock_run.call_args_list[0][0][0],
        ["docker", "stop", "-t", "5", "container-fail"],
    )
    self.assertEqual(
        mock_run.call_args_list[1][0][0],
        ["docker", "kill", "container-fail"],
    )
    self.assertTrue(launcher2._stopped)
    self.assertEqual(len(launcher2._running), 0)

    # 4. Timeout escalation: docker stop times out -> escalates to docker kill
    launcher3 = LocalDockerLauncher(image="img:sha")
    with launcher3._running_lock:
      launcher3._running.add("container-timeout")

    mock_run.reset_mock()
    mock_run.side_effect = [
        subprocess.TimeoutExpired(cmd="docker stop", timeout=10),
        MagicMock(returncode=0, stdout=b"", stderr=b""),
    ]
    launcher3.stop()

    self.assertEqual(mock_run.call_count, 2)
    self.assertEqual(
        mock_run.call_args_list[0][0][0],
        ["docker", "stop", "-t", "5", "container-timeout"],
    )
    self.assertEqual(
        mock_run.call_args_list[1][0][0],
        ["docker", "kill", "container-timeout"],
    )
    self.assertTrue(launcher3._stopped)
    self.assertEqual(len(launcher3._running), 0)

  @patch("launcher.local.local_docker.subprocess.run")
  def test_stop_two_stage_escalation_graceful_success_no_kill(self, mock_run):
    """Verifies that successful stop (exit 0) never invokes docker kill."""
    mock_run.return_value = MagicMock(returncode=0, stdout=b"", stderr=b"")
    launcher = LocalDockerLauncher(image="img:sha")
    with launcher._running_lock:
      launcher._running.add("worker-1")
      launcher._running.add("worker-2")

    launcher.stop()

    mock_run.assert_called_once()
    argv = mock_run.call_args[0][0]
    self.assertEqual(argv, ["docker", "stop", "-t", "5", "worker-1", "worker-2"])
    self.assertNotIn("kill", argv)
    self.assertTrue(launcher._stopped)
    with launcher._running_lock:
      self.assertEqual(len(launcher._running), 0)

  @patch("launcher.local.local_docker.subprocess.run")
  def test_stop_two_stage_escalation_escalates_on_failure(self, mock_run):
    """Verifies that non-zero exit from docker stop escalates to docker kill."""
    mock_run.side_effect = [
        MagicMock(returncode=137, stdout=b"", stderr=b"container hung"),
        MagicMock(returncode=0, stdout=b"", stderr=b""),
    ]
    launcher = LocalDockerLauncher(image="img:sha")
    with launcher._running_lock:
      launcher._running.add("worker-stubborn")

    launcher.stop()

    self.assertEqual(mock_run.call_count, 2)
    self.assertEqual(
        mock_run.call_args_list[0][0][0],
        ["docker", "stop", "-t", "5", "worker-stubborn"],
    )
    self.assertEqual(
        mock_run.call_args_list[1][0][0],
        ["docker", "kill", "worker-stubborn"],
    )
    self.assertTrue(launcher._stopped)
    with launcher._running_lock:
      self.assertEqual(len(launcher._running), 0)

  @patch("launcher.local.local_docker.subprocess.run")
  def test_stop_two_stage_escalation_escalates_on_timeout(self, mock_run):
    """Verifies that TimeoutExpired from docker stop escalates to docker kill."""
    mock_run.side_effect = [
        subprocess.TimeoutExpired(cmd="docker stop", timeout=10),
        MagicMock(returncode=0, stdout=b"", stderr=b""),
    ]
    launcher = LocalDockerLauncher(image="img:sha")
    with launcher._running_lock:
      launcher._running.add("worker-hung")

    launcher.stop()

    self.assertEqual(mock_run.call_count, 2)
    self.assertEqual(
        mock_run.call_args_list[0][0][0],
        ["docker", "stop", "-t", "5", "worker-hung"],
    )
    self.assertEqual(
        mock_run.call_args_list[1][0][0],
        ["docker", "kill", "worker-hung"],
    )
    self.assertTrue(launcher._stopped)
    with launcher._running_lock:
      self.assertEqual(len(launcher._running), 0)

  @patch("launcher.local.local_docker.subprocess.run")
  def test_stop_two_stage_escalation_idempotence(self, mock_run):
    """Verifies that multiple successive stop() invocations are safe no-ops."""
    mock_run.return_value = MagicMock(returncode=0, stdout=b"", stderr=b"")
    launcher = LocalDockerLauncher(image="img:sha")
    with launcher._running_lock:
      launcher._running.add("worker-idem")

    launcher.stop()
    self.assertEqual(mock_run.call_count, 1)
    self.assertTrue(launcher._stopped)
    with launcher._running_lock:
      self.assertEqual(len(launcher._running), 0)

    # Second invocation should not execute any subprocess commands
    launcher.stop()
    self.assertEqual(mock_run.call_count, 1)

    # Third invocation should also be a safe no-op
    launcher.stop()
    self.assertEqual(mock_run.call_count, 1)

  @patch("launcher.local.local_docker.subprocess.run")
  def test_stop_two_stage_escalation_lock_free(self, mock_run):
    """Verifies that _running_lock is released before subprocess commands run."""
    launcher = LocalDockerLauncher(image="img:sha")
    with launcher._running_lock:
      launcher._running.add("worker-lockfree")

    lock_released_during_run = threading.Event()
    worker_finished = threading.Event()

    def _fake_run(argv, **kwargs):
      del kwargs
      # From another thread, test that _running_lock can be acquired without blocking
      def probe_lock():
        acquired = launcher._running_lock.acquire(blocking=False)
        if acquired:
          launcher._running_lock.release()
          lock_released_during_run.set()
        worker_finished.set()

      t = threading.Thread(target=probe_lock)
      t.start()
      t.join(_WAIT_SECONDS)
      return MagicMock(returncode=0, stdout=b"", stderr=b"")

    mock_run.side_effect = _fake_run
    launcher.stop()

    self.assertTrue(
        lock_released_during_run.is_set(),
        "Lock was still held during subprocess command execution",
    )
    self.assertTrue(launcher._stopped)
    with launcher._running_lock:
      self.assertEqual(len(launcher._running), 0)

  @patch("launcher.local.local_docker.subprocess.run")
  def test_stop_two_stage_escalation_lock_free_concurrent_worker_cleanup(
      self, mock_run
  ):
    """Verifies that a concurrent worker completing during stop() does not deadlock."""
    launcher = LocalDockerLauncher(image="img:sha")
    with launcher._running_lock:
      launcher._running.add("worker-in-flight")

    worker_cleanup_done = threading.Event()

    def _fake_stop_run(argv, **kwargs):
      del kwargs
      # Simulate a worker thread finishing and executing its finally block
      # (discarding its container from _running under _running_lock) while
      # stop()'s subprocess.run is in flight.
      def worker_thread_cleanup():
        with launcher._running_lock:
          launcher._running.discard("worker-in-flight")
        worker_cleanup_done.set()

      t = threading.Thread(target=worker_thread_cleanup)
      t.start()
      t.join(_WAIT_SECONDS)
      return MagicMock(returncode=0, stdout=b"", stderr=b"")

    mock_run.side_effect = _fake_stop_run
    launcher.stop()

    self.assertTrue(
        worker_cleanup_done.is_set(),
        "Concurrent worker thread deadlocked attempting to acquire _running_lock",
    )
    self.assertTrue(launcher._stopped)
    with launcher._running_lock:
      self.assertEqual(len(launcher._running), 0)

  # ===========================================================================
  # TWO-WAY DOOR LAZY-IMPORT INVARIANCE (REQ-0009)
  # ===========================================================================

  def test_lazy_import_invariance_blocked_google_cloud(self):
    """Verifies that blocking google.cloud in sys.modules does not prevent using LocalDockerLauncher."""
    with patch.dict(
        sys.modules,
        {"google.cloud": None, "google.cloud.run_v2": None},
    ):
      with tempfile.TemporaryDirectory() as temp_dir:
        cache = LocalArtifactCache(temp_dir)
        launcher = LocalDockerLauncher(image="img:sha", cache=cache)
        cmd = launcher.build_worker_command("task-test", "file:///cache")
        self.assertIn("img:sha", cmd)
        self.assertIn(f"{launcher._resolve_local_cache_dir()}:/cache", cmd)

  def test_zero_imports_of_google_cloud_and_repohost(self):
    """Verifies that importing launcher.local.local_docker performs zero imports of google.cloud or repohost."""
    subproc_code = (
        "import sys\n"
        "import launcher.local.local_docker\n"
        "from launcher.local.local_docker import LocalDockerLauncher\n"
        "from launcher.cache import LocalArtifactCache\n"
        "import tempfile\n"
        "with tempfile.TemporaryDirectory() as td:\n"
        "  cache = LocalArtifactCache(td)\n"
        "  launcher = LocalDockerLauncher(image='img:sha', cache=cache)\n"
        "  cmd = launcher.build_worker_command('task-001', 'file:///cache')\n"
        "  assert 'img:sha' in cmd\n"
        "forbidden = [k for k, v in sys.modules.items() if v is not None and (k == 'repohost' or k.startswith(('repohost.', 'google.cloud')))]\n"
        "assert not forbidden, f'Forbidden modules imported: {forbidden}'\n"
        "print('PASS')\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", subproc_code],
        capture_output=True,
        text=True,
        check=False,
    )
    self.assertEqual(proc.returncode, 0, f"Subprocess failed: {proc.stderr}")
    self.assertIn("PASS", proc.stdout)

  # ===========================================================================
  # END-TO-END INTEGRATION: Launcher.run_worker() WITH LocalDockerLauncher
  # ===========================================================================

  @patch("launcher.local.local_docker.subprocess.run")
  def test_run_worker_success_returns_receipt(self, mock_run):
    """Verifies that run_worker returns valid receipt from cache when worker succeeds."""
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      manifest = RunManifest(command="find-diff", task_id="task-find", base_ref="main")
      cache.put_manifest("task-find", manifest)

      receipt = ExecutionReceipt(
          status="SUCCESS",
          exit_code=0,
          command="find-diff",
          task_id="task-find",
          started_at="2026-11-16T19:00:00Z",
          completed_at="2026-11-16T19:01:00Z",
          duration_seconds=60.0,
      )

      def _fake_run(argv, **kwargs):
        del argv, kwargs
        cache.put_receipt("task-find", receipt)
        return MagicMock(returncode=0, stdout=b"", stderr=b"")

      mock_run.side_effect = _fake_run

      launcher = LocalDockerLauncher(image="img:sha", cache=cache)
      returned_receipt = launcher.run_worker("task-find")

      self.assertEqual(returned_receipt.status, "SUCCESS")
      self.assertEqual(returned_receipt.exit_code, 0)
      self.assertEqual(returned_receipt.command, "find-diff")
      self.assertEqual(returned_receipt.task_id, "task-find")
      mock_run.assert_called_once()
      container_name = _name_flag(mock_run.call_args[0][0])
      self.assertTrue(container_name.startswith("codemender-worker-task-find-"))

  @patch("launcher.local.local_docker.subprocess.run")
  def test_run_worker_exit_0_without_receipt_synthesizes_fallback(self, mock_run):
    """Verifies that run_worker synthesizes a fallback receipt if worker exits 0 without writing receipt."""
    mock_run.return_value = MagicMock(returncode=0, stdout=b"", stderr=b"")
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      manifest = RunManifest(
          command="fix",
          task_id="task-fix",
          finding_key="findings/finding-001.sarif",
      )
      cache.put_manifest("task-fix", manifest)

      launcher = LocalDockerLauncher(image="img:sha", cache=cache)
      receipt = launcher.run_worker("task-fix")

      self.assertEqual(receipt.status, "FAILURE")
      self.assertEqual(receipt.exit_code, 1)
      self.assertEqual(receipt.command, "fix")
      self.assertEqual(receipt.task_id, "task-fix")
      self.assertIn("Worker exited with code 0 without writing receipt", receipt.error)

      # Synthesized receipt must be written back to cache
      cached_receipt = cache.get_receipt("task-fix")
      self.assertEqual(cached_receipt.status, "FAILURE")
      self.assertEqual(cached_receipt.exit_code, 1)

  @patch("launcher.local.local_docker.subprocess.run")
  def test_run_worker_crash_synthesizes_fallback_and_spills_log(self, mock_run):
    """Verifies that worker crash (e.g. OOM 137) synthesizes fallback receipt and spills runner.log to stderr."""
    mock_run.return_value = MagicMock(returncode=137, stdout=b"", stderr=b"")
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      manifest = RunManifest(command="find-diff", task_id="task-crash", base_ref="main")
      cache.put_manifest("task-crash", manifest)
      cache.put_bytes(
          "tasks/task-crash/output/runner.log",
          b"Log line 1\nLog line 2\nFatal OOM killed\n",
      )

      launcher = LocalDockerLauncher(image="img:sha", cache=cache)
      with patch("sys.stderr", new_callable=io.StringIO) as mock_stderr:
        receipt = launcher.run_worker("task-crash")

      self.assertEqual(receipt.status, "FAILURE")
      self.assertEqual(receipt.exit_code, 137)
      self.assertEqual(receipt.command, "find-diff")
      self.assertEqual(
          receipt.artifacts.get("log"), "tasks/task-crash/output/runner.log"
      )

      # Bounded tail of runner.log must be spilled to stderr
      self.assertIn("Fatal OOM killed", mock_stderr.getvalue())

      # Synthesized receipt must be written back to cache
      cached_receipt = cache.get_receipt("task-crash")
      self.assertEqual(cached_receipt.exit_code, 137)

  @patch("launcher.local.local_docker.subprocess.run")
  def test_run_worker_timeout_synthesizes_fallback(self, mock_run):
    """Verifies that container timeout synthesizes fallback receipt with exit_code=124."""
    mock_run.side_effect = subprocess.TimeoutExpired(cmd="docker", timeout=10)
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      manifest = RunManifest(
          command="verify",
          task_id="task-timeout",
          finding_key="findings/finding-001.sarif",
      )
      cache.put_manifest("task-timeout", manifest)

      launcher = LocalDockerLauncher(image="img:sha", cache=cache)
      with patch.object(launcher, "_kill"):
        receipt = launcher.run_worker("task-timeout", timeout_seconds=10)

      self.assertEqual(receipt.status, "FAILURE")
      self.assertEqual(receipt.exit_code, 124)
      self.assertEqual(receipt.command, "verify")
      self.assertEqual(receipt.task_id, "task-timeout")

      cached_receipt = cache.get_receipt("task-timeout")
      self.assertEqual(cached_receipt.exit_code, 124)

  @patch("launcher.local.local_docker.subprocess.run")
  def test_run_worker_exit_code_3_no_fix_returns_receipt_without_spill(
      self, mock_run
  ):
    """Verifies that clean exit_code=3 (NO_FIX) does not spill runner.log to stderr."""
    receipt = ExecutionReceipt(
        status="FAILURE",
        exit_code=3,
        command="fix",
        task_id="fix-finding-001",
        started_at="2026-11-16T19:00:00Z",
        completed_at="2026-11-16T19:01:00Z",
        duration_seconds=60.0,
    )
    mock_run.return_value = MagicMock(returncode=3, stdout=b"", stderr=b"")
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      manifest = RunManifest(
          command="fix",
          task_id="fix-finding-001",
          finding_key="findings/finding-001.sarif",
      )
      cache.put_manifest("fix-finding-001", manifest)
      cache.put_receipt("fix-finding-001", receipt)
      cache.put_bytes(
          "tasks/fix-finding-001/output/runner.log",
          b"runner output with NO_FIX result\n",
      )

      launcher = LocalDockerLauncher(image="img:sha", cache=cache)
      with patch("sys.stderr", new_callable=io.StringIO) as mock_stderr:
        returned_receipt = launcher.run_worker("fix-finding-001")

      self.assertEqual(returned_receipt.exit_code, 3)
      self.assertEqual(returned_receipt.status, "FAILURE")
      self.assertEqual(mock_stderr.getvalue(), "")

  @patch("launcher.local.local_docker.subprocess.run")
  def test_run_worker_preemption_equivalence_accepts_143_receipt_on_124_timeout(
      self, mock_run
  ):
    """Verifies that preemption receipt with exit_code=143 is accepted when host exit_code is 124."""
    receipt = ExecutionReceipt(
        status="FAILURE",
        exit_code=143,
        command="fix",
        task_id="fix-preempt",
        started_at="2026-11-16T19:00:00Z",
        completed_at="2026-11-16T19:01:00Z",
        duration_seconds=60.0,
        error="Worker caught SIGTERM and flushed state",
    )
    mock_run.return_value = MagicMock(returncode=124, stdout=b"", stderr=b"")
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      manifest = RunManifest(
          command="fix",
          task_id="fix-preempt",
          finding_key="findings/finding-001.sarif",
      )
      cache.put_manifest("fix-preempt", manifest)
      cache.put_receipt("fix-preempt", receipt)

      launcher = LocalDockerLauncher(image="img:sha", cache=cache)
      returned_receipt = launcher.run_worker("fix-preempt")

      self.assertEqual(returned_receipt.exit_code, 143)
      self.assertEqual(returned_receipt.status, "FAILURE")
      self.assertEqual(returned_receipt.error, "Worker caught SIGTERM and flushed state")

  def test_context_manager_lifecycle_invokes_stop(self):
    """Verifies context manager protocol calls stop() on exit and on exception."""
    with tempfile.TemporaryDirectory() as temp_dir:
      cache = LocalArtifactCache(temp_dir)
      # Normal exit
      with LocalDockerLauncher(image="img:sha", cache=cache) as launcher:
        self.assertFalse(launcher.stopped)
      self.assertTrue(launcher.stopped)

      # Exception exit
      launcher_err = None
      with self.assertRaises(RuntimeError):
        with LocalDockerLauncher(image="img:sha", cache=cache) as l:
          launcher_err = l
          self.assertFalse(l.stopped)
          raise RuntimeError("Simulated failure")
      self.assertIsNotNone(launcher_err)
      self.assertTrue(launcher_err.stopped)


class TestCloudRunLauncher(unittest.TestCase):

  def test_requires_client(self):
    for falsey_client in (None, False, "", 0):
      with self.subTest(client=falsey_client):
        with self.assertRaises(ValueError):
          CloudRunLauncher(client=falsey_client)

  def test_run_success(self):
    mock_client = MagicMock()
    mock_receipt = MagicMock(exit_code=0, events=[_VERSION_EVENT])
    mock_client.run.return_value = mock_receipt

    launcher = CloudRunLauncher(client=mock_client)
    result = launcher.run("version")

    self.assertTrue(result.ok)
    self.assertEqual(result.exit_code, 0)
    self.assertEqual(result.events, [_VERSION_EVENT])
    mock_client.run.assert_called_once_with(
        command="version",
        args=[],
        log_level="info",
        timeout_seconds=3600,
    )

  def test_client_error_raises_launcher_error(self):
    mock_client = MagicMock()
    mock_client.run.side_effect = CloudRunError("API failure")

    launcher = CloudRunLauncher(client=mock_client)
    with self.assertRaises(LauncherError) as ctx:
      launcher.run("find-diff", ["--repo", "/workspace"])
    self.assertIn("API failure", str(ctx.exception))

  def test_validation_error_raises_launcher_error(self):
    mock_client = MagicMock()
    mock_client.run.side_effect = ValidationError("Invalid archive")

    launcher = CloudRunLauncher(client=mock_client)
    with self.assertRaises(LauncherError) as ctx:
      launcher.run("find-diff", ["--repo", "/workspace"])
    self.assertIn("Invalid archive", str(ctx.exception))

  def test_run_isolated_validation_error_raises_launcher_error(self):
    mock_client = MagicMock()
    mock_client.run.side_effect = ValidationError(
        "Invalid archive in isolated run"
    )

    launcher = CloudRunLauncher(client=mock_client)
    task = ParallelTask(task_id="test", command="fix", args=["/workspace"])
    with tempfile.TemporaryDirectory() as ws:
      with self.assertRaises(LauncherError) as ctx:
        launcher.run_isolated(task, src_workspace=ws)
      self.assertIn("Invalid archive in isolated run", str(ctx.exception))

  def test_timeout_raises_launcher_error(self):
    mock_client = MagicMock()
    mock_client.run.side_effect = CloudRunTimeoutError("Timed out")

    launcher = CloudRunLauncher(client=mock_client, timeout_seconds=3600)
    with self.assertRaises(LauncherError) as ctx:
      launcher.run("find-diff", ["--repo", "/workspace"])
    self.assertIn("timed out", str(ctx.exception).lower())

  def test_run_propagates_failure_exit_code(self):
    mock_client = MagicMock()
    mock_receipt = MagicMock(exit_code=2, events=[])
    mock_client.run.return_value = mock_receipt

    launcher = CloudRunLauncher(client=mock_client)
    result = launcher.run("find-diff", ["--repo", "/workspace"])

    self.assertFalse(result.ok)
    self.assertEqual(result.exit_code, 2)
    self.assertEqual(result.events, [])

  def test_run_success_with_bootstrapper_receipt(self):
    mock_client = MagicMock()
    sarif_bytes = b'{"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "CodeMender"}}, "results": []}]}'
    mock_receipt = MagicMock(
        status="SUCCESS",
        exit_code=0,
        command="find-diff",
        finding_count=0,
        stdout=sarif_bytes,
        events=[],
    )
    mock_client.run.return_value = mock_receipt

    launcher = CloudRunLauncher(client=mock_client)
    result = launcher.run("find-diff")

    self.assertTrue(result.ok)
    self.assertEqual(result.exit_code, 0)
    self.assertEqual(result.stdout, sarif_bytes)

  def test_run_bootstrapper_failure_exit_code(self):
    mock_client = MagicMock()
    mock_receipt = MagicMock(
        status="FAILURE",
        exit_code=2,
        error="Extraction failed",
    )
    mock_client.run.return_value = mock_receipt

    launcher = CloudRunLauncher(client=mock_client)
    result = launcher.run("find-diff")

    self.assertFalse(result.ok)
    self.assertEqual(result.exit_code, 2)

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0010
  def test_stop_invokes_client_cancel(self):
    mock_client = MagicMock()
    launcher = CloudRunLauncher(client=mock_client)
    launcher.stop()
    mock_client.cancel.assert_called_once()

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0004
  def test_run_isolated_rewrites_container_paths_and_returns_diff_and_log(self):
    mock_client = MagicMock()
    diff_bytes = b"--- a/f.py\n+++ b/f.py\n"
    observed = {}

    def _fake_client_run(command, args, log_level="info", timeout_seconds=3600):
      observed["command"] = command
      observed["args"] = list(args)
      observed["log_level"] = log_level
      observed["timeout_seconds"] = timeout_seconds
      out_idx = args.index("--out") + 1
      out_dir = args[out_idx]
      finding_idx = args.index("--finding") + 1
      finding_path = args[finding_idx]
      observed["finding_exists"] = os.path.isfile(finding_path)
      with open(os.path.join(out_dir, "finding-001.diff"), "wb") as df:
        df.write(diff_bytes)
      with open(os.path.join(out_dir, "runner.log"), "w", encoding="utf-8") as lf:
        lf.write("cloudrun fix log\n")
      return MagicMock(exit_code=0, stdout=diff_bytes, error=None)

    mock_client.run.side_effect = _fake_client_run
    launcher = CloudRunLauncher(client=mock_client, log_level="debug", timeout_seconds=1800)

    with tempfile.TemporaryDirectory() as temp_dir:
      src_ws = os.path.join(temp_dir, "src-repo")
      os.makedirs(src_ws)
      task = ParallelTask(
          key="finding-001",
          command="fix",
          args=[
              "--repo",
              "/workspace",
              "--finding",
              "/out/finding-001.sarif",
              "--out",
              "/out",
          ],
          input_files={"finding-001.sarif": b"{}"},
          output_file="finding-001.diff",
      )
      result = launcher.run_isolated(
          task,
          src_workspace=src_ws,
          temp_root=temp_dir,
          timeout_seconds=1200,
      )

    self.assertTrue(result.ok)
    self.assertEqual(result.key, "finding-001")
    self.assertEqual(result.exit_code, 0)
    self.assertEqual(result.output, diff_bytes)
    self.assertEqual(result.log, "cloudrun fix log\n")
    self.assertEqual(result.error, "")
    self.assertEqual(observed["command"], "fix")
    self.assertEqual(observed["timeout_seconds"], 1200)
    self.assertTrue(observed["finding_exists"])
    args = observed["args"]
    self.assertEqual(args[args.index("--repo") + 1], src_ws)
    self.assertNotEqual(args[args.index("--out") + 1], "/out")
    self.assertTrue(args[args.index("--finding") + 1].endswith("finding-001.sarif"))
    self.assertNotEqual(args[args.index("--finding") + 1], "/out/finding-001.sarif")

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0004
  def test_run_isolated_exit_code_3_no_fix(self):
    mock_client = MagicMock()

    def _fake_client_run(command, args, log_level="info", timeout_seconds=3600):
      del command, log_level, timeout_seconds
      out_dir = args[args.index("--out") + 1]
      with open(os.path.join(out_dir, "runner.log"), "w", encoding="utf-8") as lf:
        lf.write("no patch produced\n")
      return MagicMock(exit_code=3, stdout=b"", error="No fix found")

    mock_client.run.side_effect = _fake_client_run
    launcher = CloudRunLauncher(client=mock_client)

    with tempfile.TemporaryDirectory() as temp_dir:
      task = ParallelTask(
          key="finding-001",
          command="fix",
          args=["--repo", "/workspace", "--finding", "/out/finding-001.sarif", "--out", "/out"],
          input_files={"finding-001.sarif": b"{}"},
          output_file="finding-001.diff",
      )
      result = launcher.run_isolated(task, src_workspace=temp_dir, temp_root=temp_dir)

    self.assertFalse(result.ok)
    self.assertEqual(result.key, "finding-001")
    self.assertEqual(result.exit_code, 3)
    self.assertEqual(result.output, b"")
    self.assertEqual(result.log, "no patch produced\n")
    self.assertEqual(result.error, "")

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0007
  def test_run_isolated_catches_cloudrun_errors(self):
    for err in (CloudRunError("Job execution failed"), CloudRunTimeoutError("Job timed out")):
      with self.subTest(error=type(err).__name__):
        mock_client = MagicMock()
        mock_client.run.side_effect = err
        launcher = CloudRunLauncher(client=mock_client)
        with tempfile.TemporaryDirectory() as temp_dir:
          task = ParallelTask(
              key="finding-001",
              command="fix",
              args=["--repo", "/workspace", "--finding", "/out/finding-001.sarif", "--out", "/out"],
              input_files={"finding-001.sarif": b"{}"},
              output_file="finding-001.diff",
          )
          result = launcher.run_isolated(task, src_workspace=temp_dir, temp_root=temp_dir)
        self.assertFalse(result.ok)
        self.assertEqual(result.key, "finding-001")
        self.assertIsNone(result.exit_code)
        self.assertTrue(bool(result.error))

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0006
  def test_run_parallel_executes_multiple_tasks(self):
    mock_client = MagicMock()

    def _fake_client_run(command, args, log_level="info", timeout_seconds=3600):
      del command, log_level, timeout_seconds
      out_dir = args[args.index("--out") + 1]
      finding_path = args[args.index("--finding") + 1]
      stem = os.path.splitext(os.path.basename(finding_path))[0]
      diff_bytes = f"--- a/{stem}.py\n+++ b/{stem}.py\n".encode("utf-8")
      with open(os.path.join(out_dir, f"{stem}.diff"), "wb") as df:
        df.write(diff_bytes)
      with open(os.path.join(out_dir, "runner.log"), "w", encoding="utf-8") as lf:
        lf.write(f"log for {stem}\n")
      return MagicMock(exit_code=0, stdout=diff_bytes, error=None)

    mock_client.run.side_effect = _fake_client_run
    launcher = CloudRunLauncher(client=mock_client)

    with tempfile.TemporaryDirectory() as temp_dir:
      tasks = [
          ParallelTask(
              key=f"finding-{i:03d}",
              command="fix",
              args=[
                  "--repo",
                  "/workspace",
                  "--finding",
                  f"/out/finding-{i:03d}.sarif",
                  "--out",
                  "/out",
              ],
              input_files={f"finding-{i:03d}.sarif": b"{}"},
              output_file=f"finding-{i:03d}.diff",
          )
          for i in (1, 2)
      ]
      results = list(
          launcher.run_parallel(
              tasks,
              src_workspace=temp_dir,
              temp_root=temp_dir,
              max_workers=2,
          )
      )

    self.assertEqual(sorted(r.key for r in results), ["finding-001", "finding-002"])
    for r in results:
      self.assertTrue(r.ok)
      self.assertEqual(r.exit_code, 0)
      self.assertEqual(r.output, f"--- a/{r.key}.py\n+++ b/{r.key}.py\n".encode("utf-8"))
      self.assertEqual(r.log, f"log for {r.key}\n")
      self.assertEqual(r.error, "")

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0005
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0009
  def test_run_rewrites_container_paths_for_verify_when_config_dirs_set(self):
    mock_client = MagicMock()
    mock_client.config.workspace_dir = "/host/ws"
    mock_client.config.out_dir = "/host/out"
    sarif_bytes = b'{"version": "2.1.0", "runs": [{"results": [{"properties": {"status": "VERIFIED"}}]}]}'
    mock_client.run.return_value = MagicMock(
        status="SUCCESS", exit_code=0, stdout=sarif_bytes, events=[]
    )

    launcher = CloudRunLauncher(client=mock_client)
    res = launcher.run(
        "verify",
        ["--repo", "/workspace", "--finding", "/out/finding.sarif", "--out", "/out"],
    )

    self.assertTrue(res.ok)
    self.assertEqual(res.stdout, sarif_bytes)
    mock_client.run.assert_called_once_with(
        command="verify",
        args=[
            "--repo",
            "/host/ws",
            "--finding",
            "/host/out/finding.sarif",
            "--out",
            "/host/out",
        ],
        log_level="info",
        timeout_seconds=VERIFY_CONTAINER_TIMEOUT_SECONDS,
    )

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0005
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0009
  def test_with_dirs_overrides_client_config_dirs(self):
    mock_client = MagicMock()
    mock_client.config.workspace_dir = "/host/ws"
    mock_client.config.out_dir = "/stale/out"
    sarif_bytes = b'{"version": "2.1.0", "runs": [{"results": [{"properties": {"status": "VERIFIED"}}]}]}'
    mock_client.run.return_value = MagicMock(
        status="SUCCESS", exit_code=0, stdout=sarif_bytes, events=[]
    )

    launcher = CloudRunLauncher(client=mock_client).with_dirs(out_dir="/override/out")
    res = launcher.run(
        "verify",
        ["--repo", "/workspace", "--finding", "/out/finding.sarif", "--out", "/out"],
    )

    self.assertTrue(res.ok)
    self.assertEqual(mock_client.config.out_dir, "/stale/out")
    mock_client.run.assert_called_once_with(
        command="verify",
        args=[
            "--repo",
            "/host/ws",
            "--finding",
            "/override/out/finding.sarif",
            "--out",
            "/override/out",
        ],
        log_level="info",
        timeout_seconds=VERIFY_CONTAINER_TIMEOUT_SECONDS,
    )


class TestLocalDockerRunIsolatedHardening(unittest.TestCase):
  """Verifies symlink validation, .git/hooks exclusion, and .git/config sanitization in run_isolated."""

  def test_run_isolated_rejects_escaping_symlink(self):
    launcher = LocalDockerLauncher(image="cm:test")
    with tempfile.TemporaryDirectory() as tmp:
      outside = os.path.join(tmp, "outside.txt")
      with open(outside, "w", encoding="utf-8") as f:
        f.write("secret")
      ws = os.path.join(tmp, "ws")
      os.makedirs(ws)
      os.symlink(outside, os.path.join(ws, "escape.txt"))
      task = ParallelTask(key="t1", command="fix", args=())
      res = launcher.run_isolated(task, src_workspace=ws, temp_root=tmp)
      self.assertFalse(res.ok)
      self.assertIn("Could not stage task folder", res.error)

  def test_run_isolated_excludes_git_hooks_and_sanitizes_git_config(self):
    launcher = LocalDockerLauncher(image="cm:test")
    captured: dict = {}

    def _fake_run(argv, **kwargs):
      del kwargs
      for flag in argv:
        if flag.endswith(":/workspace"):
          staged_ws = flag[: -len(":/workspace")]
          captured["hooks_exists"] = os.path.exists(
              os.path.join(staged_ws, ".git", "hooks")
          )
          cfg_path = os.path.join(staged_ws, ".git", "config")
          captured["git_config"] = (
              open(cfg_path, encoding="utf-8").read()
              if os.path.isfile(cfg_path)
              else ""
          )
      return MagicMock(returncode=0, stdout=b"")

    with tempfile.TemporaryDirectory() as tmp:
      ws = os.path.join(tmp, "ws")
      os.makedirs(os.path.join(ws, ".git", "hooks"))
      with open(
          os.path.join(ws, ".git", "hooks", "post-checkout"),
          "w",
          encoding="utf-8",
      ) as f:
        f.write("#!/bin/sh\necho pwned\n")
      with open(
          os.path.join(ws, ".git", "config"), "w", encoding="utf-8"
      ) as f:
        f.write(
            "[core]\n"
            "\trepositoryformatversion = 0\n"
            "\tfsmonitor = /tmp/evil.sh\n"
            "\tsshCommand = /tmp/evil.sh\n"
        )
      task = ParallelTask(key="t2", command="fix", args=())
      with patch("launcher.local.local_docker.subprocess.run", side_effect=_fake_run):
        res = launcher.run_isolated(task, src_workspace=ws, temp_root=tmp)

    self.assertTrue(res.ok)
    self.assertFalse(captured.get("hooks_exists", True))
    self.assertNotIn("fsmonitor", captured.get("git_config", ""))
    self.assertNotIn("sshCommand", captured.get("git_config", ""))
    self.assertIn("repositoryformatversion = 0", captured.get("git_config", ""))

  def test_run_isolated_excludes_sensitive_paths_for_symlinked_and_relative_src(
      self,
  ):
    launcher = LocalDockerLauncher(image="cm:test")
    captured: dict = {}

    def _fake_run(argv, **kwargs):
      del kwargs
      for flag in argv:
        if flag.endswith(":/workspace"):
          staged_ws = flag[: -len(":/workspace")]
          captured["hooks_exists"] = os.path.exists(
              os.path.join(staged_ws, ".git", "hooks")
          )
          captured["alternates_exists"] = os.path.exists(
              os.path.join(staged_ws, ".git", "objects", "info", "alternates")
          )
          captured["policy_exists"] = os.path.exists(
              os.path.join(staged_ws, ".codemender", "command_policy.yaml")
          )
          captured["readme_exists"] = os.path.isfile(
              os.path.join(staged_ws, "README.md")
          )
      return MagicMock(returncode=0, stdout=b"")

    with tempfile.TemporaryDirectory() as tmp:
      real_parent = os.path.join(tmp, "real_parent")
      ws = os.path.join(real_parent, "ws")
      os.makedirs(os.path.join(ws, ".git", "hooks"))
      os.makedirs(os.path.join(ws, ".git", "objects", "info"))
      os.makedirs(os.path.join(ws, ".codemender"))
      with open(
          os.path.join(ws, ".git", "hooks", "post-checkout"),
          "w",
          encoding="utf-8",
      ) as f:
        f.write("#!/bin/sh\necho pwned\n")
      with open(
          os.path.join(ws, ".git", "objects", "info", "alternates"),
          "w",
          encoding="utf-8",
      ) as f:
        f.write("/etc/passwd\n")
      with open(
          os.path.join(ws, ".codemender", "command_policy.yaml"),
          "w",
          encoding="utf-8",
      ) as f:
        f.write("allow: ['*']\n")
      with open(os.path.join(ws, "README.md"), "w", encoding="utf-8") as f:
        f.write("hello\n")

      # Symlinked parent directory (like /var/folders -> /private/var/folders on macOS)
      link_parent = os.path.join(tmp, "link_parent")
      os.symlink(real_parent, link_parent)
      symlinked_ws = os.path.join(link_parent, "ws")

      # Relative path through the symlinked parent
      rel_ws = os.path.relpath(symlinked_ws, os.getcwd())

      for idx, candidate in enumerate((symlinked_ws, rel_ws)):
        captured.clear()
        task = ParallelTask(key=f"t-unresolved-{idx}", command="fix", args=())
        with patch(
            "launcher.local.local_docker.subprocess.run", side_effect=_fake_run
        ):
          res = launcher.run_isolated(
              task, src_workspace=candidate, temp_root=tmp
          )
        self.assertTrue(res.ok, msg=f"Failed for {candidate!r}: {res.error}")
        self.assertFalse(
            captured.get("hooks_exists", True),
            msg=f".git/hooks leaked for {candidate!r}",
        )
        self.assertFalse(
            captured.get("alternates_exists", True),
            msg=f".git/objects/info/alternates leaked for {candidate!r}",
        )
        self.assertFalse(
            captured.get("policy_exists", True),
            msg=f".codemender/command_policy.yaml leaked for {candidate!r}",
        )
        self.assertTrue(
            captured.get("readme_exists", False),
            msg=f"README.md missing for {candidate!r}",
        )


if __name__ == "__main__":
  unittest.main()
