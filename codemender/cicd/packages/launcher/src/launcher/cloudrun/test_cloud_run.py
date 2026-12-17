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

# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0009
# Governing: docs/openspec/specs/tech/components/runner-attribution/spec.md#req-0002
"""Unit tests for launcher.cloudrun module, configuration, and lazy-import invariants."""

from __future__ import annotations

import io
import os
import subprocess
import sys
import unittest
from unittest.mock import MagicMock, patch

import launcher.cloudrun.client as client_module
from launcher.base import (
  LauncherError,
  ParallelTask,
)
from launcher.cloudrun.client import (
  CloudRunClient,
  CloudRunConfig,
  CloudRunError,
  CloudRunTimeoutError,
  ExecutionReceipt,
)
from launcher.cloudrun.cloud_run import CloudRunLauncher
from launcher.timeouts import (
    SANDBOX_JOB_TIMEOUT_SECONDS,
    VERIFY_CONTAINER_TIMEOUT_SECONDS,
)
from launcher.validators import ValidationError


def _fake_popen(returncode=0, stdout="", stderr="", timeout=False):
  mock_proc = MagicMock()
  mock_proc.returncode = returncode
  mock_proc.poll.return_value = None if timeout else returncode
  mock_proc.stdout = io.StringIO(stdout)
  mock_proc.stderr = io.StringIO(stderr)
  if timeout:
    mock_proc.wait.side_effect = subprocess.TimeoutExpired(
        cmd="gcloud", timeout=10
    )
  else:
    mock_proc.wait.return_value = returncode
  return mock_proc


class TestCloudRunConfig(unittest.TestCase):
  """Tests for CloudRunConfig defaults, environment resolution, and resource paths."""

  def test_config_defaults(self):
    """Verifies default values when no environment variables are set."""
    with patch.dict(os.environ, {}, clear=True):
      cfg = CloudRunConfig()
      self.assertEqual(cfg.project, "")
      self.assertEqual(cfg.region, "us-central1")
      self.assertEqual(cfg.job_name, "codemender-runner")

  def test_config_env_resolution(self):
    """Verifies resolution of project, region, and job_name from standard env vars."""
    env = {
        "GOOGLE_CLOUD_PROJECT": "test-project-123",
        "CLOUD_RUN_REGION": "europe-west1",
        "CLOUD_RUN_JOB_NAME": "custom-codemender-job",
    }
    with patch.dict(os.environ, env, clear=True):
      cfg = CloudRunConfig()
      self.assertEqual(cfg.project, "test-project-123")
      self.assertEqual(cfg.region, "europe-west1")
      self.assertEqual(cfg.job_name, "custom-codemender-job")

  def test_config_explicit_parameters(self):
    """Verifies that explicitly passed constructor arguments are retained."""
    cfg = CloudRunConfig(
        project="explicit-proj",
        region="us-west1",
        job_name="explicit-job",
    )
    self.assertEqual(cfg.project, "explicit-proj")
    self.assertEqual(cfg.region, "us-west1")
    self.assertEqual(cfg.job_name, "explicit-job")

  def test_config_explicit_precedence_over_env(self):
    """Verifies that explicit arguments take precedence over environment variables."""
    env = {
        "GOOGLE_CLOUD_PROJECT": "env-project",
        "CLOUD_RUN_REGION": "env-region",
        "CLOUD_RUN_JOB_NAME": "env-job",
    }
    with patch.dict(os.environ, env, clear=True):
      cfg = CloudRunConfig(
          project="override-proj",
          region="override-region",
          job_name="override-job",
      )
      self.assertEqual(cfg.project, "override-proj")
      self.assertEqual(cfg.region, "override-region")
      self.assertEqual(cfg.job_name, "override-job")

  def test_config_fallback_env_resolution(self):
    """Verifies fallback environment variables for project, region, and job_name."""
    env = {
        "CODEMENDER_GCP_PROJECT_ID": "codemender-proj",
        "CODEMENDER_GCP_REGION": "us-east4",
        "CODEMENDER_CLOUD_RUN_JOB_NAME": "codemender-alt-job",
    }
    with patch.dict(os.environ, env, clear=True):
      cfg = CloudRunConfig()
      self.assertEqual(cfg.project, "codemender-proj")
      self.assertEqual(cfg.region, "us-east4")
      self.assertEqual(cfg.job_name, "codemender-alt-job")

  def test_config_bucket_fallback_from_project(self):
    """Verifies transit bucket name fallback derived from GCP project ID."""
    env = {"GOOGLE_CLOUD_PROJECT": "proj-xyz"}
    with patch.dict(os.environ, env, clear=True):
      cfg = CloudRunConfig()
      self.assertEqual(cfg.bucket, "codemender-reports-proj-xyz")

  def test_config_base_sha_and_base_ref(self):
    """Verifies base_sha and base_ref resolution from environment."""
    with patch.dict(os.environ, {"BASE_SHA": "origin/main"}, clear=True):
      cfg = CloudRunConfig()
      self.assertEqual(cfg.base_sha, "origin/main")
      self.assertEqual(cfg.base_ref, "origin/main")

  def test_config_resource_paths(self):
    """Verifies Cloud Run v2 parent and job_path resource path formatting."""
    cfg = CloudRunConfig(
        project="my-project",
        region="us-central1",
        job_name="my-job",
    )
    self.assertEqual(cfg.parent, "projects/my-project/locations/us-central1")
    self.assertEqual(
        cfg.job_path,
        "projects/my-project/locations/us-central1/jobs/my-job",
    )


class TestLazyImportInvariant(unittest.TestCase):
  """Tests verifying Two-Way Door lazy-import boundaries per REQ-0009."""

  def test_lazy_import_with_blocked_google_cloud(self):
    """Asserts importing launcher.base and launcher.local succeeds without ImportError

    when google.cloud and google.cloud.run_v2 are blocked in sys.modules, while
    importing launcher.cloudrun raises ImportError.
    """
    with patch.dict(
        sys.modules,
        {"google.cloud": None, "google.cloud.run_v2": None},
    ):
      saved_modules = {}
      for key in list(sys.modules.keys()):
        if key.startswith("launcher"):
          saved_modules[key] = sys.modules.pop(key)

      try:
        import launcher.base  # pylint: disable=g-import-not-at-top
        import launcher.local  # pylint: disable=g-import-not-at-top

        self.assertIsNotNone(launcher.base)
        self.assertIsNotNone(launcher.local)

        with self.assertRaises((ImportError, ModuleNotFoundError)):
          import launcher.cloudrun  # pylint: disable=g-import-not-at-top
      finally:
        sys.modules.update(saved_modules)

  def test_lazy_import_fresh_subprocess(self):
    """Asserts core launcher modules import in an isolated fresh Python process without google.cloud."""
    subproc_code = (
        "import sys\n"
        "sys.modules['google.cloud'] = None\n"
        "sys.modules['google.cloud.run_v2'] = None\n"
        "import launcher.base\n"
        "import launcher.local\n"
        "print('PASS')\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", subproc_code],
        capture_output=True,
        text=True,
        check=False,
    )
    self.assertEqual(
        result.returncode,
        0,
        f"Fresh process failed with stderr: {result.stderr}",
    )
    self.assertIn("PASS", result.stdout)


class TestCloudRunClientRunWorker(unittest.TestCase):
  """Tests for CloudRunClient.run_worker dispatch, environment scrubbing, and legacy retirement."""

  def test_run_worker_dispatch(self):
    """Verifies that run_worker constructs the exact RunJobRequest and dispatches it."""
    from unittest.mock import MagicMock  # pylint: disable=g-import-not-at-top

    mock_jobs_client = MagicMock()
    mock_op = MagicMock()
    mock_op.name = (
        "projects/test-p/locations/us-central1/jobs/test-j/executions/exec-123"
    )
    mock_op.metadata.name = (
        "projects/test-p/locations/us-central1/jobs/test-j/executions/exec-123"
    )
    mock_op.result.return_value = MagicMock(succeeded_count=1)
    mock_jobs_client.run_job.return_value = mock_op

    cfg = CloudRunConfig(
        project="test-p", region="us-central1", job_name="test-j"
    )
    client = CloudRunClient(
        config=cfg,
        jobs_client=mock_jobs_client,
    )

    exit_code = client.run_worker(
        task_id="find",
        cache_uri="gs://my-bucket/cache",
        timeout_seconds=600,
    )
    self.assertEqual(exit_code, 0)
    mock_jobs_client.run_job.assert_called_once()
    mock_op.result.assert_called_once_with(timeout=600)
    call_args = mock_jobs_client.run_job.call_args
    request = call_args.kwargs.get("request") or call_args.args[0]
    self.assertEqual(
        request.name, "projects/test-p/locations/us-central1/jobs/test-j"
    )
    self.assertEqual(len(request.overrides.container_overrides), 1)
    co = request.overrides.container_overrides[0]
    self.assertEqual(
        list(co.args), ["--cache-uri", "gs://my-bucket/cache", "--task-id", "find"]
    )
    env_dict = {e.name: e.value for e in co.env}
    self.assertEqual(
        env_dict,
        {
            "CM_WORKER_CACHE_URI": "gs://my-bucket/cache",
            "CM_WORKER_TASK_ID": "find",
        },
    )

  def test_run_worker_sets_an_explicit_team_id_on_the_execution(self):
    """A configured `team_id`, including `""`, becomes `CM_TEAM_ID`."""
    for team_id in ("acme-security", ""):
      with self.subTest(team_id=team_id):
        mock_jobs_client = MagicMock()
        mock_op = MagicMock()
        mock_op.metadata.name = (
            "projects/test-p/locations/us-central1/jobs/test-j/executions/exec-team"
        )
        mock_op.result.return_value = MagicMock(succeeded_count=1)
        mock_jobs_client.run_job.return_value = mock_op

        cfg = CloudRunConfig(
            project="test-p",
            region="us-central1",
            job_name="test-j",
            team_id=team_id,
        )
        client = CloudRunClient(config=cfg, jobs_client=mock_jobs_client)
        self.assertEqual(
            client.run_worker(task_id="find", cache_uri="gs://b/c"), 0
        )
        call_args = mock_jobs_client.run_job.call_args
        request = call_args.kwargs.get("request") or call_args.args[0]
        co = request.overrides.container_overrides[0]
        self.assertEqual(
            {e.name: e.value for e in co.env},
            {
                "CM_WORKER_CACHE_URI": "gs://b/c",
                "CM_WORKER_TASK_ID": "find",
                "CM_TEAM_ID": team_id,
            },
        )

  def test_run_worker_sets_explicit_model_and_rejects_invalid(self):
    """Explicit `model` becomes `CM_MODEL`; `None` omits it; invalid raises."""
    mock_jobs_client = MagicMock()
    mock_op = MagicMock()
    mock_op.metadata.name = (
        "projects/test-p/locations/us-central1/jobs/test-j/executions/exec-m"
    )
    mock_op.result.return_value = MagicMock(succeeded_count=1)
    mock_jobs_client.run_job.return_value = mock_op

    cfg = CloudRunConfig(
        project="test-p", region="us-central1", job_name="test-j"
    )
    client = CloudRunClient(config=cfg, jobs_client=mock_jobs_client)

    self.assertEqual(
        client.run_worker(
            task_id="find", cache_uri="gs://b/c", model="gemini-4-neon"
        ),
        0,
    )
    request = mock_jobs_client.run_job.call_args.kwargs.get("request")
    co = request.overrides.container_overrides[0]
    self.assertEqual(
        {e.name: e.value for e in co.env},
        {
            "CM_WORKER_CACHE_URI": "gs://b/c",
            "CM_WORKER_TASK_ID": "find",
            "CM_MODEL": "gemini-4-neon",
        },
    )

    mock_jobs_client.run_job.reset_mock()
    self.assertEqual(
        client.run_worker(task_id="find", cache_uri="gs://b/c", model=None),
        0,
    )
    none_request = mock_jobs_client.run_job.call_args.kwargs.get("request")
    none_co = none_request.overrides.container_overrides[0]
    self.assertNotIn("CM_MODEL", {e.name for e in none_co.env})

    with self.assertRaises(ValueError):
      client.run_worker(
          task_id="find", cache_uri="gs://b/c", model="bad model!"
      )

  def test_cloud_run_launcher_dispatches_per_mode_model(self):
    """CloudRunLauncher resolves `LauncherConfig.models` per manifest command."""
    from launcher.base import LauncherConfig, ModelConfig
    from launcher.cache import RunManifest

    mock_cache = MagicMock()
    mock_cache.uri = "gs://test-bucket/cache"
    mock_client = MagicMock()
    mock_client.run_worker.return_value = 0

    models = ModelConfig(
        default="gemini-4-neon",
        find="gemini-3.8-flash",
        verify="gemini-4-carbon-cyber-permissive",
    )
    launcher = CloudRunLauncher(
        client=mock_client,
        cache=mock_cache,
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
        mock_client.run_worker.reset_mock()
        mock_cache.get_manifest.return_value = manifest
        launcher.run_worker(task_id)
        mock_client.run_worker.assert_called_once()
        self.assertEqual(
            mock_client.run_worker.call_args.kwargs.get("model"),
            expected_model,
        )

    # Unset ModelConfig omits `model` kwarg completely
    mock_client.run_worker.reset_mock()
    unset_launcher = CloudRunLauncher(client=mock_client, cache=mock_cache)
    mock_cache.get_manifest.return_value = RunManifest(
        command="find-diff", task_id="find", base_ref="origin/main"
    )
    unset_launcher.run_worker("find")
    mock_client.run_worker.assert_called_once()
    self.assertNotIn("model", mock_client.run_worker.call_args.kwargs)

  def test_run_worker_scrubs_ambient_host_env_vars(self):
    """Verifies that ambient host environment variables are strictly scrubbed."""
    from unittest.mock import MagicMock  # pylint: disable=g-import-not-at-top

    mock_jobs_client = MagicMock()
    mock_op = MagicMock()
    mock_op.metadata.name = (
        "projects/test-p/locations/us-central1/jobs/test-j/executions/exec-scrub"
    )
    mock_op.result.return_value = MagicMock(succeeded_count=1)
    mock_jobs_client.run_job.return_value = mock_op

    ambient_env = {
        "GITHUB_TOKEN": "ghp_secret123",
        "CI_JOB_TOKEN": "gitlab_secret456",
        "CODEMENDER_API_KEY": "cm_secret789",
        "CODEMENDER_SANDBOX_OVERRIDE": "insecure",
        "ACTIONS_RUNTIME_TOKEN": "token",
        # Ambient team ID and model are never forwarded; only configured ones.
        "CM_TEAM_ID": "ambient-team",
        "CM_MODEL": "ambient-model",
        "PATH": "/usr/local/bin:/usr/bin",
        "HOME": "/home/user",
    }
    with patch.dict(os.environ, ambient_env, clear=True):
      cfg = CloudRunConfig(
          project="test-p", region="us-central1", job_name="test-j"
      )
      client = CloudRunClient(
          config=cfg,
          jobs_client=mock_jobs_client,
      )
      client.run_worker(
          task_id="fix-vuln-01",
          cache_uri="gs://transit/cache",
      )

    call_args = mock_jobs_client.run_job.call_args
    request = call_args.kwargs.get("request") or call_args.args[0]
    co = request.overrides.container_overrides[0]
    env_names = [e.name for e in co.env]
    # Exactly and only CM_WORKER_CACHE_URI and CM_WORKER_TASK_ID
    self.assertEqual(
        sorted(env_names),
        ["CM_WORKER_CACHE_URI", "CM_WORKER_TASK_ID"],
    )
    for forbidden in ambient_env:
      self.assertNotIn(forbidden, env_names)

  def test_run_worker_missing_project_raises_error(self):
    """Verifies that run_worker raises CloudRunError if project is empty."""
    with patch.dict(os.environ, {}, clear=True):
      cfg = CloudRunConfig(project="")
      client = CloudRunClient(config=cfg)
      with self.assertRaises(CloudRunError) as ctx:
        client.run_worker(task_id="find", cache_uri="gs://b/c")
      self.assertIn("GOOGLE_CLOUD_PROJECT", str(ctx.exception))

  def test_run_worker_dispatch_fallback_to_operation_name(self):
    """Verifies that run_worker falls back to operation.name if metadata.name is absent."""
    from unittest.mock import MagicMock  # pylint: disable=g-import-not-at-top

    mock_jobs_client = MagicMock()
    exec_name = (
        "projects/test-p/locations/us-central1/jobs/test-j/executions/exec-op-fallback"
    )
    mock_op = MagicMock()
    mock_op.metadata = None
    mock_op.name = exec_name
    mock_op.result.return_value = MagicMock(succeeded_count=1)
    mock_jobs_client.run_job.return_value = mock_op

    cfg = CloudRunConfig(
        project="test-p", region="us-central1", job_name="test-j"
    )
    client = CloudRunClient(
        config=cfg,
        jobs_client=mock_jobs_client,
    )

    exit_code = client.run_worker(task_id="find", cache_uri="gs://b/c")
    self.assertEqual(exit_code, 0)
    mock_op.result.assert_called_once_with(
        timeout=client._DEFAULT_JOB_TIMEOUT_SECONDS
    )

  def test_run_worker_dispatch_rejects_operation_path(self):
    """Verifies that operation name containing /operations/ is rejected with CloudRunError."""
    from unittest.mock import MagicMock  # pylint: disable=g-import-not-at-top

    mock_jobs_client = MagicMock()
    mock_op = MagicMock()
    mock_op.metadata = None
    mock_op.name = "projects/test-p/locations/us-central1/operations/op-invalid"
    mock_jobs_client.run_job.return_value = mock_op

    cfg = CloudRunConfig(
        project="test-p", region="us-central1", job_name="test-j"
    )
    client = CloudRunClient(
        config=cfg,
        jobs_client=mock_jobs_client,
    )

    with self.assertRaises(CloudRunError) as ctx:
      client.run_worker(task_id="find", cache_uri="gs://b/c")
    self.assertIn("Failed to extract execution resource name from Cloud Run run_job operation:", str(ctx.exception))

  def test_run_worker_dispatch_rejects_missing_execution_name(self):
    """Verifies that run_worker raises CloudRunError if execution resource name is empty."""
    from unittest.mock import MagicMock  # pylint: disable=g-import-not-at-top

    mock_jobs_client = MagicMock()
    mock_op = MagicMock()
    mock_op.metadata.name = ""
    mock_op.name = ""
    mock_jobs_client.run_job.return_value = mock_op

    cfg = CloudRunConfig(
        project="test-p", region="us-central1", job_name="test-j"
    )
    client = CloudRunClient(
        config=cfg,
        jobs_client=mock_jobs_client,
    )

    with self.assertRaises(CloudRunError) as ctx:
      client.run_worker(task_id="find", cache_uri="gs://b/c")
    self.assertIn("Failed to extract execution resource name", str(ctx.exception))

class TestCloudRunClientRunTransitional(unittest.TestCase):
  """Behavioral unit tests for transitional CloudRunClient.run() compatibility method."""

  def test_transitional_compatibility_methods_retained_for_repohost(self):
    """Verifies that transitional compatibility methods are retained pending repohost migration."""
    client = CloudRunClient()
    self.assertTrue(
        hasattr(client, "run"),
        "Transitional client.run() retained for repohost pending migration",
    )
    self.assertTrue(
        hasattr(client_module, "ExecutionReceipt"),
        "Transitional ExecutionReceipt retained for repohost pending migration",
    )

  @patch("launcher.cloudrun.client.subprocess.Popen")
  @patch("launcher.cloudrun.client._package_workspace")
  @patch("launcher.cloudrun.client._gcloud_transfer")
  def test_run_argument_parsing_container_overrides_and_receipt_return(
      self, mock_transfer, mock_package, mock_popen
  ):
    """Verifies CLI argument parsing (--repo, --base, --out, --finding), override construction, and receipt return."""
    import json
    import tempfile

    with tempfile.TemporaryDirectory() as temp_repo, tempfile.TemporaryDirectory() as temp_out:
      finding_file = os.path.join(temp_out, "input_finding.sarif")
      with open(finding_file, "w", encoding="utf-8") as f:
        f.write('{"runs": []}')

      cfg = CloudRunConfig(
          project="test-project",
          region="us-central1",
          job_name="codemender-runner",
          bucket="test-bucket",
      )
      client = CloudRunClient(config=cfg)

      mock_popen.return_value = _fake_popen(returncode=0)

      transferred_files = []
      manifest_captured = {}

      def fake_transfer(src, dest, check=True):
        del check
        transferred_files.append((src, dest))
        if os.path.isfile(src) and src.endswith("manifest.json"):
          with open(src, "r", encoding="utf-8") as mf:
            manifest_captured.update(json.load(mf))
        if dest.endswith("receipt.json"):
          with open(dest, "w", encoding="utf-8") as rf:
            json.dump(
                {
                    "status": "SUCCESS",
                    "exit_code": 0,
                    "command": "fix",
                    "finding_count": 1,
                    "artifacts": {"diff": "output/finding.diff"},
                },
                rf,
            )
          return True
        if dest.endswith("finding.diff"):
          with open(dest, "wb") as df:
            df.write(b"--- a/foo.py\n+++ b/foo.py\n")
          return True
        if dest.endswith("runner.log"):
          with open(dest, "w", encoding="utf-8") as lf:
            lf.write("execution log\n")
          return True
        return True

      mock_transfer.side_effect = fake_transfer

      receipt = client.run(
          "fix",
          [
              "--repo",
              temp_repo,
              "--base",
              "origin/main",
              "--out",
              temp_out,
              "--finding",
              finding_file,
          ],
      )

      # 1. Verify workspace packaging with parsed --base ref
      mock_package.assert_called_once_with(
          temp_repo, unittest.mock.ANY, base_ref="origin/main"
      )

      # 2. Verify finding SARIF upload and manifest generation
      self.assertEqual(manifest_captured.get("command"), "fix")
      self.assertEqual(manifest_captured.get("diff_base"), "origin/main")
      self.assertTrue(
          manifest_captured.get("finding_uri", "").endswith(
              "/input/finding.sarif"
          )
      )
      self.assertTrue(
          manifest_captured.get("output_uri", "").startswith(
              "gs://test-bucket/"
          )
      )

      # 3. Verify gcloud container override arguments
      mock_popen.assert_called_once()
      exec_cmd = mock_popen.call_args[0][0]
      self.assertEqual(exec_cmd[0], "gcloud")
      self.assertEqual(exec_cmd[1:4], ["run", "jobs", "execute"])
      self.assertEqual(exec_cmd[4], "codemender-runner")
      self.assertIn("--region=us-central1", exec_cmd)
      self.assertIn("--project=test-project", exec_cmd)
      args_param = next(arg for arg in exec_cmd if arg.startswith("--args="))
      self.assertIn("fix", args_param)
      self.assertIn("--manifest=gs://test-bucket/", args_param)

      # 4. Verify ExecutionReceipt return
      self.assertIsInstance(receipt, ExecutionReceipt)
      self.assertEqual(receipt.status, "SUCCESS")
      self.assertEqual(receipt.exit_code, 0)
      self.assertEqual(receipt.command, "fix")
      self.assertEqual(receipt.finding_count, 1)
      self.assertEqual(receipt.stdout, b"--- a/foo.py\n+++ b/foo.py\n")

  def test_run_missing_project_raises_cloud_run_error(self):
    """Verifies that client.run() raises CloudRunError when project is not configured."""
    with patch.dict(os.environ, {}, clear=True):
      cfg = CloudRunConfig(project="")
      client = CloudRunClient(config=cfg)
      with self.assertRaises(CloudRunError) as ctx:
        client.run("version")
      self.assertIn("GOOGLE_CLOUD_PROJECT", str(ctx.exception))

  def test_run_nonexistent_repo_raises_cloud_run_error(self):
    """Verifies that client.run() raises CloudRunError when repository directory does not exist."""
    cfg = CloudRunConfig(
        project="test-proj",
        workspace_dir="/nonexistent/repo/path",
        base_sha="origin/main",
    )
    client = CloudRunClient(config=cfg)
    with (
        patch.dict(os.environ, {"GITHUB_WORKSPACE": "/nonexistent/repo/path"}, clear=True),
        patch("os.getcwd", return_value="/nonexistent/repo/path"),
        self.assertRaises(CloudRunError) as ctx,
    ):
      client.run("find-diff")
    self.assertIn("does not exist", str(ctx.exception))


class TestActiveExecutionTrackingAndCancellation(unittest.TestCase):
  """Tests for active operation/execution tracking, cancellation, and exit codes."""

  def test_active_execution_registration_and_unregistration(self):
    """Verifies that in-flight operation and execution are registered during execution and unregistered after."""
    from unittest.mock import MagicMock

    mock_jobs_client = MagicMock()
    exec_name = (
        "projects/test-p/locations/us-central1/jobs/test-j/executions/exec-reg-01"
    )
    mock_op = MagicMock()
    mock_op.metadata.name = exec_name
    mock_jobs_client.run_job.return_value = mock_op

    observed_active_execs = []
    observed_active_ops = []

    def fake_result(timeout=None):
      del timeout
      observed_active_execs.append(set(client.active_executions))
      observed_active_ops.append(set(client.active_operations))
      return MagicMock(succeeded_count=1)

    mock_op.result.side_effect = fake_result

    cfg = CloudRunConfig(
        project="test-p", region="us-central1", job_name="test-j"
    )
    client = CloudRunClient(
        config=cfg,
        jobs_client=mock_jobs_client,
    )

    exit_code = client.run_worker(task_id="find", cache_uri="gs://b/c")
    self.assertEqual(exit_code, 0)
    self.assertEqual(observed_active_execs, [{exec_name}])
    self.assertEqual(observed_active_ops, [{mock_op}])
    self.assertEqual(client.active_executions, set())
    self.assertEqual(client.active_operations, set())
    self.assertIsNone(client.current_execution)

  def test_run_worker_awaits_operation_result(self):
    """Verifies run_worker passes timeout to operation.result and returns 0 on success."""
    from unittest.mock import MagicMock

    mock_jobs_client = MagicMock()
    exec_name = (
        "projects/test-p/locations/us-central1/jobs/test-j/executions/exec-res"
    )
    mock_op = MagicMock()
    mock_op.metadata.name = exec_name
    mock_op.result.return_value = MagicMock(succeeded_count=1)
    mock_jobs_client.run_job.return_value = mock_op

    cfg = CloudRunConfig(
        project="test-p", region="us-central1", job_name="test-j"
    )
    client = CloudRunClient(
        config=cfg,
        jobs_client=mock_jobs_client,
    )

    exit_code = client.run_worker(
        task_id="find", cache_uri="gs://b/c", timeout_seconds=900
    )
    self.assertEqual(exit_code, 0)
    mock_op.result.assert_called_once_with(timeout=900)

  def test_run_worker_defaults_timeout_to_default_job_ceiling(self):
    """Verifies run_worker defaults timeout to _DEFAULT_JOB_TIMEOUT_SECONDS when omitted."""
    from unittest.mock import MagicMock

    mock_jobs_client = MagicMock()
    exec_name = (
        "projects/test-p/locations/us-central1/jobs/test-j/executions/exec-def-timeout"
    )
    mock_op = MagicMock()
    mock_op.metadata.name = exec_name
    mock_op.result.return_value = MagicMock(succeeded_count=1)
    mock_jobs_client.run_job.return_value = mock_op

    cfg = CloudRunConfig(
        project="test-p", region="us-central1", job_name="test-j"
    )
    client = CloudRunClient(
        config=cfg,
        jobs_client=mock_jobs_client,
    )

    exit_code = client.run_worker(task_id="find", cache_uri="gs://b/c")
    self.assertEqual(exit_code, 0)
    mock_op.result.assert_called_once_with(timeout=client._DEFAULT_JOB_TIMEOUT_SECONDS)

  def test_cancel_single_execution(self):
    """Verifies cancel(name) issues CancelExecutionRequest via ExecutionsClient."""
    from unittest.mock import MagicMock

    mock_executions_client = MagicMock()
    client = CloudRunClient(
        executions_client=mock_executions_client,
    )
    target = "projects/p/locations/r/jobs/j/executions/exec-cancel-1"
    with client._lock:
      client._active_executions.add(target)

    res = client.cancel(target)
    self.assertTrue(res)
    mock_executions_client.cancel_execution.assert_called_once()
    self.assertNotIn(target, client.active_executions)

  def test_cancel_active_operations_and_executions(self):
    """Verifies cancel() cancels all tracked operations and executions."""
    from unittest.mock import MagicMock

    mock_executions_client = MagicMock()
    client = CloudRunClient(
        executions_client=mock_executions_client,
    )
    mock_op1 = MagicMock()
    mock_op2 = MagicMock()
    t1 = "projects/p/locations/r/jobs/j/executions/exec-1"
    t2 = "projects/p/locations/r/jobs/j/executions/exec-2"
    with client._lock:
      client._active_operations.add(mock_op1)
      client._active_operations.add(mock_op2)
      client._active_executions.add(t1)
      client._active_executions.add(t2)

    res = client.cancel()
    self.assertTrue(res)
    mock_op1.cancel.assert_called_once()
    mock_op2.cancel.assert_called_once()
    self.assertEqual(mock_executions_client.cancel_execution.call_count, 2)
    self.assertEqual(len(client.active_operations), 0)
    self.assertEqual(len(client.active_executions), 0)

  def test_cancel_with_current_execution_only(self):
    """Verifies cancel() cancels current_execution when _active_executions is empty."""
    from unittest.mock import MagicMock

    mock_executions_client = MagicMock()
    client = CloudRunClient(
        executions_client=mock_executions_client,
    )
    target = "projects/p/locations/r/jobs/j/executions/exec-current"
    client.current_execution = target
    res = client.cancel()
    self.assertTrue(res)
    mock_executions_client.cancel_execution.assert_called_once()
    self.assertIsNone(client.current_execution)

  def test_timeout_returns_exit_code_124_and_triggers_cancel(self):
    """Verifies that operation timeout triggers cancellation and returns 124."""
    from unittest.mock import MagicMock

    mock_jobs_client = MagicMock()
    mock_executions_client = MagicMock()

    exec_name = (
        "projects/test-p/locations/us-central1/jobs/test-j/executions/exec-to"
    )
    mock_op = MagicMock()
    mock_op.metadata.name = exec_name
    mock_op.result.side_effect = TimeoutError("Simulated timeout")
    mock_jobs_client.run_job.return_value = mock_op

    cfg = CloudRunConfig(
        project="test-p", region="us-central1", job_name="test-j"
    )
    client = CloudRunClient(
        config=cfg,
        jobs_client=mock_jobs_client,
        executions_client=mock_executions_client,
    )

    exit_code = client.run_worker(
        task_id="timeout-task",
        cache_uri="gs://b/c",
        timeout_seconds=30,
    )
    self.assertEqual(exit_code, 124)
    mock_op.cancel.assert_called_once()
    mock_executions_client.cancel_execution.assert_called_once()
    self.assertEqual(client.active_executions, set())
    self.assertEqual(client.active_operations, set())

  def test_exit_code_mapping_terminal_states(self):
    """Verifies mapping of operation results: succeeded (0) vs failed (1)."""
    from unittest.mock import MagicMock

    mock_jobs_client = MagicMock()
    exec_name = (
        "projects/test-p/locations/us-central1/jobs/test-j/executions/exec-term"
    )
    mock_op = MagicMock()
    mock_op.metadata.name = exec_name
    mock_jobs_client.run_job.return_value = mock_op

    cfg = CloudRunConfig(
        project="test-p", region="us-central1", job_name="test-j"
    )
    client = CloudRunClient(
        config=cfg,
        jobs_client=mock_jobs_client,
    )

    # Failed execution returns 1
    mock_op.result.return_value = MagicMock(
        succeeded_count=0,
        failed_count=1,
    )
    self.assertEqual(client.run_worker("t1", "gs://b/c"), 1)

    # Succeeded execution returns 0
    mock_op.result.return_value = MagicMock(
        succeeded_count=1,
        failed_count=0,
    )
    self.assertEqual(client.run_worker("t2", "gs://b/c"), 0)

  def test_active_executions_cancelled_and_cleared_on_exception(self):
    """Verifies that an exception during operation execution returns 1 and cleans up tracking."""
    from unittest.mock import MagicMock

    mock_jobs_client = MagicMock()
    exec_name = (
        "projects/test-p/locations/us-central1/jobs/test-j/executions/exec-err"
    )
    mock_op = MagicMock()
    mock_op.metadata.name = exec_name
    mock_op.result.side_effect = RuntimeError("RPC stream failed")
    mock_jobs_client.run_job.return_value = mock_op

    cfg = CloudRunConfig(
        project="test-p", region="us-central1", job_name="test-j"
    )
    client = CloudRunClient(
        config=cfg,
        jobs_client=mock_jobs_client,
    )

    exit_code = client.run_worker(task_id="err-task", cache_uri="gs://b/c")
    self.assertEqual(exit_code, 1)
    self.assertEqual(client.active_executions, set())
    self.assertEqual(client.active_operations, set())
    self.assertIsNone(client.current_execution)

  def test_active_executions_cleared_on_keyboard_interrupt(self):
    """Verifies that unhandled interruptions trigger finally-block state cleanup."""
    from unittest.mock import MagicMock

    mock_jobs_client = MagicMock()
    mock_executions_client = MagicMock()

    exec_name = (
        "projects/test-p/locations/us-central1/jobs/test-j/executions/exec-intr"
    )
    mock_op = MagicMock()
    mock_op.metadata.name = exec_name
    mock_op.result.side_effect = KeyboardInterrupt()
    mock_jobs_client.run_job.return_value = mock_op

    cfg = CloudRunConfig(
        project="test-p", region="us-central1", job_name="test-j"
    )
    client = CloudRunClient(
        config=cfg,
        jobs_client=mock_jobs_client,
        executions_client=mock_executions_client,
    )

    with self.assertRaises(KeyboardInterrupt):
      client.run_worker(task_id="intr-task", cache_uri="gs://b/c")

    self.assertEqual(client.active_executions, set())
    self.assertEqual(client.active_operations, set())
    self.assertIsNone(client.current_execution)

class TestCloudRunLauncherDispatchWorker(unittest.TestCase):
  """Tests for CloudRunLauncher._dispatch_worker, GCS cache validation, and legacy retirement."""

  def test_dispatch_worker_delegates_to_client_run_worker(self):
    """Verifies that _dispatch_worker validates GCS cache and calls client.run_worker."""
    from unittest.mock import MagicMock  # pylint: disable=g-import-not-at-top

    mock_client = MagicMock()
    mock_client.run_worker.return_value = 0

    mock_cache = MagicMock()
    mock_cache.uri = "gs://my-bucket/cm-cache"

    launcher = CloudRunLauncher(
        client=mock_client,
        timeout_seconds=1200,
        cache=mock_cache,
    )

    exit_code = launcher._dispatch_worker("task-42", timeout_seconds=300)
    self.assertEqual(exit_code, 0)
    mock_client.run_worker.assert_called_once_with(
        task_id="task-42",
        cache_uri="gs://my-bucket/cm-cache",
        timeout_seconds=300,
    )

  def test_dispatch_worker_uses_configured_launcher_timeout_if_omitted(self):
    """Verifies _dispatch_worker uses explicit launcher timeout_seconds when omitted."""
    from unittest.mock import MagicMock  # pylint: disable=g-import-not-at-top

    mock_client = MagicMock()
    mock_client.run_worker.return_value = 0

    mock_cache = MagicMock()
    mock_cache.uri = "gs://my-bucket/cm-cache"

    launcher = CloudRunLauncher(
        client=mock_client,
        timeout_seconds=900,
        cache=mock_cache,
    )

    exit_code = launcher._dispatch_worker("task-configured")
    self.assertEqual(exit_code, 0)
    mock_client.run_worker.assert_called_once_with(
        task_id="task-configured",
        cache_uri="gs://my-bucket/cm-cache",
        timeout_seconds=900,
    )

  # Governing: docs/openspec/specs/tech/components/timeouts/spec.md#req-0002
  def test_dispatch_worker_falls_back_to_sandbox_job_ceiling_by_default(self):
    """Verifies _dispatch_worker falls back to SANDBOX_JOB_TIMEOUT_SECONDS by default."""
    from unittest.mock import MagicMock  # pylint: disable=g-import-not-at-top

    mock_client = MagicMock()
    mock_client.run_worker.return_value = 0

    mock_cache = MagicMock()
    mock_cache.uri = "gs://my-bucket/cm-cache"

    launcher = CloudRunLauncher(
        client=mock_client,
        timeout_seconds=None,
        cache=mock_cache,
    )

    exit_code = launcher._dispatch_worker("task-ceiling")
    self.assertEqual(exit_code, 0)
    mock_client.run_worker.assert_called_once_with(
        task_id="task-ceiling",
        cache_uri="gs://my-bucket/cm-cache",
        timeout_seconds=SANDBOX_JOB_TIMEOUT_SECONDS,
    )

  def test_non_gcs_cache_raises_launcher_error(self):
    """Verifies that non-gs:// cache URI (e.g. file://) raises LauncherError."""
    from unittest.mock import MagicMock  # pylint: disable=g-import-not-at-top

    mock_client = MagicMock()
    mock_cache = MagicMock()
    mock_cache.uri = "file:///tmp/cache"

    launcher = CloudRunLauncher(client=mock_client, cache=mock_cache)
    with self.assertRaises(LauncherError) as ctx:
      launcher._dispatch_worker("task-1")
    self.assertIn(
        "requires a GcsArtifactCache with a gs:// URI", str(ctx.exception)
    )

  def test_missing_cache_raises_launcher_error(self):
    """Verifies that missing cache raises LauncherError via _require_cache."""
    from unittest.mock import MagicMock  # pylint: disable=g-import-not-at-top

    mock_client = MagicMock()
    launcher = CloudRunLauncher(client=mock_client, cache=None)
    with self.assertRaises(LauncherError) as ctx:
      launcher._dispatch_worker("task-1")
    self.assertIn("ArtifactCache", str(ctx.exception))

  def test_dispatch_worker_reconciles_exit_code_3_no_fix_from_receipt(self):
    """Verifies that client returning 1 reconciles to exit_code 3 when receipt has exit_code=3."""
    from unittest.mock import MagicMock  # pylint: disable=g-import-not-at-top

    from launcher.cache.models import ExecutionReceipt  # pylint: disable=g-import-not-at-top

    mock_client = MagicMock()
    mock_client.run_worker.return_value = 1

    receipt = ExecutionReceipt(
        status="FAILURE",
        exit_code=3,
        command="fix",
        task_id="task-no-fix",
        started_at="2026-11-13T01:00:00Z",
        completed_at="2026-11-13T01:01:00Z",
        duration_seconds=60.0,
    )
    mock_cache = MagicMock()
    mock_cache.uri = "gs://my-bucket/cm-cache"
    mock_cache.get_receipt.return_value = receipt

    launcher = CloudRunLauncher(client=mock_client, cache=mock_cache)
    exit_code = launcher._dispatch_worker("task-no-fix")
    self.assertEqual(exit_code, 3)

  def test_dispatch_worker_reconciles_exit_code_2_validation_error_from_receipt(self):
    """Verifies that client returning 1 reconciles to exit_code 2 when receipt has exit_code=2."""
    from unittest.mock import MagicMock  # pylint: disable=g-import-not-at-top

    from launcher.cache.models import ExecutionReceipt  # pylint: disable=g-import-not-at-top

    mock_client = MagicMock()
    mock_client.run_worker.return_value = 1

    receipt = ExecutionReceipt(
        status="FAILURE",
        exit_code=2,
        command="find-diff",
        task_id="task-usage",
        started_at="2026-11-13T01:00:00Z",
        completed_at="2026-11-13T01:01:00Z",
        duration_seconds=60.0,
        error="Invalid arguments",
    )
    mock_cache = MagicMock()
    mock_cache.uri = "gs://my-bucket/cm-cache"
    mock_cache.get_receipt.return_value = receipt

    launcher = CloudRunLauncher(client=mock_client, cache=mock_cache)
    exit_code = launcher._dispatch_worker("task-usage")
    self.assertEqual(exit_code, 2)

  def test_dispatch_worker_preserves_timeout_124_without_overriding(self):
    """Verifies that client returning 124 returns 124 without querying receipt."""
    from unittest.mock import MagicMock  # pylint: disable=g-import-not-at-top

    mock_client = MagicMock()
    mock_client.run_worker.return_value = 124

    mock_cache = MagicMock()
    mock_cache.uri = "gs://my-bucket/cm-cache"

    launcher = CloudRunLauncher(client=mock_client, cache=mock_cache)
    exit_code = launcher._dispatch_worker("task-timeout")
    self.assertEqual(exit_code, 124)
    mock_cache.get_receipt.assert_not_called()

  def test_dispatch_worker_returns_1_when_no_receipt_exists_in_cache(self):
    """Verifies that client returning 1 returns 1 when no receipt exists in cache."""
    from unittest.mock import MagicMock  # pylint: disable=g-import-not-at-top

    from launcher.cache import ArtifactNotFoundError  # pylint: disable=g-import-not-at-top

    mock_client = MagicMock()
    mock_client.run_worker.return_value = 1

    mock_cache = MagicMock()
    mock_cache.uri = "gs://my-bucket/cm-cache"
    mock_cache.get_receipt.side_effect = ArtifactNotFoundError("tasks/task-err/output/receipt.json")

    launcher = CloudRunLauncher(client=mock_client, cache=mock_cache)
    exit_code = launcher._dispatch_worker("task-err")
    self.assertEqual(exit_code, 1)

  def test_run_worker_reconciles_exit_code_3_no_fix_without_fallback_synthesis(self):
    """Verifies that run_worker accepts receipt with exit_code=3 without fallback synthesis."""
    from unittest.mock import MagicMock  # pylint: disable=g-import-not-at-top

    from launcher.cache.models import ExecutionReceipt, RunManifest  # pylint: disable=g-import-not-at-top

    mock_client = MagicMock()
    mock_client.run_worker.return_value = 1

    manifest = RunManifest(
        command="fix",
        task_id="fix-task",
        finding_key="findings/0.sarif",
    )
    receipt = ExecutionReceipt(
        status="FAILURE",
        exit_code=3,
        command="fix",
        task_id="fix-task",
        started_at="2026-11-13T01:00:00Z",
        completed_at="2026-11-13T01:01:00Z",
        duration_seconds=60.0,
    )
    mock_cache = MagicMock()
    mock_cache.uri = "gs://my-bucket/cm-cache"
    mock_cache.get_manifest.return_value = manifest
    mock_cache.get_receipt.return_value = receipt

    launcher = CloudRunLauncher(client=mock_client, cache=mock_cache)
    result = launcher.run_worker("fix-task")

    self.assertIs(result, receipt)
    self.assertEqual(result.exit_code, 3)
    mock_cache.put_receipt.assert_not_called()

class TestCloudRunLauncherTransitional(unittest.TestCase):
  """Behavioral unit tests for transitional CloudRunLauncher compatibility methods."""

  def test_transitional_compatibility_methods_retained_on_launcher(self):
    """Verifies that transitional compatibility methods are retained on launcher pending repohost migration."""
    mock_client = MagicMock()
    launcher = CloudRunLauncher(client=mock_client)
    self.assertTrue(
        hasattr(launcher, "run"),
        "CloudRunLauncher retains transitional run() pending migration",
    )
    self.assertTrue(
        hasattr(launcher, "run_isolated"),
        "CloudRunLauncher retains transitional run_isolated() pending migration",
    )
    self.assertTrue(
        hasattr(launcher, "with_dirs"),
        "CloudRunLauncher retains transitional with_dirs() pending migration",
    )

  def test_requires_client(self):
    """Verifies that CloudRunLauncher raises ValueError when client is falsey."""
    for falsey_client in (None, False, "", 0):
      with self.subTest(client=falsey_client):
        with self.assertRaises(ValueError) as ctx:
          CloudRunLauncher(client=falsey_client)
        self.assertIn("CloudRunClient instance is required", str(ctx.exception))

  def test_with_dirs_preserves_client_timeout_and_cache(self):
    """Verifies with_dirs returns a new CloudRunLauncher with updated directories while preserving attributes."""
    mock_client = MagicMock()
    mock_cache = MagicMock()
    mock_cache.uri = "gs://bucket/cache"
    launcher = CloudRunLauncher(
        client=mock_client,
        log_level="debug",
        timeout_seconds=1800,
        workspace_dir="/old/ws",
        out_dir="/old/out",
        cache=mock_cache,
    )
    updated = launcher.with_dirs(
        workspace_dir="/new/ws",
        out_dir="/new/out",
    )
    self.assertIsNot(updated, launcher)
    self.assertIs(updated.client, mock_client)
    self.assertIs(updated.cache, mock_cache)
    self.assertEqual(updated.log_level, "debug")
    self.assertEqual(updated.timeout_seconds, 1800)
    self.assertEqual(updated.workspace_dir, "/new/ws")
    self.assertEqual(updated.out_dir, "/new/out")

  def test_run_success(self):
    """Verifies that run() returns RunResult with exit_code=0 and ok=True on success."""
    mock_client = MagicMock()
    mock_receipt = MagicMock(
        exit_code=0,
        status="SUCCESS",
        events=[{"type": "VERSION", "data": "1.0.0"}],
        stdout=b'{"version": "1.0.0"}',
    )
    mock_client.run.return_value = mock_receipt
    launcher = CloudRunLauncher(client=mock_client)
    res = launcher.run("version")
    self.assertTrue(res.ok)
    self.assertEqual(res.exit_code, 0)
    self.assertEqual(res.stdout, b'{"version": "1.0.0"}')
    self.assertEqual(res.events, [{"type": "VERSION", "data": "1.0.0"}])
    mock_client.run.assert_called_once_with(
        command="version",
        args=[],
        log_level="info",
        timeout_seconds=3600,
    )

  def test_run_propagates_failure_exit_code(self):
    """Verifies that run() returns RunResult with exit_code=2 and ok=False on failure."""
    mock_client = MagicMock()
    mock_receipt = MagicMock(
        exit_code=2,
        status="FAILURE",
        events=[],
        error="Extraction failed",
    )
    mock_client.run.return_value = mock_receipt
    launcher = CloudRunLauncher(client=mock_client)
    res = launcher.run("find-diff", ["--repo", "/workspace"])
    self.assertFalse(res.ok)
    self.assertEqual(res.exit_code, 2)
    self.assertEqual(res.events, [])

  def test_run_exception_mapping_to_launcher_error(self):
    """Verifies mapping of CloudRunError, CloudRunTimeoutError, and ValidationError to LauncherError."""
    mock_client = MagicMock()
    launcher = CloudRunLauncher(client=mock_client)

    # CloudRunError -> LauncherError
    mock_client.run.side_effect = CloudRunError("Backend unavailable")
    with self.assertRaises(LauncherError) as ctx:
      launcher.run("find-diff")
    self.assertIn("Backend unavailable", str(ctx.exception))

    # CloudRunTimeoutError -> LauncherError
    mock_client.run.side_effect = CloudRunTimeoutError("Timed out")
    with self.assertRaises(LauncherError) as ctx:
      launcher.run("find-diff")
    self.assertIn("timed out", str(ctx.exception).lower())

    # ValidationError -> LauncherError
    mock_client.run.side_effect = ValidationError("Invalid argument")
    with self.assertRaises(LauncherError) as ctx:
      launcher.run("find-diff")
    self.assertIn("validation failed", str(ctx.exception).lower())

    # Stopped launcher -> LauncherError
    launcher.stop()
    with self.assertRaises(LauncherError) as ctx:
      launcher.run("find-diff")
    self.assertIn("stopped", str(ctx.exception).lower())

  def test_run_argument_path_rewriting_with_configured_dirs(self):
    """Verifies container paths (/workspace, /out, /out/...) are rewritten when directories are configured."""
    mock_client = MagicMock()
    sarif_bytes = b'{"version": "2.1.0"}'
    mock_client.run.return_value = MagicMock(
        status="SUCCESS", exit_code=0, stdout=sarif_bytes, events=[]
    )
    launcher = CloudRunLauncher(
        client=mock_client,
        workspace_dir="/configured/ws",
        out_dir="/configured/out",
    )
    res = launcher.run(
        "verify",
        ["--repo", "/workspace", "--finding", "/out/finding.sarif", "--out", "/out"],
    )
    self.assertTrue(res.ok)
    mock_client.run.assert_called_once_with(
        command="verify",
        args=[
            "--repo",
            "/configured/ws",
            "--finding",
            "/configured/out/finding.sarif",
            "--out",
            "/configured/out",
        ],
        log_level="info",
        timeout_seconds=VERIFY_CONTAINER_TIMEOUT_SECONDS,
    )

  def test_run_isolated_success_in_temporary_directory(self):
    """Verifies run_isolated executes task in isolated temporary folder and returns ParallelResult."""
    import tempfile

    mock_client = MagicMock()
    diff_bytes = b"--- a/file.py\n+++ b/file.py\n"

    def fake_client_run(command, args, log_level="info", timeout_seconds=3600):
      del command, log_level, timeout_seconds
      out_dir = args[args.index("--out") + 1]
      finding_path = args[args.index("--finding") + 1]
      self.assertTrue(os.path.isfile(finding_path))
      with open(os.path.join(out_dir, "finding-001.diff"), "wb") as f:
        f.write(diff_bytes)
      with open(os.path.join(out_dir, "runner.log"), "w", encoding="utf-8") as f:
        f.write("run_isolated log output\n")
      return MagicMock(status="SUCCESS", exit_code=0, stdout=diff_bytes)

    mock_client.run.side_effect = fake_client_run
    launcher = CloudRunLauncher(client=mock_client)

    with tempfile.TemporaryDirectory() as src_ws, tempfile.TemporaryDirectory() as temp_root:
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
          input_files={"finding-001.sarif": b'{"results": []}'},
          output_file="finding-001.diff",
      )
      result = launcher.run_isolated(task, src_workspace=src_ws, temp_root=temp_root)

    self.assertTrue(result.ok)
    self.assertEqual(result.key, "finding-001")
    self.assertEqual(result.exit_code, 0)
    self.assertEqual(result.output, diff_bytes)
    self.assertEqual(result.log, "run_isolated log output\n")
    self.assertEqual(result.error, "")

  def test_run_isolated_validation_errors(self):
    """Verifies run_isolated handles missing src_workspace, ValidationError, and CloudRunError."""
    import tempfile

    mock_client = MagicMock()
    launcher = CloudRunLauncher(client=mock_client)
    task = ParallelTask(
        key="task-val",
        command="fix",
        args=["--repo", "/workspace"],
    )

    # Missing src_workspace
    result = launcher.run_isolated(task, src_workspace="/nonexistent/ws/path")
    self.assertFalse(result.ok)
    self.assertIn("Source workspace does not exist", result.error)

    # ValidationError from client.run
    mock_client.run.side_effect = ValidationError("Corrupted finding format")
    with tempfile.TemporaryDirectory() as src_ws:
      with self.assertRaises(LauncherError) as ctx:
        launcher.run_isolated(task, src_workspace=src_ws)
      self.assertIn("Cloud Run validation failed", str(ctx.exception))
      self.assertIn("Corrupted finding format", str(ctx.exception))

    # CloudRunError from client.run
    mock_client.run.side_effect = CloudRunError("RPC error")
    with tempfile.TemporaryDirectory() as src_ws:
      result = launcher.run_isolated(task, src_workspace=src_ws)
      self.assertFalse(result.ok)
      self.assertIsNone(result.exit_code)
      self.assertIn("RPC error", result.error)

  def test_run_isolated_when_stopped_returns_parallel_result_with_error(self):
    """Verifies run_isolated returns ParallelResult with error when launcher is stopped."""
    import tempfile

    mock_client = MagicMock()
    launcher = CloudRunLauncher(client=mock_client)
    launcher.stop()

    task = ParallelTask(key="task-stopped", command="fix", args=[])
    with tempfile.TemporaryDirectory() as src_ws:
      result = launcher.run_isolated(task, src_workspace=src_ws)

    self.assertFalse(result.ok)
    self.assertEqual(result.key, "task-stopped")
    self.assertEqual(result.error, "Launcher was stopped.")
    mock_client.run.assert_not_called()

  def test_run_worker_end_to_end_receipt_retrieval(self):
    """Verifies that Launcher.run_worker() delegates to _dispatch_worker and returns receipt."""
    from unittest.mock import MagicMock  # pylint: disable=g-import-not-at-top

    from launcher.cache.models import ExecutionReceipt, RunManifest  # pylint: disable=g-import-not-at-top

    mock_client = MagicMock()
    mock_client.run_worker.return_value = 0

    mock_cache = MagicMock()
    mock_cache.uri = "gs://my-bucket/cache"
    manifest = RunManifest(command="find-diff", task_id="find", base_ref="main")
    receipt = ExecutionReceipt(
        status="SUCCESS",
        exit_code=0,
        command="find-diff",
        task_id="find",
        started_at="2026-11-13T01:00:00Z",
        completed_at="2026-11-13T01:01:00Z",
        duration_seconds=60.0,
        finding_count=2,
    )
    mock_cache.get_manifest.return_value = manifest
    mock_cache.get_receipt.return_value = receipt

    launcher = CloudRunLauncher(client=mock_client, cache=mock_cache)
    result_receipt = launcher.run_worker("find")

    self.assertIs(result_receipt, receipt)
    self.assertEqual(result_receipt.status, "SUCCESS")
    self.assertEqual(result_receipt.exit_code, 0)
    mock_client.run_worker.assert_called_once_with(
        task_id="find",
        cache_uri="gs://my-bucket/cache",
        timeout_seconds=launcher.timeout_seconds,
    )

  def test_run_worker_synthesizes_fallback_receipt_when_receipt_missing(self):
    """Verifies fallback receipt synthesis when worker exits without valid receipt."""
    from unittest.mock import MagicMock  # pylint: disable=g-import-not-at-top

    from launcher.cache import ArtifactNotFoundError  # pylint: disable=g-import-not-at-top
    from launcher.cache.models import RunManifest  # pylint: disable=g-import-not-at-top

    mock_client = MagicMock()
    mock_client.run_worker.return_value = 1

    mock_cache = MagicMock()
    mock_cache.uri = "gs://my-bucket/cache"
    mock_cache.exists.return_value = False
    manifest = RunManifest(command="find-diff", task_id="find", base_ref="main")
    mock_cache.get_manifest.return_value = manifest
    mock_cache.get_receipt.side_effect = ArtifactNotFoundError("tasks/find/output/receipt.json")

    launcher = CloudRunLauncher(client=mock_client, cache=mock_cache)
    result_receipt = launcher.run_worker("find")

    self.assertEqual(result_receipt.status, "FAILURE")
    self.assertEqual(result_receipt.exit_code, 1)
    self.assertEqual(result_receipt.command, "find-diff")
    mock_cache.put_receipt.assert_called_once()
    saved_receipt = mock_cache.put_receipt.call_args[0][1]
    self.assertEqual(saved_receipt.task_id, "find")
    self.assertEqual(saved_receipt.status, "FAILURE")


class TestCloudRunLauncherStop(unittest.TestCase):
  """Tests for CloudRunLauncher.stop() lifecycle and signal safety."""

  def test_stop_calls_cancel(self):
    """Verifies that stop() calls client.cancel() and sets stopped."""
    from unittest.mock import MagicMock  # pylint: disable=g-import-not-at-top

    mock_client = MagicMock()
    launcher = CloudRunLauncher(client=mock_client)
    self.assertFalse(launcher.stopped)

    launcher.stop()
    self.assertTrue(launcher.stopped)
    mock_client.cancel.assert_called_once()

  def test_stop_is_idempotent_and_handles_client_errors(self):
    """Verifies stop() is idempotent and swallows client errors gracefully."""
    from unittest.mock import MagicMock  # pylint: disable=g-import-not-at-top

    mock_client = MagicMock()
    mock_client.cancel.side_effect = Exception("RPC failed")
    launcher = CloudRunLauncher(client=mock_client)

    # First call catches exception and logs warning without raising
    launcher.stop()
    self.assertTrue(launcher.stopped)

    # Second call is idempotent and does not raise
    launcher.stop()
    self.assertTrue(launcher.stopped)
    self.assertEqual(mock_client.cancel.call_count, 2)

  def test_dispatch_worker_rejects_execution_when_stopped(self):
    """Verifies that _dispatch_worker immediately raises LauncherError when stopped."""
    from unittest.mock import MagicMock  # pylint: disable=g-import-not-at-top

    mock_client = MagicMock()
    mock_cache = MagicMock()
    mock_cache.uri = "gs://bucket/test"
    launcher = CloudRunLauncher(client=mock_client, cache=mock_cache)

    launcher.stop()
    with self.assertRaises(LauncherError) as ctx:
      launcher._dispatch_worker("task-1")
    self.assertIn("stopped", str(ctx.exception).lower())
    mock_client.run_worker.assert_not_called()

  def test_context_manager_invokes_stop_on_normal_exit(self):
    """Verifies that context manager with statement calls stop() upon normal exit."""
    from unittest.mock import MagicMock  # pylint: disable=g-import-not-at-top

    mock_client = MagicMock()
    with CloudRunLauncher(client=mock_client) as launcher:
      self.assertFalse(launcher.stopped)

    self.assertTrue(launcher.stopped)
    mock_client.cancel.assert_called_once()

  def test_context_manager_invokes_stop_on_exception(self):
    """Verifies that context manager calls stop() when an unhandled exception is raised."""
    from unittest.mock import MagicMock  # pylint: disable=g-import-not-at-top

    mock_client = MagicMock()
    launcher_ref = None
    try:
      with CloudRunLauncher(client=mock_client) as launcher:
        launcher_ref = launcher
        self.assertFalse(launcher.stopped)
        raise ValueError("Simulated pipeline failure")
    except ValueError:
      pass

    self.assertIsNotNone(launcher_ref)
    self.assertTrue(launcher_ref.stopped)
    mock_client.cancel.assert_called_once()


if __name__ == "__main__":
  unittest.main()
