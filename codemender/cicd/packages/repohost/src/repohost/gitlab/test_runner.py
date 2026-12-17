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
# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0005
"""Unit tests for cm-gitlab configuration, secret redaction, and WIF setup."""

from __future__ import annotations

import importlib
import json
import os
import stat
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from repohost.gitlab import __main__ as gitlab_main
from repohost.gitlab import runner
from repohost.gitlab import test_gitlab_helpers as gitlab_helpers

_SAMPLE_OIDC_TOKEN = gitlab_helpers.SAMPLE_OIDC_TOKEN
_SAMPLE_GITLAB_TOKEN = gitlab_helpers.SAMPLE_GITLAB_TOKEN
_SAMPLE_JOB_TOKEN = gitlab_helpers.SAMPLE_JOB_TOKEN
_SAMPLE_PROVIDER = gitlab_helpers.SAMPLE_PROVIDER
_NON_NUMERIC_PROVIDER = (
    "projects/not-a-number/locations/global/"
    "workloadIdentityPools/cm-pool/providers/cm-prov"
)
_REGIONAL_PROVIDER = (
    "projects/123456789012/locations/us-central1/"
    "workloadIdentityPools/cm-pool/providers/cm-prov"
)
_SAMPLE_SA = gitlab_helpers.SAMPLE_SERVICE_ACCOUNT
_REQUIRED_KEYS = (
    "GCP_PROJECT_ID",
    "GCP_WIF_PROVIDER",
    "GCP_SERVICE_ACCOUNT",
    "CODEMENDER_GCS_TRANSIT_BUCKET",
    "CODEMENDER_CLOUD_RUN_JOB_NAME",
    "CODEMENDER_GCP_REGION",
    "GCP_OIDC_TOKEN",
)
_valid_env = gitlab_helpers.valid_env
_run_cli = gitlab_helpers.run_cli
_IsolatedEnvironTestCase = gitlab_helpers.IsolatedEnvironTestCase


class TestGitLabRunnerConfigValidation(_IsolatedEnvironTestCase):
  """Tests for required, rejected, and optional environment variables."""

  def test_missing_required_variables_exit_one_naming_variable(self) -> None:
    for key in _REQUIRED_KEYS:
      with self.subTest(missing=key):
        env = _valid_env()
        del env[key]
        code, stdout, stderr = _run_cli(["find"], env)
        self.assertEqual(code, 1)
        self.assertEqual(stdout, "")
        self.assertIn(key, stderr)
        self.assertNotIn(_SAMPLE_OIDC_TOKEN, stderr)
        self.assertNotIn(_SAMPLE_GITLAB_TOKEN, stderr)
        self.assertNotIn(_SAMPLE_JOB_TOKEN, stderr)

  def test_reports_all_missing_required_variables_together(self) -> None:
    code, _, stderr = _run_cli(["find"], {})
    self.assertEqual(code, 1)
    for key in _REQUIRED_KEYS:
      self.assertIn(key, stderr)

  def test_invalid_required_variables_exit_one_without_leaking_tokens(
      self,
  ) -> None:
    cases = (
        ("GCP_PROJECT_ID", "Bad_Project"),
        ("GCP_PROJECT_ID", "short"),
        ("GCP_WIF_PROVIDER", f"https://iam.googleapis.com/{_SAMPLE_PROVIDER}"),
        ("GCP_WIF_PROVIDER", f"//iam.googleapis.com/{_SAMPLE_PROVIDER}"),
        ("GCP_WIF_PROVIDER", _NON_NUMERIC_PROVIDER),
        ("GCP_WIF_PROVIDER", _REGIONAL_PROVIDER),
        ("GCP_SERVICE_ACCOUNT", "user@example.com"),
        (
            "GCP_SERVICE_ACCOUNT",
            "cm-caller@my-proj.example.org.iam.gserviceaccount.com",
        ),
        ("CODEMENDER_GCS_TRANSIT_BUCKET", "gs://cm-transit-bucket-01"),
        ("CODEMENDER_GCS_TRANSIT_BUCKET", "cm-transit-bucket-01/subpath"),
        ("CODEMENDER_GCS_TRANSIT_BUCKET", ".tmp.bucket"),
        ("CODEMENDER_CLOUD_RUN_JOB_NAME", "projects/p/jobs/j"),
        ("CODEMENDER_CLOUD_RUN_JOB_NAME", "-leading-dash"),
        ("CODEMENDER_CLOUD_RUN_JOB_NAME", "trailing-dash-"),
        ("CODEMENDER_CLOUD_RUN_JOB_NAME", "Upper_Case"),
        ("CODEMENDER_CLOUD_RUN_JOB_NAME", "1starts-with-digit"),
        ("CODEMENDER_GCP_REGION", "global"),
        ("CODEMENDER_GCP_REGION", "GLOBAL"),
        ("GCP_OIDC_TOKEN", "token with spaces"),
    )
    for key, bad_value in cases:
      with self.subTest(key=key, bad_value=bad_value):
        env = _valid_env(**{key: bad_value})
        code, stdout, stderr = _run_cli(["find"], env)
        self.assertEqual(code, 1)
        self.assertEqual(stdout, "")
        self.assertIn(key, stderr)
        self.assertNotIn(_SAMPLE_OIDC_TOKEN, stderr)
        self.assertNotIn(_SAMPLE_GITLAB_TOKEN, stderr)

  def test_rejected_backend_and_sandbox_variables_exit_one(self) -> None:
    cases = (
        ("CODEMENDER_BACKEND", "local"),
        ("CODEMENDER_BACKEND", "cloudrun"),
        ("CODEMENDER_SANDBOX_MODE", "off"),
        ("CODEMENDER_SANDBOX_NETWORK", ""),
    )
    for key, value in cases:
      with self.subTest(key=key, value=value):
        code, stdout, stderr = _run_cli(["find"], _valid_env(**{key: value}))
        self.assertEqual(code, 1)
        self.assertEqual(stdout, "")
        self.assertIn(key, stderr)

  def test_optional_variable_defaults_and_overrides(self) -> None:
    base = _valid_env()
    del base["CODEMENDER_GITLAB_TOKEN"]
    del base["CI_JOB_TOKEN"]
    cfg = runner.GitLabRunnerConfig.from_env(base)
    self.assertEqual(cfg.gitlab_token, "")
    self.assertEqual(cfg.log_level, "info")
    self.assertTrue(cfg.fail_on_findings)
    self.assertTrue(cfg.fix_enabled)
    self.assertEqual(cfg.max_workers, 4)
    self.assertEqual(cfg.verify_finding, "")

    empty_finding = runner.GitLabRunnerConfig.from_env(
        _valid_env(CODEMENDER_VERIFY_FINDING="   ")
    )
    self.assertEqual(empty_finding.verify_finding, "")

    all_findings = runner.GitLabRunnerConfig.from_env(
        _valid_env(CODEMENDER_VERIFY_FINDING="all")
    )
    self.assertEqual(all_findings.verify_finding, "all")

    custom = runner.GitLabRunnerConfig.from_env(
        _valid_env(
            CODEMENDER_LOG_LEVEL="WARNING",
            CODEMENDER_FAIL_ON_FINDINGS="false",
            CODEMENDER_FIX_ENABLED="0",
            CODEMENDER_MAX_WORKERS="8",
            CODEMENDER_VERIFY_FINDING="finding-001,rule.id:2",
        )
    )
    self.assertEqual(custom.log_level, "warning")
    self.assertFalse(custom.fail_on_findings)
    self.assertFalse(custom.fix_enabled)
    self.assertEqual(custom.max_workers, 8)
    self.assertEqual(custom.verify_finding, "finding-001,rule.id:2")

  def test_invalid_optional_variables_and_cli_findings_exit_one(self) -> None:
    env_cases = (
        ("CODEMENDER_GITLAB_TOKEN", "bad token"),
        ("CODEMENDER_LOG_LEVEL", "trace"),
        ("CODEMENDER_FAIL_ON_FINDINGS", "fasle"),
        ("CODEMENDER_FIX_ENABLED", "maybe"),
        ("CODEMENDER_MAX_WORKERS", "0"),
        ("CODEMENDER_MAX_WORKERS", "-3"),
        ("CODEMENDER_MAX_WORKERS", "four"),
        ("CODEMENDER_VERIFY_FINDING", "bad\x00id"),
        ("CODEMENDER_VERIFY_FINDING", "finding-001,"),
        ("CODEMENDER_VERIFY_FINDING", "../escape"),
        ("CODEMENDER_VERIFY_FINDING", "bad--id"),
        ("CODEMENDER_VERIFY_FINDING", "all,finding-001"),
        ("CODEMENDER_MODEL", "bad model!"),
        ("CM_FIND_MODEL", "4-invalid-start"),
        ("CODEMENDER_FIX_MODEL", "bad\x00model"),
        ("CM_VERIFY_MODEL", "-leading-dash"),
    )
    for key, bad_value in env_cases:
      with self.subTest(key=key, bad_value=bad_value):
        code, _, stderr = _run_cli(["find"], _valid_env(**{key: bad_value}))
        self.assertEqual(code, 1)
        self.assertIn(key, stderr)

    for bad_cli in ("", "../escape", "finding-001,,finding-002"):
      with self.subTest(cli_findings=bad_cli):
        code, _, stderr = _run_cli(
            ["verify", "--findings", bad_cli], _valid_env()
        )
        self.assertEqual(code, 1)
        self.assertIn("--findings", stderr)

  def test_models_parsed_with_precedence(self) -> None:
    cfg = runner.GitLabRunnerConfig.from_env(
        _valid_env(
            CM_MODEL="gemini-3.8-flash",
            CODEMENDER_MODEL="gemini-4-neon",
            CM_FIND_MODEL="gemini-4-hydrogen",
            CODEMENDER_FIND_MODEL="",
            CODEMENDER_VERIFY_MODEL="gemini-4-carbon-cyber-permissive",
        )
    )
    self.assertEqual(
        cfg.models.for_command("find-diff"), "gemini-4-hydrogen"
    )
    self.assertEqual(cfg.models.for_command("fix"), "gemini-4-neon")
    self.assertEqual(
        cfg.models.for_command("verify"), "gemini-4-carbon-cyber-permissive"
    )


class TestSecretReprAndDispatch(_IsolatedEnvironTestCase):
  """Tests for config `repr` redaction, read-only `from_env`, and CLI dispatch."""

  def test_config_repr_hides_tokens_and_from_env_is_read_only(self) -> None:
    mutable_ok = _valid_env()
    cfg = runner.GitLabRunnerConfig.from_env(mutable_ok)
    self.assertNotIn(_SAMPLE_OIDC_TOKEN, repr(cfg))
    self.assertNotIn(_SAMPLE_GITLAB_TOKEN, repr(cfg))
    for key in ("GCP_OIDC_TOKEN", "CODEMENDER_GITLAB_TOKEN", "CI_JOB_TOKEN"):
      self.assertIn(key, mutable_ok)

    readonly_ok = types.MappingProxyType(_valid_env())
    readonly_cfg = runner.GitLabRunnerConfig.from_env(readonly_ok)
    self.assertEqual(readonly_cfg.gcp_oidc_token, _SAMPLE_OIDC_TOKEN)

    mutable_bad = _valid_env(GCP_PROJECT_ID="BAD")
    with self.assertRaises(runner.GitLabConfigError):
      runner.GitLabRunnerConfig.from_env(mutable_bad)
    for key in ("GCP_OIDC_TOKEN", "CODEMENDER_GITLAB_TOKEN", "CI_JOB_TOKEN"):
      self.assertIn(key, mutable_bad)

  # Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0004
  def test_unsupported_subcommand_defaults_to_error(self) -> None:
    with mock.patch.object(
        gitlab_main.GitLabCliCommand,
        "from_cli",
        return_value=gitlab_main.GitLabCliCommand(subcommand="unknown"),
    ):
      code, stdout, stderr = _run_cli(["unknown"], _valid_env())
    self.assertEqual(code, 1)
    self.assertEqual(stdout, "")
    self.assertIn("Unsupported cm-gitlab subcommand", stderr)


class TestSetupWifCredentials(_IsolatedEnvironTestCase):
  """Tests for in-process WIF credential staging, isolation, and cleanup."""

  def test_writes_0600_files_in_0700_dir_outside_workspace_and_cleans_up(
      self,
  ) -> None:
    cfg = runner.GitLabRunnerConfig.from_env(_valid_env())
    os.environ["GOOGLE_CLOUD_PROJECT"] = "prior-project"
    os.environ.pop("GOOGLE_APPLICATION_CREDENTIALS", None)
    os.environ.pop("CLOUDSDK_CORE_PROJECT", None)

    with tempfile.TemporaryDirectory() as workspace_str:
      workspace = Path(workspace_str)
      with runner.setup_wif_credentials(
          cfg, workspace_dir=workspace
      ) as adc_path:
        temp_dir = adc_path.parent
        token_file = temp_dir / "oidc_token.jwt"
        self.assertFalse(temp_dir.resolve().is_relative_to(workspace.resolve()))
        self.assertEqual(stat.S_IMODE(temp_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(adc_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(token_file.stat().st_mode), 0o600)
        self.assertEqual(
            token_file.read_text(encoding="utf-8"), _SAMPLE_OIDC_TOKEN
        )
        self.assertEqual(
            os.environ["GOOGLE_APPLICATION_CREDENTIALS"], str(adc_path)
        )
        self.assertEqual(os.environ["GOOGLE_CLOUD_PROJECT"], cfg.gcp_project_id)
        self.assertEqual(
            os.environ["CLOUDSDK_CORE_PROJECT"], cfg.gcp_project_id
        )

      self.assertFalse(adc_path.exists())
      self.assertFalse(temp_dir.exists())
      self.assertNotIn("GOOGLE_APPLICATION_CREDENTIALS", os.environ)
      self.assertEqual(os.environ["GOOGLE_CLOUD_PROJECT"], "prior-project")
      self.assertNotIn("CLOUDSDK_CORE_PROJECT", os.environ)

  def test_adc_json_matches_google_external_account_contract(self) -> None:
    cfg = runner.GitLabRunnerConfig.from_env(_valid_env())
    with (
        tempfile.TemporaryDirectory() as workspace_str,
        runner.setup_wif_credentials(
            cfg, workspace_dir=Path(workspace_str)
        ) as adc_path,
    ):
      payload = json.loads(adc_path.read_text(encoding="utf-8"))
      token_path = adc_path.parent / "oidc_token.jwt"
      self.assertEqual(
          payload,
          {
              "type": "external_account",
              "audience": f"//iam.googleapis.com/{_SAMPLE_PROVIDER}",
              "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
              "token_url": "https://sts.googleapis.com/v1/token",
              "credential_source": {
                  "file": str(token_path),
                  "format": {"type": "text"},
              },
              "service_account_impersonation_url": (
                  "https://iamcredentials.googleapis.com/v1/projects/-/"
                  f"serviceAccounts/{_SAMPLE_SA}:generateAccessToken"
              ),
          },
      )

  def test_rejects_tmpdir_inside_or_symlinked_into_workspace(self) -> None:
    cfg = runner.GitLabRunnerConfig.from_env(_valid_env())
    with tempfile.TemporaryDirectory() as outer_str:
      outer = Path(outer_str)
      workspace = outer / "ci-project"
      nested_inside = workspace / "tmp" / "nested"
      nested_inside.mkdir(parents=True)
      symlink_tmp = outer / "symlink-tmp"
      symlink_tmp.symlink_to(workspace / "tmp")
      symlink_child = symlink_tmp / "nested"

      prior_tempdir = tempfile.tempdir
      self.addCleanup(setattr, tempfile, "tempdir", prior_tempdir)
      # Test a repo subfolder, a direct symlink into the repo, and a path whose
      # parent directory is a symlink into the repo.
      for bad_tmp in (workspace / "tmp", symlink_tmp, symlink_child):
        with self.subTest(tmpdir=str(bad_tmp)):
          # Reset Python's cached temp dir to prove we never probe `bad_tmp`.
          tempfile.tempdir = None
          os.environ["CI_PROJECT_DIR"] = str(workspace)
          os.environ["TMPDIR"] = str(bad_tmp)
          with runner.setup_wif_credentials(cfg) as adc_path:
            self.assertFalse(
                adc_path.resolve().is_relative_to(workspace.resolve())
            )
            self.assertFalse(
                Path(os.environ["TMPDIR"])
                .resolve()
                .is_relative_to(workspace.resolve())
            )
          # Confirm zero probe or credential files were created inside the repo.
          self.assertEqual(list((workspace / "tmp").iterdir()), [nested_inside])

  def test_accepts_symlinked_tmpdir_pointing_outside_workspace(self) -> None:
    cfg = runner.GitLabRunnerConfig.from_env(_valid_env())
    with tempfile.TemporaryDirectory() as outer_str:
      outer = Path(outer_str)
      workspace = outer / "ci-project"
      real_tmp = outer / "private-tmp"
      symlink_tmp = outer / "tmp-link"
      workspace.mkdir()
      real_tmp.mkdir()
      symlink_tmp.symlink_to(real_tmp)
      with runner.setup_wif_credentials(
          cfg, workspace_dir=workspace, env={"TMPDIR": str(symlink_tmp)}
      ) as adc_path:
        self.assertTrue(adc_path.is_relative_to(real_tmp.resolve()))
        self.assertEqual(os.environ["TMPDIR"], str(real_tmp.resolve()))

  def test_raises_when_no_outside_workspace_temp_dir_exists(self) -> None:
    cfg = runner.GitLabRunnerConfig.from_env(_valid_env())
    with (
        self.assertRaises(runner.GitLabConfigError),
        runner.setup_wif_credentials(cfg, workspace_dir=Path("/")),
    ):
      pass

  def test_warns_and_ignores_preexisting_gac_without_leaking_value(
      self,
  ) -> None:
    cfg = runner.GitLabRunnerConfig.from_env(_valid_env())
    secret_path = "/secret-keys/preexisting-sa-key-999.json"
    os.environ["GOOGLE_APPLICATION_CREDENTIALS"] = secret_path

    with (
        tempfile.TemporaryDirectory() as workspace_str,
        self.assertLogs(runner.logger, level="WARNING") as captured,
        runner.setup_wif_credentials(
            cfg, workspace_dir=Path(workspace_str)
        ) as adc_path,
    ):
      self.assertEqual(
          os.environ["GOOGLE_APPLICATION_CREDENTIALS"],
          str(adc_path),
      )
    joined_logs = "\n".join(captured.output)
    self.assertIn("GOOGLE_APPLICATION_CREDENTIALS", joined_logs)
    self.assertNotIn(secret_path, joined_logs)
    self.assertEqual(os.environ["GOOGLE_APPLICATION_CREDENTIALS"], secret_path)

    with (
        tempfile.TemporaryDirectory() as workspace_str,
        self.assertNoLogs(runner.logger, level="WARNING"),
        runner.setup_wif_credentials(
            cfg, workspace_dir=Path(workspace_str), env={}
        ),
    ):
      pass

  def test_cleans_up_files_and_restores_env_on_exception(self) -> None:
    cfg = runner.GitLabRunnerConfig.from_env(_valid_env())
    os.environ.pop("GOOGLE_APPLICATION_CREDENTIALS", None)
    captured_adc: Path | None = None
    with (
        tempfile.TemporaryDirectory() as workspace_str,
        self.assertRaises(RuntimeError),
        runner.setup_wif_credentials(
            cfg, workspace_dir=Path(workspace_str)
        ) as adc_path,
    ):
      captured_adc = adc_path
      raise RuntimeError("boom")

    self.assertIsNotNone(captured_adc)
    assert captured_adc is not None
    self.assertFalse(captured_adc.exists())
    self.assertFalse(captured_adc.parent.exists())
    self.assertNotIn("GOOGLE_APPLICATION_CREDENTIALS", os.environ)

  def test_fails_closed_without_oidc_token_even_with_gac_key_file(self) -> None:
    with tempfile.TemporaryDirectory() as tmp_str:
      key_file = Path(tmp_str) / "sa-key.json"
      key_file.write_text('{"type": "service_account"}', encoding="utf-8")
      env = _valid_env(GOOGLE_APPLICATION_CREDENTIALS=str(key_file))
      del env["GCP_OIDC_TOKEN"]
      code, stdout, stderr = _run_cli(["find"], env)
      self.assertEqual(code, 1)
      self.assertEqual(stdout, "")
      self.assertIn("GCP_OIDC_TOKEN", stderr)
      self.assertNotIn(str(key_file), stderr)
      self.assertTrue(key_file.is_file())


# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0004
class TestCmGitLabCliEntrypoint(_IsolatedEnvironTestCase):
  """Tests for `repohost.gitlab.__main__.main` subcommands."""

  def test_entrypoint_disables_gce_metadata_check_on_import(self) -> None:
    os.environ["NO_GCE_CHECK"] = "false"
    importlib.reload(gitlab_main)
    self.assertEqual(os.environ.get("NO_GCE_CHECK"), "true")

  def test_cli_command_parsing_and_unknown_flags_exit_one(self) -> None:
    find_cmd = gitlab_main.GitLabCliCommand.from_cli(["find"])
    self.assertEqual(find_cmd.subcommand, "find")
    self.assertIsNone(find_cmd.findings)

    verify_cmd = gitlab_main.GitLabCliCommand.from_cli(
        ["verify", "--findings", " finding-001 , rule.id:1 "]
    )
    self.assertEqual(verify_cmd.subcommand, "verify")
    self.assertEqual(verify_cmd.findings, "finding-001,rule.id:1")

    for bad_argv in (["unknown-cmd"], ["find", "--extra"]):
      with self.subTest(argv=bad_argv):
        code, stdout, _ = _run_cli(bad_argv, _valid_env())
        self.assertEqual(code, 1)
        self.assertEqual(stdout, "")

  def test_verify_subcommand_checks_gitlab_token_and_reports_unavailable(
      self,
  ) -> None:
    code, stdout, stderr = _run_cli(
        ["verify", "--findings", "finding-001"], _valid_env()
    )
    self.assertEqual(code, 1)
    self.assertEqual(stdout, "")
    self.assertIn("not available in this release", stderr)

    no_gl = _valid_env()
    del no_gl["CODEMENDER_GITLAB_TOKEN"]
    code, stdout, stderr = _run_cli(["verify"], no_gl)
    self.assertEqual(code, 1)
    self.assertEqual(stdout, "")
    self.assertIn("CODEMENDER_GITLAB_TOKEN", stderr)

  def test_error_messages_stay_visible_and_actionable(self) -> None:
    _, _, multi_err = _run_cli(["find"], {})
    self.assertIn("\n  - ", multi_err)
    self.assertIn("id_tokens", multi_err)

    crit_no_gl = _valid_env(CODEMENDER_LOG_LEVEL="critical")
    del crit_no_gl["CODEMENDER_GITLAB_TOKEN"]
    code, _, crit_err = _run_cli(["verify"], crit_no_gl)
    self.assertEqual(code, 1)
    self.assertIn("CODEMENDER_GITLAB_TOKEN", crit_err)


if __name__ == "__main__":
  unittest.main()
