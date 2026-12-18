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

# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0001
# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0003
# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0006

"""Unit tests for dual-mode PKG_DIR and explicit runner_image validation in composite actions."""

from pathlib import Path
import re
import subprocess
import tempfile
import textwrap
import unittest


_TESTS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _TESTS_DIR.parents[4]
_ACTIONS_DIR = _REPO_ROOT / ".github" / "actions"
_CODEMENDER_ACTION_DIR = _ACTIONS_DIR / "codemender"
_CODEMENDER_LOCAL_ACTION_DIR = _ACTIONS_DIR / "codemender-local"
_CODEMENDER_YML = _CODEMENDER_ACTION_DIR / "action.yml"
_CODEMENDER_LOCAL_YML = _CODEMENDER_LOCAL_ACTION_DIR / "action.yml"
_CONSUMER_ONLY_WORKFLOWS = frozenset({"codemender-cicd-build-image-upstream.yml"})


def _extract_step_run_block(yaml_text: str, step_name: str) -> str:
  """Extracts the shell `run: |` script for a named composite action step."""
  pattern = re.compile(
      rf"- name: {re.escape(step_name)}\n(.*?)(?=\n    - |\Z)",
      re.DOTALL,
  )
  match = pattern.search(yaml_text)
  if not match:
    raise AssertionError(f"Step {step_name!r} not found in action.yml")
  step_body = match.group(1)
  run_match = re.search(r"      run: \|\n((?:        .*\n?)+)", step_body)
  if not run_match:
    raise AssertionError(f"run: | block not found in step {step_name!r}")
  return textwrap.dedent(run_match.group(1))


def _extract_workflow_step_run_block(yaml_text: str, step_name: str) -> str:
  """Extracts the shell `run: |` script for a named workflow job step."""
  pattern = re.compile(
      rf"      - name: {re.escape(step_name)}\n(.*?)(?=\n      - |\Z)",
      re.DOTALL,
  )
  match = pattern.search(yaml_text)
  if not match:
    raise AssertionError(f"Step {step_name!r} not found in workflow")
  step_body = match.group(1)
  run_match = re.search(r"        run: \|\n((?:          .*\n?)+)", step_body)
  if not run_match:
    raise AssertionError(f"run: | block not found in step {step_name!r}")
  return textwrap.dedent(run_match.group(1))


class TestCompositeActionsDualModeAndRunnerImage(unittest.TestCase):
  """Tests REQ-0001 (dual-mode PKG_DIR) and REQ-0003 (explicit runner_image)."""

  def test_both_actions_install_exclusively_from_action_path_with_safepath(self):
    for action_yml in (_CODEMENDER_YML, _CODEMENDER_LOCAL_YML):
      with self.subTest(action=str(action_yml)):
        content = action_yml.read_text(encoding="utf-8")
        self.assertNotIn("GITHUB_WORKSPACE", content)
        run_script = _extract_step_run_block(
            content, "Install action dependencies"
        )
        self.assertNotIn("GITHUB_WORKSPACE", run_script)
        self.assertIn(
            'PKG_DIR="$(cd "${ACTION_PATH}/../../../packages" && pwd)"',
            run_script,
        )
        for step_name in (
            "Install action dependencies",
            "Pre-flight check",
            "Run CodeMender",
        ):
          pattern = re.compile(
              rf"- name: {re.escape(step_name)}\n(.*?)(?=\n    - |\Z)",
              re.DOTALL,
          )
          match = pattern.search(content)
          self.assertIsNotNone(match, f"Step {step_name!r} not found")
          self.assertIn(
              "PYTHONSAFEPATH: '1'",
              match.group(1),
              f"Step {step_name!r} must set PYTHONSAFEPATH: '1'",
          )

  def test_install_dependencies_pkg_dir_behavioral_execution(self):
    for action_yml in (_CODEMENDER_YML, _CODEMENDER_LOCAL_YML):
      content = action_yml.read_text(encoding="utf-8")
      run_script = _extract_step_run_block(
          content, "Install action dependencies"
      )

      with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        action_repo = tmp_path / "action_repo" / "codemender" / "cicd"
        action_path = action_repo / ".github" / "actions" / "codemender"
        action_pkgs = action_repo / "packages"
        for pkg in ("artifactstore", "codemender", "launcher", "repohost"):
          (action_pkgs / pkg).mkdir(parents=True, exist_ok=True)
        action_path.mkdir(parents=True, exist_ok=True)

        fake_bin = tmp_path / "bin"
        fake_bin.mkdir()
        pip_log = tmp_path / "pip_args.txt"
        fake_python = fake_bin / "python"
        fake_python.write_text(
            f'#!/usr/bin/env bash\nprintf "%s\\n" "$@" > "{pip_log}"\n',
            encoding="utf-8",
        )
        fake_python.chmod(0o755)

        # Case 1: Target repo WITH spoofed packages/ directories is ignored;
        # packages MUST still be installed exclusively from ACTION_PATH.
        spoofed_ws = tmp_path / "spoofed_workspace"
        for base in (spoofed_ws / "packages", spoofed_ws / "codemender" / "cicd" / "packages"):
          for pkg in ("artifactstore", "codemender", "launcher", "repohost"):
            (base / pkg).mkdir(parents=True)
        env_spoofed = {
            "PATH": f"{fake_bin}:/usr/bin:/bin",
            "ACTION_PATH": str(action_path),
            "GITHUB_WORKSPACE": str(spoofed_ws),
        }
        res_spoofed = subprocess.run(
            ["bash", "-c", run_script],
            env=env_spoofed,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_spoofed.returncode, 0, msg=res_spoofed.stderr)
        pip_args_spoofed = pip_log.read_text(encoding="utf-8")
        self.assertNotIn(str(spoofed_ws), pip_args_spoofed)
        self.assertIn(
            f"{action_pkgs.resolve()}/artifactstore", pip_args_spoofed
        )
        self.assertIn(
            f"{action_pkgs.resolve()}/codemender", pip_args_spoofed
        )
        self.assertIn(
            f"{action_pkgs.resolve()}/repohost[github]", pip_args_spoofed
        )

        # Case 2: External target repo WITHOUT packages/
        external_ws = tmp_path / "external_app_repo"
        external_ws.mkdir(parents=True)
        env_external = {
            "PATH": f"{fake_bin}:/usr/bin:/bin",
            "ACTION_PATH": str(action_path),
            "GITHUB_WORKSPACE": str(external_ws),
        }
        res_external = subprocess.run(
            ["bash", "-c", run_script],
            env=env_external,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_external.returncode, 0, msg=res_external.stderr)
        pip_args_external = pip_log.read_text(encoding="utf-8")
        self.assertIn(
            f"{action_pkgs.resolve()}/artifactstore", pip_args_external
        )
        self.assertIn(
            f"{action_pkgs.resolve()}/codemender", pip_args_external
        )
        self.assertIn(
            f"{action_pkgs.resolve()}/repohost[github]", pip_args_external
        )

  def test_codemender_cloud_run_inputs_optional_and_blank_default_in_yaml(self):
    content = _CODEMENDER_YML.read_text(encoding="utf-8")
    for input_name in ("cloud_run_job_name", "cloud_run_region", "gcs_transit_bucket"):
      with self.subTest(input_name=input_name):
        match = re.search(rf"  {input_name}:\n((?:    .*\n)+)", content)
        self.assertIsNotNone(match, f"{input_name} input not found in action.yml")
        block = match.group(1)
        self.assertIn("required: false", block)
        self.assertIn("default: ''", block)

  def test_codemender_local_runner_image_has_no_ghcr_default_and_validates_early(
      self,
  ):
    content = _CODEMENDER_LOCAL_YML.read_text(encoding="utf-8")
    runner_image_match = re.search(
        r"  runner_image:\n((?:    .*\n)+)", content
    )
    self.assertIsNotNone(runner_image_match, "runner_image input not found")
    runner_image_block = runner_image_match.group(1)
    self.assertIn("required: false", runner_image_block)
    self.assertIn("default: ''", runner_image_block)
    self.assertNotIn("DEFAULT_IMAGE:", content)

    validate_pos = content.find("- name: Validate runner_image")
    wif_pos = content.find("- name: Authenticate to Google Cloud (WIF)")
    gvisor_pos = content.find("- name: Install gVisor")
    self.assertGreater(validate_pos, -1, "Validate runner_image step missing")
    self.assertLess(validate_pos, wif_pos)
    self.assertLess(validate_pos, gvisor_pos)

  def test_codemender_local_missing_runner_image_fails_fast_with_build_steps(
      self,
  ):
    content = _CODEMENDER_LOCAL_YML.read_text(encoding="utf-8")
    for step_name in ("Validate runner_image", "Pull cm-runner image"):
      script = _extract_step_run_block(content, step_name)
      for blank_val in ("", "   \t "):
        with self.subTest(step=step_name, image=blank_val):
          res = subprocess.run(
              ["bash", "-c", script],
              env={"PATH": "/usr/bin:/bin", "IMAGE": blank_val},
              capture_output=True,
              text=True,
              check=False,
          )
          self.assertNotEqual(res.returncode, 0)
          combined = res.stdout + res.stderr
          self.assertIn("::error", combined)
          self.assertIn("docker/runner.Dockerfile", combined)
          self.assertIn("make build-runner", combined)
          self.assertIn("docker push", combined)
          self.assertIn("CODEMENDER_RUNNER_IMAGE", combined)
          self.assertIn("codemender/cicd/docker/README.md", combined)

  def test_codemender_local_pull_image_step_behavioral_execution(self):
    content = _CODEMENDER_LOCAL_YML.read_text(encoding="utf-8")
    pull_script = _extract_step_run_block(content, "Pull cm-runner image")

    with tempfile.TemporaryDirectory() as tmp:
      tmp_path = Path(tmp)
      fake_bin = tmp_path / "bin"
      fake_bin.mkdir()
      docker_log = tmp_path / "docker.log"
      fake_docker = fake_bin / "docker"
      fake_docker.write_text(
          "#!/usr/bin/env bash\n"
          f'printf "%s\\n" "$*" >> "{docker_log}"\n'
          'if [[ "${1:-}" == "pull" && "${FAIL_PULL:-}" == "1" ]]; then\n'
          '  echo "manifest unknown" >&2\n'
          "  exit 1\n"
          "fi\n",
          encoding="utf-8",
      )
      fake_docker.chmod(0o755)

      # Case 1: Explicit mixed-case GHCR image logs in and lowercases repo
      gh_out_1 = tmp_path / "gh_output_1.txt"
      gh_out_1.write_text("", encoding="utf-8")
      env_ghcr = {
          "PATH": f"{fake_bin}:/usr/bin:/bin",
          "IMAGE": "ghcr.io/Custom-Org/My-Runner:SHA123",
          "TOKEN": "fake-token",
          "ACTOR": "octocat",
          "GITHUB_OUTPUT": str(gh_out_1),
      }
      res_ghcr = subprocess.run(
          ["bash", "-c", pull_script],
          env=env_ghcr,
          capture_output=True,
          text=True,
          check=False,
      )
      self.assertEqual(res_ghcr.returncode, 0, msg=res_ghcr.stderr)
      ghcr_log = docker_log.read_text(encoding="utf-8")
      self.assertIn("login ghcr.io", ghcr_log)
      self.assertIn("pull ghcr.io/custom-org/my-runner:SHA123", ghcr_log)
      self.assertIn("logout ghcr.io", ghcr_log)
      self.assertIn(
          "image=ghcr.io/custom-org/my-runner:SHA123",
          gh_out_1.read_text(encoding="utf-8"),
      )

      # Case 2: Non-GHCR image pulls directly without docker login ghcr.io
      docker_log.write_text("", encoding="utf-8")
      gh_out_2 = tmp_path / "gh_output_2.txt"
      gh_out_2.write_text("", encoding="utf-8")
      env_ar = {
          "PATH": f"{fake_bin}:/usr/bin:/bin",
          "IMAGE": "us-central1-docker.pkg.dev/my-proj/my-repo/codemender-runner:v1",
          "TOKEN": "fake-token",
          "ACTOR": "octocat",
          "GITHUB_OUTPUT": str(gh_out_2),
      }
      res_ar = subprocess.run(
          ["bash", "-c", pull_script],
          env=env_ar,
          capture_output=True,
          text=True,
          check=False,
      )
      self.assertEqual(res_ar.returncode, 0, msg=res_ar.stderr)
      ar_log = docker_log.read_text(encoding="utf-8")
      self.assertNotIn("login ghcr.io", ar_log)
      self.assertIn(
          "pull us-central1-docker.pkg.dev/my-proj/my-repo/codemender-runner:v1",
          ar_log,
      )
      self.assertIn(
          "image=us-central1-docker.pkg.dev/my-proj/my-repo/codemender-runner:v1",
          gh_out_2.read_text(encoding="utf-8"),
      )

      # Case 3: Failed docker pull emits actionable build/push/auth guidance
      docker_log.write_text("", encoding="utf-8")
      gh_out_3 = tmp_path / "gh_output_3.txt"
      gh_out_3.write_text("", encoding="utf-8")
      env_fail = {
          "PATH": f"{fake_bin}:/usr/bin:/bin",
          "IMAGE": "ghcr.io/my-org/codemender-runner:v1",
          "TOKEN": "fake-token",
          "ACTOR": "octocat",
          "FAIL_PULL": "1",
          "GITHUB_OUTPUT": str(gh_out_3),
      }
      res_fail = subprocess.run(
          ["bash", "-c", pull_script],
          env=env_fail,
          capture_output=True,
          text=True,
          check=False,
      )
      self.assertNotEqual(res_fail.returncode, 0)
      fail_output = res_fail.stdout + res_fail.stderr
      self.assertIn("::error", fail_output)
      self.assertIn("make build-runner", fail_output)
      self.assertIn("docker push", fail_output)
      self.assertIn("codemender/cicd/docker/README.md", fail_output)
      self.assertIn("logout ghcr.io", docker_log.read_text(encoding="utf-8"))

  # Governing: docs/openspec/specs/tech/components/github/spec.md#req-0006
  def test_codemender_cloudrun_action_max_parallel_fixes_input_and_env(self):
    content = _CODEMENDER_YML.read_text(encoding="utf-8")
    input_match = re.search(
        r"  max_parallel_fixes:\n((?:    .*\n)+)", content
    )
    self.assertIsNotNone(
        input_match, "max_parallel_fixes input not found in .github/actions/codemender/action.yml"
    )
    input_block = input_match.group(1)
    self.assertIn("required: false", input_block)
    self.assertIn("default: '4'", input_block)
    self.assertIn(
        "CODEMENDER_MAX_PARALLEL_FIXES: ${{ inputs.max_parallel_fixes }}",
        content,
    )

  # Governing: docs/openspec/specs/tech/components/github/spec.md#req-0006
  def test_both_actions_expose_find_diff_timeout_seconds_via_env_only(self):
    for action_yml in (_CODEMENDER_YML, _CODEMENDER_LOCAL_YML):
      with self.subTest(action=str(action_yml)):
        content = action_yml.read_text(encoding="utf-8")
        input_match = re.search(
            r"  find_diff_timeout_seconds:\n((?:    .*\n)+)", content
        )
        self.assertIsNotNone(
            input_match,
            f"find_diff_timeout_seconds input not found in {action_yml}",
        )
        input_block = input_match.group(1)
        self.assertIn("required: false", input_block)
        self.assertIn("default: ''", input_block)
        self.assertEqual(
            content.count(
                "CODEMENDER_FIND_DIFF_TIMEOUT_SECONDS: ${{ inputs.find_diff_timeout_seconds }}"
            ),
            2,
            f"Expected CODEMENDER_FIND_DIFF_TIMEOUT_SECONDS in both preflight and run steps of {action_yml}",
        )
        for step_name in ("Pre-flight check", "Run CodeMender"):
          step_match = re.search(
              rf"- name: {re.escape(step_name)}\n(.*?)(?=\n    - |\Z)",
              content,
              re.DOTALL,
          )
          self.assertIsNotNone(step_match)
          self.assertIn(
              "CODEMENDER_FIND_DIFF_TIMEOUT_SECONDS: ${{ inputs.find_diff_timeout_seconds }}",
              step_match.group(1),
          )

  # Governing: docs/openspec/specs/tech/components/github/spec.md#req-0006
  def test_both_actions_expose_pr_comment_header_via_env_only(self):
    for action_yml in (_CODEMENDER_YML, _CODEMENDER_LOCAL_YML):
      with self.subTest(action=str(action_yml)):
        content = action_yml.read_text(encoding="utf-8")
        input_match = re.search(
            r"  pr_comment_header:\n((?:    .*\n)+)", content
        )
        self.assertIsNotNone(
            input_match,
            f"pr_comment_header input not found in {action_yml}",
        )
        input_block = input_match.group(1)
        self.assertIn("required: false", input_block)
        self.assertIn("default: ''", input_block)
        self.assertEqual(
            content.count(
                "CODEMENDER_PR_COMMENT_HEADER: ${{ inputs.pr_comment_header }}"
            ),
            2,
            f"Expected CODEMENDER_PR_COMMENT_HEADER in both preflight and run steps of {action_yml}",
        )
        for step_name in ("Pre-flight check", "Run CodeMender"):
          step_match = re.search(
              rf"- name: {re.escape(step_name)}\n(.*?)(?=\n    - |\Z)",
              content,
              re.DOTALL,
          )
          self.assertIsNotNone(step_match)
          self.assertIn(
              "CODEMENDER_PR_COMMENT_HEADER: ${{ inputs.pr_comment_header }}",
              step_match.group(1),
          )

  # Governing: docs/openspec/specs/tech/components/github/spec.md#req-0001
  # Governing: docs/openspec/specs/tech/components/runner-container-packaging/spec.md#req-0005
  def test_umbrella_and_standalone_workflows_stay_in_sync(self):
    """Ensures codemender/cicd/.github/workflows/ consumer examples track the root workflows.

    codemender/cicd/.github/workflows/ holds only copy-able consumer examples;
    the toolkit's own CI (codemender-cicd-ci.yml) lives only at the repository
    root, where GitHub actually runs it.

    Exception: root .github/workflows/codemender-cicd-build-image.yml is
    verify-only (this repository distributes source files only and must not
    publish to GHCR), while codemender/cicd/.github/workflows/codemender-cicd-build-image.yml
    is the customer template workflow that retains GHCR publishing. Their shared
    build and contract-verification steps must still stay in sync.
    """
    umbrella_root = next(
        (
            p
            for p in _REPO_ROOT.parents
            if (p / ".github" / "workflows").is_dir()
        ),
        None,
    )
    if umbrella_root is None:
      self.skipTest("Standalone checkout without an umbrella parent .github/workflows/")

    root_wf_dir = umbrella_root / ".github" / "workflows"
    standalone_wf_dir = _REPO_ROOT / ".github" / "workflows"

    root_files = sorted(
        p.name for p in root_wf_dir.glob("codemender-cicd-*.yml")
    )
    # Consumer-only templates build from the public upstream source and have no
    # root mirror in this repository.
    standalone_files = sorted(
        p.name
        for p in standalone_wf_dir.glob("codemender-cicd-*.yml")
        if p.name not in _CONSUMER_ONLY_WORKFLOWS
    )
    self.assertNotIn(
        "codemender-cicd-ci.yml",
        standalone_files,
        "Toolkit CI belongs only in the root .github/workflows/; "
        "codemender/cicd/.github/workflows/ holds consumer examples only",
    )
    self.assertLessEqual(
        set(standalone_files),
        set(root_files),
        "Every codemender/cicd/.github/workflows/codemender-cicd-*.yml consumer "
        "example must have a root .github/workflows/ counterpart",
    )

    for filename in standalone_files:
      with self.subTest(workflow=filename):
        root_text = (root_wf_dir / filename).read_text(encoding="utf-8")
        standalone_text = (standalone_wf_dir / filename).read_text(
            encoding="utf-8"
        )
        normalized_root = root_text.replace(
            "context: codemender/cicd", "context: ."
        ).replace("codemender/cicd/", "")

        if filename == "codemender-cicd-build-image.yml":
          # Root workflow is verify-only (no GHCR publishing from upstream repo).
          self.assertNotIn("packages: write", root_text)
          self.assertNotIn("docker/login-action", root_text)
          self.assertNotIn("docker push", root_text)

          # Standalone/example workflow retains GHCR publishing for customers.
          self.assertIn("packages: write", standalone_text)
          self.assertIn("docker/login-action", standalone_text)
          self.assertIn("docker push", standalone_text)

          # Shared build and contract-verification steps must remain aligned.
          build_marker = "      - name: Build Runner Image\n"
          push_marker = "\n      - name: Push Runner Image\n"
          self.assertIn(build_marker, normalized_root)
          self.assertIn(build_marker, standalone_text)
          self.assertIn(push_marker, standalone_text)
          root_build_verify = normalized_root.split(build_marker, 1)[1].strip()
          standalone_build_verify = (
              standalone_text.split(build_marker, 1)[1]
              .split(push_marker, 1)[0]
              .strip()
          )
          self.assertEqual(
              root_build_verify,
              standalone_build_verify,
              "Build and verification steps in root "
              ".github/workflows/codemender-cicd-build-image.yml drifted from "
              "codemender/cicd/.github/workflows/codemender-cicd-build-image.yml.",
          )
          continue

        if filename == "codemender-cicd-scan.yml":
          # Root workflow is monorepo self-testing CI; standalone workflow is
          # the copy-able consumer example (remote pinned SHA actions, no
          # self-testing Python pre-install, no workflow_call, no Governing).
          self.assertIn(
              "uses: ./codemender/cicd/.github/actions/codemender",
              root_text,
          )
          self.assertRegex(
              standalone_text,
              r"uses: GoogleCloudPlatform/ai-security/codemender/cicd/\.github/actions/codemender@main\n",
          )
          self.assertRegex(
              standalone_text,
              r"# - uses: GoogleCloudPlatform/ai-security/codemender/cicd/\.github/actions/codemender-local@main\n",
          )
          self.assertNotIn("./.github/actions/", standalone_text)
          self.assertNotIn("Pre-install workspace packages", standalone_text)
          self.assertNotIn("workflow_call", standalone_text)
          self.assertNotIn("# Governing:", standalone_text)
          self.assertIn("TODO:", standalone_text)
          self.assertIn(
              "format('ghcr.io/{0}/codemender-runner:latest', github.repository)",
              standalone_text,
          )
          for required_invariant in (
              "actions: read",
              "contents: read",
              "id-token: write",
              "packages: read",
              "pull-requests: write",
              "statuses: write",
              "timeout-minutes: 60",
              "persist-credentials: false",
              "fetch-depth: 0",
              "github.event.pull_request.head.repo.full_name == github.repository",
              "@codemender verify",
              "id: check-config",
          ):
            self.assertIn(required_invariant, root_text)
            self.assertIn(required_invariant, standalone_text)
          continue


# Governing: docs/openspec/specs/tech/components/runner-container-packaging/spec.md#req-0005
class TestUpstreamBuildImageWorkflow(unittest.TestCase):
  """Tests codemender/cicd/.github/workflows/codemender-cicd-build-image-upstream.yml."""

  _BUILD_WORKFLOW = (
      _REPO_ROOT
      / ".github"
      / "workflows"
      / "codemender-cicd-build-image-upstream.yml"
  )
  _LOCAL_WORKFLOW = (
      _REPO_ROOT / ".github" / "workflows" / "codemender-cicd-build-image.yml"
  )

  def test_builds_public_upstream_source_into_repo_scoped_ghcr(self):
    text = self._BUILD_WORKFLOW.read_text(encoding="utf-8")
    self.assertIn("packages: write", text)
    self.assertIn("docker/login-action", text)
    self.assertIn("docker push", text)
    self.assertIn("UPSTREAM_REPO: GoogleCloudPlatform/ai-security", text)
    self.assertIn("repository: ${{ env.UPSTREAM_REPO }}", text)
    self.assertIn("context: codemender/cicd", text)
    self.assertIn("file: codemender/cicd/docker/runner.Dockerfile", text)
    self.assertIn('TARGET_REPO="ghcr.io/${REPO,,}/codemender-runner"', text)
    self.assertNotIn("ghcr.io/${OWNER,,}/codemender-runner", text)
    self.assertIn(
        "org.opencontainers.image.source=https://github.com/${{ github.repository }}",
        text,
    )
    self.assertIn("org.codemender.upstream-source-sha=", text)
    self.assertIn(
        "'.github/workflows/codemender-cicd-build-image-upstream.yml'", text
    )

  def test_contract_verification_matches_local_template(self):
    upstream_text = self._BUILD_WORKFLOW.read_text(encoding="utf-8")
    local_text = self._LOCAL_WORKFLOW.read_text(encoding="utf-8")
    for step_name in ("Verify Image Contract", "Verify Version Command"):
      with self.subTest(step=step_name):
        self.assertEqual(
            _extract_workflow_step_run_block(local_text, step_name),
            _extract_workflow_step_run_block(upstream_text, step_name),
            f"Step {step_name!r} drifted between codemender-cicd-build-image.yml "
            "and codemender-cicd-build-image-upstream.yml.",
        )

  def test_resolve_target_image_defaults_to_repo_scoped_ghcr_and_validates_overrides(self):
    script = _extract_workflow_step_run_block(
        self._BUILD_WORKFLOW.read_text(encoding="utf-8"),
        "Resolve Target Image",
    )
    with tempfile.TemporaryDirectory() as tmp:
      tmp_path = Path(tmp)

      # Case 1: Empty CODEMENDER_RUNNER_IMAGE uses repo-scoped ghcr.io/<owner>/<repo>/codemender-runner:latest
      out_default = tmp_path / "out_default.txt"
      out_default.write_text("", encoding="utf-8")
      res_default = subprocess.run(
          ["bash", "-c", script],
          env={
              "PATH": "/usr/bin:/bin",
              "CUSTOM_IMAGE": "",
              "REPO": "Example-Org/Example-Repo",
              "GITHUB_OUTPUT": str(out_default),
          },
          capture_output=True,
          text=True,
          check=False,
      )
      self.assertEqual(res_default.returncode, 0, msg=res_default.stderr)
      default_kv = out_default.read_text(encoding="utf-8")
      self.assertIn(
          "repo=ghcr.io/example-org/example-repo/codemender-runner",
          default_kv,
      )
      self.assertIn(
          "image=ghcr.io/example-org/example-repo/codemender-runner:latest",
          default_kv,
      )

      # Case 2: Explicit GHCR override without tag normalizes to lowercase and defaults :latest
      out_notag = tmp_path / "out_notag.txt"
      out_notag.write_text("", encoding="utf-8")
      res_notag = subprocess.run(
          ["bash", "-c", script],
          env={
              "PATH": "/usr/bin:/bin",
              "CUSTOM_IMAGE": "ghcr.io/Example-Org/Example-Repo/Custom-Runner",
              "REPO": "Example-Org/Example-Repo",
              "GITHUB_OUTPUT": str(out_notag),
          },
          capture_output=True,
          text=True,
          check=False,
      )
      self.assertEqual(res_notag.returncode, 0, msg=res_notag.stderr)
      notag_kv = out_notag.read_text(encoding="utf-8")
      self.assertIn(
          "image=ghcr.io/example-org/example-repo/custom-runner:latest",
          notag_kv,
      )

      # Case 3: Explicit GHCR override with tag preserves tag and lowercases repo
      out_tagged = tmp_path / "out_tagged.txt"
      out_tagged.write_text("", encoding="utf-8")
      res_tagged = subprocess.run(
          ["bash", "-c", script],
          env={
              "PATH": "/usr/bin:/bin",
              "CUSTOM_IMAGE": "ghcr.io/Example-Org/Example-Repo/Custom-Runner:v1.2",
              "REPO": "Example-Org/Example-Repo",
              "GITHUB_OUTPUT": str(out_tagged),
          },
          capture_output=True,
          text=True,
          check=False,
      )
      self.assertEqual(res_tagged.returncode, 0, msg=res_tagged.stderr)
      self.assertIn(
          "image=ghcr.io/example-org/example-repo/custom-runner:v1.2",
          out_tagged.read_text(encoding="utf-8"),
      )

      # Case 4: Non-GHCR or digest overrides fail fast with actionable error
      for bad_image in (
          "us-central1-docker.pkg.dev/proj/repo/codemender-runner:latest",
          "ghcr.io/example-org/example-repo/codemender-runner@sha256:deadbeef",
          "ghcr.io/only-owner",
      ):
        with self.subTest(bad_image=bad_image):
          out_bad = tmp_path / "out_bad.txt"
          out_bad.write_text("", encoding="utf-8")
          res_bad = subprocess.run(
              ["bash", "-c", script],
              env={
                  "PATH": "/usr/bin:/bin",
                  "CUSTOM_IMAGE": bad_image,
                  "REPO": "Example-Org/Example-Repo",
                  "GITHUB_OUTPUT": str(out_bad),
              },
              capture_output=True,
              text=True,
              check=False,
          )
          self.assertNotEqual(res_bad.returncode, 0)
          self.assertIn("::error", res_bad.stdout + res_bad.stderr)

  def test_check_upstream_source_changes_skips_matching_schedule_only(self):
    script = _extract_workflow_step_run_block(
        self._BUILD_WORKFLOW.read_text(encoding="utf-8"),
        "Check Upstream Source Changes",
    )
    with tempfile.TemporaryDirectory() as tmp:
      tmp_path = Path(tmp)
      fake_bin = tmp_path / "bin"
      fake_bin.mkdir()
      upstream_sha = "a" * 40
      tree_output = (
          "100644 blob 1111111111111111111111111111111111111111\tcodemender/cicd/.dockerignore\n"
          "100644 blob 2222222222222222222222222222222222222222\tcodemender/cicd/docker/runner.Dockerfile\n"
          "040000 tree 3333333333333333333333333333333333333333\tcodemender/cicd/packages/codemender\n"
          "040000 tree 4444444444444444444444444444444444444444\tcodemender/cicd/packages/launcher"
      )
      fake_git = fake_bin / "git"
      fake_git.write_text(
          "#!/usr/bin/env bash\n"
          'if [[ "$*" == *"rev-parse FETCH_HEAD"* ]]; then\n'
          f'  echo "{upstream_sha}"\n'
          'elif [[ "$*" == *"ls-tree"* ]]; then\n'
          f"  printf '%s\\n' \"{tree_output}\"\n"
          "fi\n",
          encoding="utf-8",
      )
      fake_git.chmod(0o755)

      # Compute expected source_sha via sha256sum
      expected_source_sha = subprocess.run(
          ["bash", "-c", f"printf '%s\\n' \"{tree_output}\" | sha256sum | awk '{{print $1}}'"],
          capture_output=True,
          text=True,
          check=True,
      ).stdout.strip()

      fake_docker = fake_bin / "docker"
      fake_docker.write_text(
          "#!/usr/bin/env bash\n"
          'if [[ "${MOCK_MODE:-}" == "match_single" ]]; then\n'
          f'  printf \'{{"config":{{"Labels":{{"org.codemender.upstream-source-sha":"{expected_source_sha}"}}}}}}\\n\'\n'
          'elif [[ "${MOCK_MODE:-}" == "match_multi" ]]; then\n'
          f'  printf \'{{"linux/amd64":{{"config":{{"Labels":{{"org.codemender.upstream-source-sha":"{expected_source_sha}"}}}}}}}}\\n\'\n'
          'elif [[ "${MOCK_MODE:-}" == "mismatch" ]]; then\n'
          '  printf \'{"config":{"Labels":{"org.codemender.upstream-source-sha":"stale"}}}\\n\'\n'
          "else\n"
          "  exit 1\n"
          "fi\n",
          encoding="utf-8",
      )
      fake_docker.chmod(0o755)

      for mode, event_name, expected_build in (
          ("match_single", "schedule", "false"),
          ("match_multi", "schedule", "false"),
          ("mismatch", "schedule", "true"),
          ("missing", "schedule", "true"),
          ("match_single", "workflow_dispatch", "true"),
          ("match_single", "push", "true"),
      ):
        with self.subTest(mode=mode, event_name=event_name):
          gh_out = tmp_path / f"out_{mode}_{event_name}.txt"
          gh_out.write_text("", encoding="utf-8")
          res = subprocess.run(
              ["bash", "-c", script],
              env={
                  "PATH": f"{fake_bin}:/usr/bin:/bin",
                  "UPSTREAM_REPO": "GoogleCloudPlatform/ai-security",
                  "UPSTREAM_REF": "main",
                  "EVENT_NAME": event_name,
                  "TARGET_IMAGE": "ghcr.io/example-org/example-repo/codemender-runner:latest",
                  "MOCK_MODE": mode,
                  "GITHUB_OUTPUT": str(gh_out),
              },
              capture_output=True,
              text=True,
              check=False,
          )
          self.assertEqual(res.returncode, 0, msg=res.stderr)
          out_text = gh_out.read_text(encoding="utf-8")
          self.assertIn(f"commit_sha={upstream_sha}", out_text)
          self.assertIn(f"source_sha={expected_source_sha}", out_text)
          self.assertIn(f"should_build={expected_build}", out_text)

  def test_push_runner_image_never_collides_with_org_level_package(self):
    script = _extract_workflow_step_run_block(
        self._BUILD_WORKFLOW.read_text(encoding="utf-8"),
        "Push Runner Image",
    )
    with tempfile.TemporaryDirectory() as tmp:
      tmp_path = Path(tmp)
      fake_bin = tmp_path / "bin"
      fake_bin.mkdir()
      docker_log = tmp_path / "docker.log"
      fake_docker = fake_bin / "docker"
      fake_docker.write_text(
          "#!/usr/bin/env bash\n"
          f'printf "%s\\n" "$*" >> "{docker_log}"\n',
          encoding="utf-8",
      )
      fake_docker.chmod(0o755)

      upstream_sha = "b" * 40
      res = subprocess.run(
          ["bash", "-c", script],
          env={
              "PATH": f"{fake_bin}:/usr/bin:/bin",
              "TARGET_IMAGE": "ghcr.io/example-org/example-repo/custom-runner:v1",
              "TARGET_REPO": "ghcr.io/example-org/example-repo/custom-runner",
              "UPSTREAM_SHA": upstream_sha,
          },
          capture_output=True,
          text=True,
          check=False,
      )
      self.assertEqual(res.returncode, 0, msg=res.stderr)
      pushed = docker_log.read_text(encoding="utf-8")
      self.assertIn(
          "push ghcr.io/example-org/example-repo/custom-runner:v1", pushed
      )
      self.assertIn(
          f"push ghcr.io/example-org/example-repo/custom-runner:{upstream_sha}",
          pushed,
      )
      self.assertNotIn("ghcr.io/example-org/codemender-runner", pushed)


class TestActionModelInputs(unittest.TestCase):
  """Verifies both composite actions expose per-mode and global model inputs."""

  def test_both_actions_expose_model_inputs_and_env_vars(self):
    import yaml  # pylint: disable=g-import-not-at-top

    expected_inputs = ("model", "find_model", "fix_model", "verify_model")
    expected_env = {
        "CODEMENDER_MODEL": "${{ inputs.model }}",
        "CODEMENDER_FIND_MODEL": "${{ inputs.find_model }}",
        "CODEMENDER_FIX_MODEL": "${{ inputs.fix_model }}",
        "CODEMENDER_VERIFY_MODEL": "${{ inputs.verify_model }}",
    }
    for action_yml in (_CODEMENDER_YML, _CODEMENDER_LOCAL_YML):
      with self.subTest(action=str(action_yml)):
        data = yaml.safe_load(action_yml.read_text(encoding="utf-8"))
        inputs = data["inputs"]
        for name in expected_inputs:
          self.assertIn(name, inputs)
          self.assertFalse(inputs[name].get("required", False))
          self.assertEqual(inputs[name].get("default"), "")
        for step_name in ("Pre-flight check", "Run CodeMender"):
          step = next(
              s for s in data["runs"]["steps"] if s.get("name") == step_name
          )
          for env_key, env_val in expected_env.items():
            self.assertEqual(step["env"].get(env_key), env_val)

        # Verify action outputs and models.json artifact upload
        outputs = data.get("outputs", {})
        self.assertEqual(
            outputs.get("models_used", {}).get("value"),
            "${{ steps.run.outputs.models_used }}",
        )
        self.assertEqual(
            outputs.get("models_json", {}).get("value"),
            "${{ steps.run.outputs.models_json }}",
        )
        run_step = next(
            s for s in data["runs"]["steps"] if s.get("name") == "Run CodeMender"
        )
        self.assertEqual(run_step.get("id"), "run")
        upload_step = next(
            s
            for s in data["runs"]["steps"]
            if s.get("name") == "Upload CodeMender report artifacts"
        )
        self.assertIn("/models.json", upload_step["with"]["path"])


if __name__ == "__main__":
  unittest.main()

