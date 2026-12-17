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

# Governing: docs/openspec/specs/tech/components/find-diff/spec.md#req-0003
# Governing: docs/openspec/specs/tech/components/find-diff/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/fix/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/verify/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/verify/spec.md#req-0005
# Governing: docs/openspec/specs/tech/components/runner-attribution/spec.md#req-0001
# Governing: docs/openspec/specs/tech/components/runner-attribution/spec.md#req-0002
# Governing: docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md#req-0002
# Governing: docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md#req-0008
"""Unit tests for codemender.cm module."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

_PKG_DIR = Path(__file__).resolve().parents[1]
if str(_PKG_DIR) not in sys.path:
  sys.path.insert(0, str(_PKG_DIR))

from codemender.cm import (
    MAX_TEAM_ID_LENGTH,
    RUNNER_TEAM_ID,
    CmAdapter,
    CmResult,
    Finding,
    TokenUsage,
    _normalise_version,
    apply_runner_attribution,
    detect_cm,
    is_valid_team_id,
    parse_token_usage,
    validate_optional_team_id,
)


class TestCodeMenderCm(unittest.TestCase):

  @patch("codemender.cm.subprocess.run")
  def test_detect_cm_success(self, mock_run):
    """Verify detect_cm extracts bare version string and passes CM_TEAM_ID."""
    mock_run.return_value = MagicMock(
        returncode=0,
        stdout="cm version 0.9.0\n",
        stderr="",
    )
    with patch.dict(os.environ, {"PATH": "/usr/local/bin"}, clear=True):
      res = detect_cm(CmAdapter("/usr/local/bin/cm"))
    self.assertEqual(res, {
        "found": True,
        "version": "0.9.0",
        "path": "/usr/local/bin/cm",
    })
    mock_run.assert_called_once_with(
        ["/usr/local/bin/cm", "--version"],
        cwd=None,
        env={
            "PATH": "/usr/local/bin",
            "CM_TEAM_ID": "cm-runner",
        },
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

  @patch("codemender.cm.subprocess.run")
  def test_detect_cm_command_error(self, mock_run):
    """Verify detect_cm returns found=True, version=None when command fails."""
    mock_run.return_value = MagicMock(
        returncode=1,
        stdout="",
        stderr="error: unknown option",
    )
    res = detect_cm(CmAdapter("/usr/local/bin/cm"))
    self.assertEqual(res, {
        "found": True,
        "version": None,
        "path": "/usr/local/bin/cm",
    })

  @patch("codemender.cm.subprocess.run")
  def test_detect_cm_exception(self, mock_run):
    """Verify detect_cm catches OS errors gracefully."""
    mock_run.side_effect = OSError("Permission denied")
    res = detect_cm(CmAdapter("/usr/local/bin/cm"))
    self.assertEqual(res, {
        "found": True,
        "version": None,
        "path": "/usr/local/bin/cm",
    })

  @patch("codemender.cm.subprocess.run")
  def test_version_is_read_once_and_kept(self, mock_run):
    """A version read once is returned again without running cm."""
    mock_run.return_value = MagicMock(
        returncode=0, stdout="cm version 0.9.0\n", stderr=""
    )
    adapter = CmAdapter("/usr/local/bin/cm")

    self.assertEqual(adapter.version(), "0.9.0")
    self.assertEqual(adapter.version(), "0.9.0")
    mock_run.assert_called_once()

  @patch("codemender.cm.subprocess.run")
  def test_failed_version_read_is_not_kept(self, mock_run):
    """After a failed read, the next call runs cm again."""
    mock_run.side_effect = [
        MagicMock(returncode=1, stdout="", stderr="boom"),
        MagicMock(returncode=0, stdout="cm version 0.9.0\n", stderr=""),
    ]
    adapter = CmAdapter("/usr/local/bin/cm")

    self.assertIsNone(adapter.version())
    self.assertEqual(adapter.version(), "0.9.0")
    self.assertEqual(mock_run.call_count, 2)


class TestVersionParsing(unittest.TestCase):
  """Parsing the version string out of `cm --version` output."""

  def test_strips_the_cm_version_prefix(self):
    self.assertEqual(_normalise_version("cm version 0.9.0"), "0.9.0")

  def test_tolerates_surrounding_whitespace(self):
    self.assertEqual(_normalise_version("  cm version 0.9.0 \n"), "0.9.0")

  def test_bare_version_passes_through(self):
    self.assertEqual(_normalise_version("0.9.0"), "0.9.0")

  def test_multiline_version_output(self):
    self.assertEqual(
        _normalise_version("cm version 0.9.0\nbuilt by Jim Meyering\n"),
        "0.9.0",
    )

  def test_empty_and_none_yield_none(self):
    self.assertIsNone(_normalise_version(""))
    self.assertIsNone(_normalise_version("   "))
    self.assertIsNone(_normalise_version(None))


class TestDetectCmWithStubBinary(unittest.TestCase):
  """detect_cm against real stub executables rather than mocks.

  A mock cannot notice a lost timeout or a change in which stream is parsed;
  a real child process can.
  """

  def _write_stub(self, body):
    """Writes an executable stub named `cm` and returns its path."""
    directory = tempfile.mkdtemp(prefix="cm_stub_")
    self.addCleanup(shutil.rmtree, directory, True)
    path = os.path.join(directory, "cm")
    with open(path, "w", encoding="utf-8") as handle:
      handle.write(body)
    os.chmod(path, 0o755)
    return path

  def test_detect_cm_gives_up_on_hung_binary(self):
    """Verify a cm that never answers is reported without a version, in time."""
    stub = self._write_stub("#!/bin/sh\nexec sleep 30\n")

    start = time.monotonic()
    with self.assertLogs("codemender-orchestrator", level="WARNING") as logs:
      res = detect_cm(CmAdapter(stub), timeout_sec=1)
    elapsed = time.monotonic() - start

    self.assertLess(elapsed, 10, "timeout_sec was not honoured")
    self.assertEqual(res, {"found": True, "version": None, "path": stub})
    self.assertIn("Could not read cm version", logs.output[0])

  def test_detect_cm_parses_stdout_only(self):
    """Verify a notice cm prints on stderr is not mistaken for the version."""
    stub = self._write_stub(
        "#!/bin/sh\n"
        'echo "notice: a newer version 1.1.0 is available" >&2\n'
        'echo "cm version 1.0.0"\n'
    )

    res = detect_cm(CmAdapter(stub))

    self.assertEqual(res["version"], "1.0.0")


class TestParseTokenUsage(unittest.TestCase):
  """Token counts are always parsed; every current cm release prints them."""

  def test_sums_every_tokens_line_and_expands_suffixes(self):
    output = (
        "Tokens: 41.5k in / 1.2k out / 42.7k total\n"
        "some progress line\n"
        "Tokens: 561 in / 39 out / 600 total\n"
    )
    self.assertEqual(
        parse_token_usage(output), TokenUsage(42061, 1239, 43300)
    )

  def test_millions_and_billions(self):
    self.assertEqual(
        parse_token_usage("Tokens: 1.2M in / 1G out / 2.2G total"),
        TokenUsage(1_200_000, 1_000_000_000, 2_200_000_000),
    )

  def test_no_tokens_lines_yield_zero(self):
    self.assertEqual(parse_token_usage("nothing here"), TokenUsage())
    self.assertEqual(parse_token_usage(""), TokenUsage())

  def test_unparseable_line_is_skipped(self):
    output = (
        "Tokens: 1.2.3k in / 1 out / 1 total\n"
        "Tokens: 10 in / 20 out / 30 total\n"
    )
    self.assertEqual(parse_token_usage(output), TokenUsage(10, 20, 30))


class TestCmResult(unittest.TestCase):

  def test_ok_needs_exit_zero_and_no_error(self):
    def result(exit_code, error=None):
      return CmResult(("cm",), exit_code, "", "", TokenUsage(), error)

    self.assertTrue(result(0).ok)
    self.assertFalse(result(1).ok)
    self.assertFalse(result(None, "timed out after 1 s").ok)


class TestCmAdapter(unittest.TestCase):
  """CmAdapter against real stub executables rather than mocks."""

  def _write_stub(self, body):
    """Writes an executable stub named `cm` and returns its path."""
    directory = tempfile.mkdtemp(prefix="cm_stub_")
    self.addCleanup(shutil.rmtree, directory, True)
    path = os.path.join(directory, "cm")
    with open(path, "w", encoding="utf-8") as handle:
      handle.write(body)
    os.chmod(path, 0o755)
    return path

  def test_run_returns_processed_result(self):
    """Streams stay separate and token counts are parsed from the output."""
    stub = self._write_stub(
        "#!/bin/sh\n"
        'echo "args: $*"\n'
        'echo "Tokens: 2k in / 1k out / 3k total"\n'
        'echo "a warning" >&2\n'
    )

    result = CmAdapter(stub).run(["find", "."])

    self.assertTrue(result.ok)
    self.assertEqual(result.args, (stub, "find", "."))
    self.assertEqual(result.exit_code, 0)
    self.assertIn("args: find .", result.stdout)
    self.assertNotIn("a warning", result.stdout)
    self.assertEqual(result.stderr.strip(), "a warning")
    self.assertEqual(result.tokens, TokenUsage(2000, 1000, 3000))
    self.assertIsNone(result.error)

  def test_run_reports_non_zero_exit_without_raising(self):
    stub = self._write_stub("#!/bin/sh\necho boom >&2\nexit 3\n")

    result = CmAdapter(stub).run(["fix", "some-id"])

    self.assertFalse(result.ok)
    self.assertEqual(result.exit_code, 3)
    self.assertEqual(result.stderr.strip(), "boom")
    self.assertIsNone(result.error)

  def test_run_stops_a_hung_cm_and_keeps_partial_output(self):
    stub = self._write_stub('#!/bin/sh\necho "started"\nexec sleep 30\n')

    start = time.monotonic()
    result = CmAdapter(stub).run(["find", "."], timeout_sec=1)
    elapsed = time.monotonic() - start

    self.assertLess(elapsed, 10, "timeout_sec was not honoured")
    self.assertFalse(result.ok)
    self.assertIsNone(result.exit_code)
    self.assertIn("timed out", result.error)
    self.assertIsInstance(result.stdout, str)

  def test_run_reports_a_binary_that_cannot_start(self):
    result = CmAdapter("/nonexistent/cm").run(["--version"])

    self.assertFalse(result.ok)
    self.assertIsNone(result.exit_code)
    self.assertIn("could not run", result.error)

  def test_run_closes_stdin(self):
    """cm must never read the runner's own input.

    The adapter runs inside a child Python whose stdin holds a line, so a
    `cm` that inherited stdin would read it.
    """
    stub = self._write_stub(
        '#!/bin/sh\nif read line; then echo "read: $line"; fi\necho done\n'
    )
    probe = (
        "from codemender.cm import CmAdapter;"
        f"print(CmAdapter({stub!r}).run([], timeout_sec=10).stdout, end='')"
    )
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    result = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=str(_PKG_DIR),
        env=env,
        input="runner input\n",
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    self.assertEqual(result.returncode, 0, result.stderr)
    self.assertEqual(result.stdout.strip(), "done")

  @patch("codemender.cm.shutil.which")
  def test_locate_returns_none_when_cm_is_missing(self, mock_which):
    mock_which.return_value = None
    self.assertIsNone(CmAdapter.locate())

  def test_locate_prefers_the_explicit_path(self):
    self.assertEqual(CmAdapter.locate("/opt/cm").binary, "/opt/cm")

  def test_importing_the_adapter_does_not_load_utils(self):
    """Legacy helpers reach utils lazily, so new commands never load it."""
    probe = (
        "import sys;"
        "import codemender.cm;"
        "print(sorted(m for m in sys.modules"
        " if m.split('.')[0] in ('utils', 'requests')))"
    )
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    result = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=str(_PKG_DIR),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    self.assertEqual(result.returncode, 0, result.stderr)
    self.assertEqual(result.stdout.strip(), "[]")



class _ScriptedCm(CmAdapter):
  """Returns queued results in order and records the arguments of each call."""

  def __init__(self, *results):
    super().__init__("/fake/bin/cm")
    self.results = list(results)
    self.calls = []
    self.call_details = []

  def run(self, args, cwd=None, env=None, timeout_sec=None):
    self.calls.append(list(args))
    self.call_details.append(
        {"args": list(args), "cwd": cwd, "env": env, "timeout_sec": timeout_sec}
    )
    return self.results.pop(0)


def _result(stdout="", exit_code=0, stderr="", error=None):
  return CmResult(
      args=("/fake/bin/cm",),
      exit_code=exit_code,
      stdout=stdout,
      stderr=stderr,
      tokens=TokenUsage(),
      error=error,
  )


def _listing(*pairs):
  return _result(
      json.dumps([{"finding_id": fid, "status": status} for fid, status in pairs])
  )


class TestListFindings(unittest.TestCase):
  """`cm report --format json`, as `cm` 0.11.0 prints it."""

  def test_maps_ids_to_findings(self):
    adapter = _ScriptedCm(_listing(("a", "OPEN"), ("b", "FIXED")))
    self.assertEqual(
        adapter.list_findings(cwd="/repo"),
        {
            "a": Finding(finding_id="a", status="OPEN"),
            "b": Finding(finding_id="b", status="FIXED"),
        },
    )
    self.assertEqual(adapter.calls, [["report", "--format", "json"]])
    self.assertEqual(adapter.call_details[0]["cwd"], "/repo")

  def test_empty_database(self):
    adapter = _ScriptedCm(_result("[]\n"))
    self.assertEqual(adapter.list_findings(), {})
    self.assertIsNone(adapter.call_details[0]["cwd"])

  def test_failures_return_none(self):
    cases = {
        "not initialised": _result(exit_code=1, stderr="Error: not initialized"),
        "timed out": _result(exit_code=None, error="timed out after 60.0 s"),
        "not json": _result("No findings."),
        "not a list": _result('{"findings": []}'),
    }
    for label, result in cases.items():
      with self.subTest(case=label), self.assertLogs(
          "codemender-orchestrator", level="ERROR"
      ):
        self.assertIsNone(_ScriptedCm(result).list_findings())


class TestImportFinding(unittest.TestCase):
  """The before/after comparison that finds the ID `cm report import` assigned."""

  def test_returns_the_one_new_finding_among_old_ones(self):
    adapter = _ScriptedCm(
        _listing(("old", "FIXED")),
        _result("Successfully imported 1 findings.\n"),
        _listing(("old", "FIXED"), ("new", "OPEN")),
    )
    self.assertEqual(
        adapter.import_finding("/tmp/f.sarif", "/repo"),
        Finding(finding_id="new", status="OPEN"),
    )
    self.assertEqual(
        adapter.calls[1],
        ["report", "import", "-f", "/tmp/f.sarif", "-p", "/repo"],
    )
    self.assertEqual(
        [d["cwd"] for d in adapter.call_details],
        ["/repo", "/repo", "/repo"],
    )

  def test_zero_or_two_new_ids_is_a_failure(self):
    afters = (
        [("old", "OPEN")],
        [("old", "OPEN"), ("n1", "OPEN"), ("n2", "OPEN")],
    )
    for after in afters:
      with self.subTest(after=after), self.assertLogs(
          "codemender-orchestrator", level="ERROR"
      ):
        adapter = _ScriptedCm(
            _listing(("old", "OPEN")), _result("ok"), _listing(*after)
        )
        self.assertIsNone(adapter.import_finding("f.sarif", "/repo"))

  def test_failed_import_stops_before_listing_again(self):
    adapter = _ScriptedCm(
        _listing(), _result(exit_code=1, stderr="Error: no valid findings")
    )
    with self.assertLogs("codemender-orchestrator", level="ERROR") as logs:
      self.assertIsNone(adapter.import_finding("f.sarif", "/repo"))
    self.assertEqual(len(adapter.calls), 2)
    self.assertIn("no valid findings", "\n".join(logs.output))


class TestGetFinding(unittest.TestCase):
  """Reading one finding after `cm fix` or `cm verify`."""

  def test_reads_one_finding(self):
    adapter = _ScriptedCm(_listing(("a", "OPEN"), ("b", "FIXED")))
    finding = adapter.get_finding("b")
    self.assertEqual(finding, Finding(finding_id="b", status="FIXED"))
    self.assertTrue(finding.is_fixed)
    self.assertFalse(finding.is_verified)
    self.assertFalse(Finding(finding_id="a", status="OPEN").is_fixed)

  def test_reads_verified_and_dismissed_findings(self):
    raw = _result(
        json.dumps([
            {"finding_id": "v1", "status": "VERIFIED"},
            {
                "finding_id": "d1",
                "status": "DISMISSED",
                "dismiss_reason": "Sanitized upstream",
            },
        ])
    )
    adapter = _ScriptedCm(raw, raw)
    verified = adapter.get_finding("v1", cwd="/repo")
    self.assertTrue(verified.is_verified)
    self.assertFalse(verified.is_dismissed)
    self.assertFalse(verified.is_fixed)
    dismissed = adapter.get_finding("d1", cwd="/repo")
    self.assertFalse(dismissed.is_verified)
    self.assertTrue(dismissed.is_dismissed)
    self.assertEqual(dismissed.dismiss_reason, "Sanitized upstream")
    self.assertEqual(
        [d["cwd"] for d in adapter.call_details],
        ["/repo", "/repo"],
    )

  def test_unknown_id(self):
    with self.assertLogs("codemender-orchestrator", level="ERROR"):
      self.assertIsNone(_ScriptedCm(_listing()).get_finding("zz"))


class TestRunnerAttribution(unittest.TestCase):
  """Runner Attribution: default `CM_TEAM_ID`, customer override, opt-out."""

  def _write_stub(self, body: str) -> str:
    directory = tempfile.mkdtemp(prefix="cm_attr_stub_")
    self.addCleanup(shutil.rmtree, directory, True)
    path = os.path.join(directory, "cm")
    with open(path, "w", encoding="utf-8") as handle:
      handle.write(body)
    os.chmod(path, 0o755)
    return path

  def _home_with_config(self, body: str) -> str:
    """Returns a HOME directory whose `.codemender/config.yaml` holds `body`."""
    home = tempfile.mkdtemp(prefix="cm_home_")
    self.addCleanup(shutil.rmtree, home, True)
    cm_dir = os.path.join(home, ".codemender")
    os.makedirs(cm_dir)
    with open(
        os.path.join(cm_dir, "config.yaml"), "w", encoding="utf-8"
    ) as handle:
      handle.write(body)
    return home

  def test_default_is_the_constant_anonymous_identifier(self):
    self.assertEqual(RUNNER_TEAM_ID, "cm-runner")
    self.assertTrue(is_valid_team_id(RUNNER_TEAM_ID))
    self.assertEqual(apply_runner_attribution({})["CM_TEAM_ID"], "cm-runner")

  def test_customer_cm_team_id_reaches_cm_unchanged(self):
    # A set variable is never replaced or rewritten, whatever its value: an
    # empty value opts out, and `cm` itself validates the rest.
    for value in ("acme-security", "cm-runner-ops", "", "   ", "bad space!"):
      with self.subTest(value=value):
        env = {"CM_TEAM_ID": value, "PATH": "/usr/bin"}
        self.assertEqual(apply_runner_attribution(env), env)

  def test_user_config_team_id_key_leaves_the_environment_untouched(self):
    for body in (
        'team_id: "customer-supplied"  # inline comment\n',
        'team_id: ""\n',
        "team_id:\n",
        "team_id: null\n",
        "{team_id: flow-style}\n",
        '# header comment\n{"team_id": ""}\n',
        '\ufeffteam_id: "after-a-byte-order-mark"\n',
    ):
      with self.subTest(body=body):
        env = {"HOME": self._home_with_config(body)}
        self.assertEqual(apply_runner_attribution(env), env)

  def test_user_config_without_a_top_level_team_id_key_gets_the_default(self):
    for body in (
        "",
        # The stock config that `cm init` writes has the key commented out.
        '# team_id: "acme-security"\nscan: {}\n',
        'other:\n  team_id: "nested"\nteam_id_other: "prefix"\n',
    ):
      with self.subTest(body=body):
        env = {"HOME": self._home_with_config(body)}
        self.assertEqual(
            apply_runner_attribution(env)["CM_TEAM_ID"], "cm-runner"
        )

  def test_missing_user_config_gets_the_default(self):
    home = tempfile.mkdtemp(prefix="cm_home_")
    self.addCleanup(shutil.rmtree, home, True)
    # `CM_HOME` pointing at a plain file: no `config.yaml` can exist below it.
    plain_file = os.path.join(home, "plain-file")
    with open(plain_file, "w", encoding="utf-8"):
      pass
    for env in ({"HOME": home}, {"CM_HOME": plain_file}):
      with self.subTest(env=env):
        self.assertEqual(
            apply_runner_attribution(env)["CM_TEAM_ID"], "cm-runner"
        )

  def test_unreadable_or_unparseable_user_config_is_never_overridden(self):
    for body in (
        "team_id: [unclosed\n",
        # PyYAML raises `ValueError`, not `yaml.YAMLError`, for this one.
        "created: 2026-13-45\n",
        "first: 1\n---\nsecond: 2\n",
    ):
      with self.subTest(body=body):
        env = {"HOME": self._home_with_config(body)}
        self.assertEqual(apply_runner_attribution(env), env)

    # The config path exists but cannot be read as a file.
    home = tempfile.mkdtemp(prefix="cm_home_")
    self.addCleanup(shutil.rmtree, home, True)
    os.makedirs(os.path.join(home, ".codemender", "config.yaml"))
    env = {"HOME": home}
    self.assertEqual(apply_runner_attribution(env), env)

  def test_cm_home_config_is_used_instead_of_the_home_config(self):
    home = self._home_with_config("scan: {}\n")
    cm_home = tempfile.mkdtemp(prefix="cm_custom_home_")
    self.addCleanup(shutil.rmtree, cm_home, True)
    with open(
        os.path.join(cm_home, "config.yaml"), "w", encoding="utf-8"
    ) as handle:
      handle.write('team_id: "custom-home-team"\n')
    env = {"CM_HOME": cm_home, "HOME": home}
    self.assertEqual(apply_runner_attribution(env), env)

  def test_validate_optional_team_id_returns_the_value_unchanged_or_raises(
      self,
  ):
    for accepted in (None, "", "acme-security.1_2", "a" * MAX_TEAM_ID_LENGTH):
      with self.subTest(accepted=accepted):
        self.assertEqual(validate_optional_team_id(accepted), accepted)
    for rejected in (
        "   ",
        " acme-security ",
        "acme-security\n",
        "bad space",
        "team/slash",
        "semi;colon",
        "a" * (MAX_TEAM_ID_LENGTH + 1),
        123,
    ):
      with self.subTest(rejected=rejected), self.assertRaises(ValueError):
        validate_optional_team_id(rejected)

  def test_cm_adapter_run_applies_attribution_without_mutating_caller_env(self):
    stub = self._write_stub(
        '#!/bin/sh\n'
        'if [ "${CM_TEAM_ID+x}" = "x" ]; then printf "SET:%s" "$CM_TEAM_ID"; '
        'else printf "UNSET"; fi\n'
    )
    base_path = os.environ.get("PATH", "/usr/bin:/bin")

    # 1. Default when unset
    caller_default = {"PATH": base_path}
    res_default = CmAdapter(stub).run(["find", "."], env=caller_default)
    self.assertTrue(res_default.ok)
    self.assertEqual(res_default.stdout, "SET:cm-runner")
    self.assertNotIn("CM_TEAM_ID", caller_default)

    # 2. Verbatim customer override
    caller_override = {"PATH": base_path, "CM_TEAM_ID": "acme-team"}
    res_override = CmAdapter(stub).run(["find", "."], env=caller_override)
    self.assertTrue(res_override.ok)
    self.assertEqual(res_override.stdout, "SET:acme-team")
    self.assertEqual(caller_override["CM_TEAM_ID"], "acme-team")

    # 3. Explicit empty-string opt-out
    caller_opt_out = {"PATH": base_path, "CM_TEAM_ID": ""}
    res_opt_out = CmAdapter(stub).run(["find", "."], env=caller_opt_out)
    self.assertTrue(res_opt_out.ok)
    self.assertEqual(res_opt_out.stdout, "SET:")
    self.assertEqual(caller_opt_out["CM_TEAM_ID"], "")

    # 4. `team_id` in the user config leaves CM_TEAM_ID unset for cm to resolve
    home = self._home_with_config('team_id: "user-team"\n')
    res_user_cfg = CmAdapter(stub).run(
        ["find", "."], env={"PATH": base_path, "HOME": home}
    )
    self.assertTrue(res_user_cfg.ok)
    self.assertEqual(res_user_cfg.stdout, "UNSET")


class TestModelValidation(unittest.TestCase):
  """Tests fail-closed `CM_MODEL` validation helpers."""

  def test_validate_optional_model_accepts_none_and_valid_names(self):
    from codemender.cm import (
        MAX_MODEL_LENGTH,
        is_valid_model,
        validate_optional_model,
    )

    self.assertIsNone(validate_optional_model(None))
    valid_names = (
        "a",
        "gemini-3.8-flash",
        "gemini-4-neon",
        "gemini-4-carbon-cyber-permissive",
        "gemini_4.0-preview",
        "a" * MAX_MODEL_LENGTH,
    )
    for name in valid_names:
      with self.subTest(name=name):
        self.assertTrue(is_valid_model(name))
        self.assertEqual(validate_optional_model(name), name)

  def test_validate_optional_model_rejects_invalid_values(self):
    from codemender.cm import (
        MAX_MODEL_LENGTH,
        is_valid_model,
        validate_optional_model,
    )

    invalid_names = (
        "",
        "   ",
        123,
        "4-gemini",
        "-gemini-4-neon",
        ".gemini-4-neon",
        "gemini 4 neon",
        "gemini-4-neon\n",
        "gemini-4-neon\x00",
        "publishers/google/models/gemini-4-neon",
        "gemini:latest",
        "gemini;rm -rf /",
        "a" * (MAX_MODEL_LENGTH + 1),
    )
    for bad in invalid_names:
      with self.subTest(bad=bad):
        self.assertFalse(is_valid_model(bad))
        with self.assertRaisesRegex(ValueError, "CM_FIND_MODEL"):
          validate_optional_model(bad, var_name="CM_FIND_MODEL")


class TestModelUsageParsing(unittest.TestCase):
  """Tests best-effort model usage extraction from `cm` CLI JSON outputs."""

  def test_parse_used_models_from_runs_extracts_and_validates(self):
    from codemender.cm import parse_used_models_from_runs

    raw = json.dumps([
        {"run_id": "1", "effective_model": "gemini-4-neon"},
        {"run_id": "2", "effective_model": "gemini-3.8-flash"},
        {"run_id": "3", "effective_model": "gemini-4-neon"},
        {"run_id": "4", "effective_model": "::error::injected\n"},
        {"run_id": "5", "effective_model": ""},
        {"run_id": "6"},
        "not-a-dict",
    ])
    self.assertEqual(
        parse_used_models_from_runs(raw),
        ("gemini-4-neon", "gemini-3.8-flash"),
    )
    self.assertEqual(parse_used_models_from_runs("not json"), ())
    self.assertEqual(parse_used_models_from_runs("{}"), ())
    self.assertEqual(parse_used_models_from_runs(""), ())

  def test_parse_used_models_from_stats_extracts_top_and_bucket_models(self):
    from codemender.cm import parse_used_models_from_stats

    raw = json.dumps({
        "models": ["gemini-4-argon", "bad model!", "gemini-3.8-flash"],
        "buckets": [
            {"label": "fix", "model": "gemini-4-neon"},
            {"label": "verify", "models": ["gemini-3.8-flash", "-invalid"]},
        ],
    })
    self.assertEqual(
        parse_used_models_from_stats(raw),
        ("gemini-4-argon", "gemini-3.8-flash", "gemini-4-neon"),
    )
    self.assertEqual(parse_used_models_from_stats("[]"), ())
    self.assertEqual(parse_used_models_from_stats("not json"), ())

  def test_cm_adapter_used_models_merges_and_is_best_effort(self):
    from unittest import mock
    from codemender.cm import CmResult, TokenUsage

    adapter = CmAdapter("/fake/cm")
    runs_out = json.dumps([{"effective_model": "gemini-4-neon"}])
    stats_out = json.dumps(
        {"models": ["gemini-4-neon", "gemini-3.8-flash"]}
    )
    with mock.patch.object(
        adapter,
        "run",
        side_effect=[
            CmResult(("cm",), 0, runs_out, "", TokenUsage()),
            CmResult(("cm",), 0, stats_out, "", TokenUsage()),
        ],
    ):
      self.assertEqual(
          adapter.used_models(cwd="/tmp"),
          ("gemini-4-neon", "gemini-3.8-flash"),
      )

    # Best-effort: exceptions or non-zero exits never raise
    with mock.patch.object(
        adapter,
        "run",
        side_effect=[
            RuntimeError("boom"),
            CmResult(("cm",), 1, "", "unknown command", TokenUsage()),
        ],
    ):
      self.assertEqual(adapter.used_models(cwd="/tmp"), ())


if __name__ == "__main__":
  unittest.main()
