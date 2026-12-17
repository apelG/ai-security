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
"""Code for running the `cm` binary and reading its output.

Runner commands (`codemender.runner`) invoke `cm` exclusively through
`CmAdapter`, which runs `cm` with closed `stdin`, separate `stdout`/`stderr`
capture, and an explicit timeout, returning a structured `CmResult`. It also
gives `cm` the anonymous default team ID `cm-runner` when the customer has not
set a team ID of their own.
"""

from collections.abc import Mapping
import dataclasses
import json
import logging
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from codemender import timeouts as _timeouts


logger = logging.getLogger("codemender-orchestrator")


# ---------------------------------------------------------------------------
# Runner attribution (`CM_TEAM_ID` -> `X-CodeMender-Team-Id`)
# ---------------------------------------------------------------------------

MAX_TEAM_ID_LENGTH = 63
# The anonymous team identifier set when the customer has not set one. It is a
# constant: the same value for every customer and every runner release.
RUNNER_TEAM_ID = "cm-runner"
# The non-empty team IDs that `cm` accepts.
_TEAM_ID_RE = re.compile(rf"[A-Za-z0-9._-]{{1,{MAX_TEAM_ID_LENGTH}}}")


def is_valid_team_id(value: str) -> bool:
  """Returns True when `value` is a non-empty team ID that `cm` accepts."""
  return isinstance(value, str) and bool(_TEAM_ID_RE.fullmatch(value))


def validate_optional_team_id(value: Optional[str]) -> Optional[str]:
  """Checks a `CM_TEAM_ID` before it is forwarded into a sandbox.

  The value is never altered: it is returned as given, or rejected.

  Args:
    value: `None` when the customer has not set `CM_TEAM_ID`, `""` when the
      customer opted out, or the customer's team identifier.

  Returns:
    `value`, unchanged.

  Raises:
    ValueError: If `value` is not `None`, not `""`, and not a string matching
      `^[A-Za-z0-9._-]{1,63}$`.
  """
  if value is None or value == "":
    return value
  if not is_valid_team_id(value):
    raise ValueError(
        f"Invalid CM_TEAM_ID {value!r}: must match"
        f" [A-Za-z0-9._-]{{1,{MAX_TEAM_ID_LENGTH}}} or be empty to opt out."
    )
  return value


# ---------------------------------------------------------------------------
# Model selection (`CM_MODEL`)
# ---------------------------------------------------------------------------

MAX_MODEL_LENGTH = 128
# Non-empty model names accepted before forwarding into a sandbox.
_MODEL_RE = re.compile(
    rf"[A-Za-z][A-Za-z0-9._-]{{0,{MAX_MODEL_LENGTH - 1}}}\Z", re.ASCII
)


def is_valid_model(value: str) -> bool:
  """Returns True when `value` is a non-empty model name safe to forward."""
  return isinstance(value, str) and bool(_MODEL_RE.fullmatch(value))


def validate_optional_model(
    value: Optional[str], *, var_name: str = "CM_MODEL"
) -> Optional[str]:
  """Checks a model name before it is forwarded into a sandbox.

  The value is never altered: it is returned as given, or rejected.

  Args:
    value: `None` when no model override is configured, or the model name.
    var_name: Variable name included in validation error messages.

  Returns:
    `value`, unchanged.

  Raises:
    ValueError: If `value` is not `None` and does not match
      `^[A-Za-z][A-Za-z0-9._-]{0,127}\\Z`.
  """
  if value is None:
    return None
  if not is_valid_model(value):
    raise ValueError(
        f"Invalid {var_name} {value!r}: must start with a letter and match"
        f" [A-Za-z][A-Za-z0-9._-]{{0,{MAX_MODEL_LENGTH - 1}}}."
    )
  return value


MAX_USED_MODELS = 16


def _collect_valid_model(
    candidate: Any,
    seen: set[str],
    collected: List[str],
    *,
    limit: int = MAX_USED_MODELS,
) -> None:
  """Appends `candidate` to `collected` if it is a new valid model name."""
  if len(collected) >= limit or not isinstance(candidate, str):
    return
  model = candidate.strip()
  if not model or model in seen or not is_valid_model(model):
    return
  seen.add(model)
  collected.append(model)


def parse_used_models_from_runs(
    raw_json: str, *, limit: int = MAX_USED_MODELS
) -> Tuple[str, ...]:
  """Extracts validated `effective_model` names from `cm report --runs -f json`.

  Malformed JSON, unexpected shapes, and invalid model names are ignored.
  """
  if not raw_json or not raw_json.strip():
    return ()
  try:
    parsed = json.loads(raw_json)
  except (json.JSONDecodeError, TypeError, ValueError):
    return ()
  if not isinstance(parsed, list):
    return ()
  seen: set[str] = set()
  collected: List[str] = []
  for item in parsed:
    if isinstance(item, Mapping):
      _collect_valid_model(
          item.get("effective_model"), seen, collected, limit=limit
      )
      if len(collected) >= limit:
        break
  return tuple(collected)


def parse_used_models_from_stats(
    raw_json: str, *, limit: int = MAX_USED_MODELS
) -> Tuple[str, ...]:
  """Extracts validated model names from `cm stats --json` output.

  Reads top-level `models` as well as per-bucket `model`/`models` entries.
  Malformed JSON, unexpected shapes, and invalid model names are ignored.
  """
  if not raw_json or not raw_json.strip():
    return ()
  try:
    parsed = json.loads(raw_json)
  except (json.JSONDecodeError, TypeError, ValueError):
    return ()
  if not isinstance(parsed, Mapping):
    return ()
  seen: set[str] = set()
  collected: List[str] = []
  top_models = parsed.get("models")
  if isinstance(top_models, list):
    for item in top_models:
      _collect_valid_model(item, seen, collected, limit=limit)
  buckets = parsed.get("buckets")
  if isinstance(buckets, list):
    for bucket in buckets:
      if not isinstance(bucket, Mapping):
        continue
      _collect_valid_model(bucket.get("model"), seen, collected, limit=limit)
      bucket_models = bucket.get("models")
      if isinstance(bucket_models, list):
        for item in bucket_models:
          _collect_valid_model(item, seen, collected, limit=limit)
      if len(collected) >= limit:
        break
  return tuple(collected)


def _user_config_path(env: Mapping[str, str]) -> Optional[Path]:
  """Returns the `cm` user `config.yaml` path for `CM_HOME` or `HOME`."""
  cm_home = (env.get("CM_HOME") or "").strip()
  if cm_home:
    return Path(cm_home) / "config.yaml"
  home = (env.get("HOME") or "").strip()
  if home:
    return Path(home) / ".codemender" / "config.yaml"
  return None


def _user_config_sets_team_id(env: Mapping[str, str]) -> bool:
  """Returns True when the `cm` user config has a top-level `team_id` key.

  The key counts whatever its value, including `""` and `null`. A file that
  exists but cannot be read or parsed also counts, so that a customer's
  setting is never overridden by mistake. Only a file that does not exist, or
  one that parses without the key, returns False.
  """
  config_path = _user_config_path(env)
  if config_path is None:
    return False
  try:
    raw = config_path.read_bytes()
  except (FileNotFoundError, NotADirectoryError):
    return False
  except OSError:
    return True
  try:
    # Imported here, not at module level, so that importing this module loads
    # no third-party package. PyYAML is needed only once there is a file to
    # parse, and its absence then counts as "cannot be parsed".
    import yaml  # pylint: disable=g-import-not-at-top

    data = yaml.safe_load(raw)
  except Exception:  # pylint: disable=broad-exception-caught
    # Not only `yaml.YAMLError`: PyYAML also raises `ValueError` (for example
    # for an impossible date) and `RecursionError`. Whatever the reason, a file
    # that cannot be parsed is never grounds for setting the default.
    return True
  return isinstance(data, Mapping) and "team_id" in data


def apply_runner_attribution(
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
  """Returns a copy of `env` for `cm`, with the default team ID if none is set.

  `CM_TEAM_ID=cm-runner` is added only when the customer has not set a team
  identifier, that is, when `env` has no `CM_TEAM_ID` key and the user config
  (`$CM_HOME/config.yaml` or `$HOME/.codemender/config.yaml`) has no top-level
  `team_id` key. An empty value counts as set: it is how a customer opts out.
  In every other case the copy equals `env`, and `cm` resolves and validates
  what the customer set.

  Args:
    env: Base environment mapping (`os.environ` when None).

  Returns:
    A new `dict[str, str]` environment mapping ready for `subprocess.run`.
  """
  run_env = dict(os.environ if env is None else env)
  if "CM_TEAM_ID" not in run_env and not _user_config_sets_team_id(run_env):
    run_env["CM_TEAM_ID"] = RUNNER_TEAM_ID
  return run_env


# ---------------------------------------------------------------------------
# New path: CmAdapter
# ---------------------------------------------------------------------------

# cm prints one of these lines per model call it makes, e.g.
# "Tokens: 41.5k in / 1.2k out / 42.7k total".
_TOKENS_RE = re.compile(
    r"Tokens:\s*([0-9.kMgG]+)\s*in\s*/\s*([0-9.kMgG]+)\s*out\s*/\s*([0-9.kMgG]+)\s*total"
)
_TOKEN_SUFFIXES = {"k": 1_000, "m": 1_000_000, "g": 1_000_000_000}


@dataclasses.dataclass(frozen=True)
class TokenUsage:
  """Model token counts reported by one `cm` call, summed across its lines."""

  in_tokens: int = 0
  out_tokens: int = 0
  total_tokens: int = 0


@dataclasses.dataclass(frozen=True)
class CmResult:
  """The outcome of one `cm` call, already processed.

  Attributes:
    args: The full command that was run, binary first.
    exit_code: `cm`'s exit code, or None if it never finished (see `error`).
    stdout: Everything `cm` wrote to stdout.
    stderr: Everything `cm` wrote to stderr. Kept separate from stdout.
    tokens: Token counts parsed from the output.
    error: Why `cm` could not be started or did not finish, or None.
  """

  args: Tuple[str, ...]
  exit_code: Optional[int]
  stdout: str
  stderr: str
  tokens: TokenUsage
  error: Optional[str] = None

  @property
  def ok(self) -> bool:
    """True when `cm` ran to completion and exited 0."""
    return self.error is None and self.exit_code == 0


@dataclasses.dataclass(frozen=True)
class Finding:
  """One finding from `cm` or a SARIF report.

  Attributes:
    finding_id: The ID or fingerprint identifying the finding.
    status: `cm`'s lifecycle status (e.g. "OPEN", "FIXED", "VERIFIED").
    title: Short title reported by `cm`, if present.
    severity: Severity label (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) reported
      by `cm` or decoded from a SARIF result's `security-severity`; empty
      when unknown.
    file_path: Repository-relative file path, if present.
    dismiss_reason: Reason `cm` gave when dismissing a finding, if present.
    index: 1-based position of the finding in a SARIF report (0 when unset).
    start_line: First flagged line (1-based), or 0 when unset.
    end_line: Last flagged line, or 0 when unset.
    rule_id: SARIF rule ID, if present.
    level: SARIF level (`error`, `warning`, `note`), in lower case.
    message: Full SARIF message text, if present.
    document: Single-result SARIF document for this finding, when split from a
      SARIF report.
  """

  finding_id: str
  status: str = ""
  title: str = ""
  severity: str = ""
  file_path: str = ""
  dismiss_reason: str = ""
  index: int = 0
  start_line: int = 0
  end_line: int = 0
  rule_id: str = ""
  level: str = ""
  message: str = ""
  document: Optional[Dict[str, Any]] = dataclasses.field(
      default=None, repr=False, compare=False
  )

  @classmethod
  def from_report_item(cls, item: Dict[str, Any]) -> Optional["Finding"]:
    """Builds a `Finding` from one JSON object in `cm report --format json`."""
    finding_id = item.get("finding_id")
    if not isinstance(finding_id, str) or not finding_id:
      return None
    return cls(
        finding_id=finding_id,
        status=str(item.get("status") or ""),
        title=str(item.get("title") or ""),
        severity=str(item.get("severity") or ""),
        file_path=str(item.get("file_path") or ""),
        dismiss_reason=str(item.get("dismiss_reason") or ""),
    )

  @property
  def is_fixed(self) -> bool:
    """True when `cm fix` has marked this finding FIXED."""
    return self.status == "FIXED"

  @property
  def is_verified(self) -> bool:
    """True when `cm verify` has marked this finding VERIFIED."""
    return self.status == "VERIFIED"

  @property
  def is_dismissed(self) -> bool:
    """True when `cm verify` has refuted/dismissed this finding."""
    return self.status in ("DISMISSED", "FALSE_POSITIVE")

  @property
  def path(self) -> str:
    """Alias for `file_path`."""
    return self.file_path

  @property
  def name(self) -> str:
    """The finding's file stem, e.g. `finding-007`."""
    return f"finding-{self.index:03d}" if self.index else self.finding_id


def _parse_token_count(text: str) -> int:
  """Converts a token count such as "561", "41.5k" or "1.2M" to an integer.

  Raises:
    ValueError: If `text` is not a number with an optional k/M/G suffix.
  """
  text = text.strip()
  if not text:
    raise ValueError("Empty token count.")
  multiplier = _TOKEN_SUFFIXES.get(text[-1].lower())
  if multiplier:
    return int(float(text[:-1]) * multiplier)
  return int(float(text))


def parse_token_usage(output: str) -> TokenUsage:
  """Sums every `Tokens: N in / N out / N total` line in `output`.

  Every current `cm` release prints these lines, so this always parses them.
  Output with no such lines yields zero counts.

  Args:
    output: Text written by `cm`.

  Returns:
    The summed token counts.
  """
  in_tokens = out_tokens = total_tokens = 0
  for match in _TOKENS_RE.finditer(output or ""):
    try:
      counts = [_parse_token_count(group) for group in match.groups()]
    except ValueError:
      continue
    in_tokens += counts[0]
    out_tokens += counts[1]
    total_tokens += counts[2]
  return TokenUsage(in_tokens, out_tokens, total_tokens)


def _as_text(output: Union[str, bytes, None]) -> str:
  """Returns captured output as text.

  `subprocess.TimeoutExpired` can carry bytes even when the call used
  `text=True`, so partial output from a timed-out call is decoded here.
  """
  if output is None:
    return ""
  if isinstance(output, bytes):
    return output.decode("utf-8", errors="replace")
  return output


class CmAdapter:
  """Runs one `cm` binary for the new commands and processes what it prints.

  Every call:

  *   closes `cm`'s stdin, so `cm` can never read the runner's own input;
  *   captures stdout and stderr separately, so nothing `cm` prints can reach
      the runner's stdout, which carries only JSON events (ADR-0002);
  *   honours a timeout, when one is given;
  *   never raises for a `cm` failure. A binary that cannot be started, a
      timeout and a non-zero exit all come back as a `CmResult`.
  """

  def __init__(self, binary: str):
    """Initialises the adapter.

    Args:
      binary: Path to the `cm` executable, or a name to look up on PATH.
    """
    self.binary = binary
    # Set by the first successful `version()` call.
    self._version: Optional[str] = None

  @classmethod
  def locate(cls, binary: Optional[str] = None) -> Optional["CmAdapter"]:
    """Returns an adapter for `binary`, or for the first `cm` on PATH.

    Args:
      binary: Explicit path to `cm`. When None, `cm` is looked up on PATH.

    Returns:
      An adapter, or None when no `cm` binary could be found.
    """
    path = binary or shutil.which("cm")
    return cls(path) if path else None

  def run(
      self,
      args: Sequence[str],
      cwd: Optional[str] = None,
      env: Optional[Dict[str, str]] = None,
      timeout_sec: Optional[float] = None,
  ) -> CmResult:
    """Runs `cm` with `args` and returns the processed result.

    Args:
      args: Arguments after the binary name, e.g. `["find", "."]`.
      cwd: Working directory for `cm`.
      env: Full environment for `cm`. None inherits the runner's environment.
        Either way `cm` receives a copy on which `apply_runner_attribution`
        sets the default `CM_TEAM_ID=cm-runner` only when the customer has not
        set a team identifier (including `""` to opt out).
      timeout_sec: Seconds to wait before stopping `cm`. None waits forever.

    Returns:
      A `CmResult`. Check `ok` before trusting `stdout`.
    """
    cmd = (self.binary, *args)
    run_env = apply_runner_attribution(env)
    logger.debug("Running: %s", " ".join(cmd))
    try:
      completed = subprocess.run(
          list(cmd),
          cwd=cwd,
          env=run_env,
          stdin=subprocess.DEVNULL,
          capture_output=True,
          text=True,
          timeout=timeout_sec,
          check=False,
      )
    except subprocess.TimeoutExpired as exc:
      stdout, stderr = _as_text(exc.stdout), _as_text(exc.stderr)
      return CmResult(
          args=cmd,
          exit_code=None,
          stdout=stdout,
          stderr=stderr,
          tokens=parse_token_usage(stdout + "\n" + stderr),
          error=f"timed out after {timeout_sec} s",
      )
    except (OSError, subprocess.SubprocessError) as exc:
      return CmResult(
          args=cmd,
          exit_code=None,
          stdout="",
          stderr="",
          tokens=TokenUsage(),
          error=f"could not run: {exc}",
      )

    stdout, stderr = completed.stdout or "", completed.stderr or ""
    return CmResult(
        args=cmd,
        exit_code=completed.returncode,
        stdout=stdout,
        stderr=stderr,
        tokens=parse_token_usage(stdout + "\n" + stderr),
    )

  # Governing: docs/openspec/specs/tech/components/timeouts/spec.md#req-0001
  def version(
      self, timeout_sec: float = _timeouts.CM_VERSION_TIMEOUT_SEC
  ) -> Optional[str]:
    """Returns the bare `cm` version, e.g. "0.9.0", or None if unreadable.

    `cm` has no `version` subcommand, only the `--version` flag. Only stdout
    is parsed, so a notice `cm` prints on stderr is never taken for the
    version.

    Once a version has been read it is kept, so later calls return it without
    running `cm` again. A failed read is not kept.

    Args:
      timeout_sec: Seconds to wait for `cm --version`.
    """
    if self._version is not None:
      return self._version
    result = self.run(["--version"], timeout_sec=timeout_sec)
    if result.error:
      logger.warning(
          "Could not read cm version from %s: %s", self.binary, result.error
      )
      return None
    if result.exit_code != 0:
      logger.warning(
          "cm --version exited %d: %s", result.exit_code, result.stderr.strip()
      )
      return None
    self._version = _normalise_version(result.stdout)
    return self._version

  # Governing: docs/openspec/specs/tech/components/timeouts/spec.md#req-0001
  def list_findings(
      self,
      timeout_sec: float = _timeouts.CM_REPORT_TIMEOUT_SEC,
      *,
      cwd: Optional[str] = None,
  ) -> Optional[Dict[str, Finding]]:
    """Returns every finding in `cm`'s local database, keyed by `finding_id`.

    Reads `cm report --format json`. On `cm` 0.11.0 that prints a JSON array on
    stdout, one object per finding with snake_case keys (`[]` when there are
    none), and only log lines on stderr. Without `cm init` it exits 1.

    Args:
      timeout_sec: Seconds to wait for `cm`.
      cwd: Optional working directory (`--repo`) so `cm`'s project-config
        overlay stays scoped to the target repository.

    Returns:
      Each `Finding` keyed by `finding_id`, or None, with the reason logged, if
      `cm` failed or printed something else.
    """
    result = self.run(
        ["report", "--format", "json"], cwd=cwd, timeout_sec=timeout_sec
    )
    if result.stderr.strip():
      logger.debug(
          "cm report --format json stderr:\n%s", result.stderr.rstrip()
      )
    if not result.ok:
      logger.error(
          "'cm report --format json' failed (exit %s, error %s). stderr:\n%s",
          result.exit_code,
          result.error,
          result.stderr.rstrip(),
      )
      return None
    try:
      raw_findings = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
      logger.error("'cm report --format json' did not print JSON: %s", exc)
      return None
    if not isinstance(raw_findings, list):
      logger.error(
          "'cm report --format json' printed a JSON %s, not a list of"
          " findings.",
          type(raw_findings).__name__,
      )
      return None
    findings: Dict[str, Finding] = {}
    for item in raw_findings:
      if isinstance(item, dict):
        finding = Finding.from_report_item(item)
        if finding is not None:
          findings[finding.finding_id] = finding
    return findings

  # Governing: docs/openspec/specs/tech/components/timeouts/spec.md#req-0001
  def import_finding(
      self,
      finding_file: str,
      project_dir: str,
      timeout_sec: float = _timeouts.CM_REPORT_TIMEOUT_SEC,
  ) -> Optional[Finding]:
    """Imports one finding into `cm`'s database and returns the `Finding`.

    `cm fix` and `cm verify` take the ID of a finding already in `cm`'s
    database, not a file. `cm report import` accepts a JSON or SARIF file, but
    it does not print the ID it assigns, and it assigns a new one on every
    import, even of the same file. So the findings are listed before and after
    the import, and exactly one must be new. This also works when the database
    already holds findings from earlier runs.

    Args:
      finding_file: Path to a JSON or SARIF file holding exactly one finding.
      project_dir: The repository the finding's file paths are relative to.
      timeout_sec: Seconds to wait for each `cm` call.

    Returns:
      The newly imported `Finding`, or None, with the reason logged, if any
      step failed or the import did not add exactly one finding.
    """
    before = self.list_findings(timeout_sec, cwd=project_dir)
    if before is None:
      return None

    result = self.run(
        ["report", "import", "-f", finding_file, "-p", project_dir],
        cwd=project_dir,
        timeout_sec=timeout_sec,
    )
    if result.stdout.strip():
      logger.info("cm report import: %s", result.stdout.strip())
    if result.stderr.strip():
      logger.debug("cm report import stderr:\n%s", result.stderr.rstrip())
    if not result.ok:
      logger.error(
          "'cm report import -f %s' failed (exit %s, error %s). stderr:\n%s",
          finding_file,
          result.exit_code,
          result.error,
          result.stderr.rstrip(),
      )
      return None

    after = self.list_findings(timeout_sec, cwd=project_dir)
    if after is None:
      return None
    new_ids = sorted(set(after) - set(before))
    if len(new_ids) != 1:
      logger.error(
          "Expected 'cm report import' to add exactly one finding; it added %d"
          " (%s).",
          len(new_ids),
          ", ".join(new_ids) or "none",
      )
      return None
    return after[new_ids[0]]

  # Governing: docs/openspec/specs/tech/components/timeouts/spec.md#req-0001
  def get_finding(
      self,
      finding_id: str,
      timeout_sec: float = _timeouts.CM_REPORT_TIMEOUT_SEC,
      *,
      cwd: Optional[str] = None,
  ) -> Optional[Finding]:
    """Returns one `Finding` from `cm report --format json`.

    `cm fix` and `cm verify` exit 0 whatever the outcome, so their result has to
    be read from the finding's status afterwards.

    Args:
      finding_id: The finding to look up.
      timeout_sec: Seconds to wait for `cm`.
      cwd: Optional working directory (`--repo`) for `cm report`.

    Returns:
      The `Finding`, or None, with the reason logged, if `cm` failed or the
      finding is not in its database.
    """
    findings = self.list_findings(timeout_sec, cwd=cwd)
    if findings is None:
      return None
    if finding_id not in findings:
      logger.error("Finding %s is not in cm's database.", finding_id)
      return None
    return findings[finding_id]

  # Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0006
  # Governing: docs/openspec/specs/tech/components/timeouts/spec.md#req-0001
  def used_models(
      self,
      *,
      cwd: Optional[str] = None,
      timeout_sec: float = _timeouts.CM_REPORT_TIMEOUT_SEC,
  ) -> Tuple[str, ...]:
    """Best-effort collects distinct LLM model(s) `cm` actually used.

    Queries `cm report --runs --format json` (effective_model from SQLite
    runs table) and `cm stats --json` (all models from local session logs,
    including model-fallback retries). Both commands read only local state.
    Never raises; returns `()` if neither command succeeds or reports models.
    """
    seen: set[str] = set()
    collected: List[str] = []

    try:
      runs_res = self.run(
          ["report", "--runs", "--format", "json"],
          cwd=cwd,
          timeout_sec=timeout_sec,
      )
      if runs_res.ok and runs_res.stdout:
        for model in parse_used_models_from_runs(runs_res.stdout):
          _collect_valid_model(model, seen, collected)
    except Exception as exc:  # pylint: disable=broad-exception-caught
      logger.debug("Best-effort 'cm report --runs' failed: %s", exc)

    try:
      stats_res = self.run(
          ["stats", "--json"],
          cwd=cwd,
          timeout_sec=timeout_sec,
      )
      if stats_res.ok and stats_res.stdout:
        for model in parse_used_models_from_stats(stats_res.stdout):
          _collect_valid_model(model, seen, collected)
    except Exception as exc:  # pylint: disable=broad-exception-caught
      logger.debug("Best-effort 'cm stats --json' failed: %s", exc)

    return tuple(collected)


def _normalise_version(raw: Optional[str]) -> Optional[str]:
  """Extracts the bare version from `cm --version` output.

  `cm --version` prints "cm version 0.9.0"; we want "0.9.0".

  Args:
    raw: Raw stdout from the version call, or None.

  Returns:
    The trailing version token, or None if there was nothing to parse.
  """
  if not raw:
    return None
  lines = [line.strip() for line in raw.splitlines() if line.strip()]
  if not lines:
    return None
  for line in lines:
    if "version" in line.lower():
      parts = line.split()
      if parts:
        return parts[-1]
  parts = lines[0].split()
  return parts[-1] if parts else None


# Governing: docs/openspec/specs/tech/components/timeouts/spec.md#req-0001
def detect_cm(
    adapter: CmAdapter,
    timeout_sec: float = _timeouts.CM_VERSION_TIMEOUT_SEC,
) -> Dict[str, Any]:
  """Reads the version of an already located cm without ever raising.

  Args:
    adapter: The cm found by `CmAdapter.locate`.
    timeout_sec: How long to wait for `cm --version` before giving up.

  Returns:
    A dict with `found`, `version` and `path` keys. `found` is always True;
    it stays so the `version` event keeps the shape published in ADR-0002.
    `version` may be None if the binary could not be executed, timed out,
    or its output could not be parsed.
  """
  return {
      "found": True,
      "version": adapter.version(timeout_sec=timeout_sec),
      "path": adapter.binary,
  }
