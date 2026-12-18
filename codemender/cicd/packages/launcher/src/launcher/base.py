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
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0002
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0003
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0005
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0006
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0007
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0010
# Governing: docs/adr/ADR-0002.md
# Governing: docs/adr/ADR-0008-repository-layout-and-package-structure.md
# Governing: docs/openspec/specs/tech/systems/codemender-runner/spec.md#req-0002
# Governing: docs/openspec/specs/tech/systems/codemender-runner/spec.md#req-0003
# Governing: docs/openspec/specs/tech/systems/distributed-execution-and-transit/spec.md#req-0002
# Governing: docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md#req-0001
# Governing: docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md#req-0002
# Governing: docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md#req-0003

"""Launcher interface, outcome data models, and parallel execution support."""

from __future__ import annotations

import abc
from collections.abc import Callable, Iterator, Mapping, Sequence
import concurrent.futures
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

import attrs
from codemender.cm import is_valid_model
from codemender.cm import validate_optional_model
from codemender.runner import exit_codes
from codemender.runner.commands.find_diff import MAX_DIFF_WORKERS
from codemender.runner.commands.find_diff import MAX_TIMEOUT_SEC
from codemender.runner.commands.find_diff import MIN_DIFF_WORKERS
from codemender.runner.commands.find_diff import MIN_TIMEOUT_SEC
from codemender.sarif import SarifDocument
from launcher import timeouts as _timeouts
from launcher import validators
from launcher.cache import (
    ArtifactCache,
    ArtifactCacheError,
    ArtifactNotFoundError,
    ExecutionReceipt,
    RunManifest,
    ScanMetadata,
    create_repo_archive_excluding_sensitive_files,
    create_repo_bundle,
)
from launcher.validators import ValidationError

logger = logging.getLogger("codemender-github-actions")

# cm-runner exit codes (ADR-0002). Frozen by the contract.
EXIT_OK = exit_codes.OK
EXIT_USAGE_ERROR = exit_codes.USAGE
EXIT_EXECUTION_FAILURE = exit_codes.FAILED

DEFAULT_MAX_PARALLEL = 4
# Governing: docs/openspec/specs/tech/components/timeouts/spec.md#req-0002
DEFAULT_FIND_TIMEOUT_SECONDS = _timeouts.FIND_DIFF_CONTAINER_TIMEOUT_SECONDS
DEFAULT_FIX_TIMEOUT_SECONDS = _timeouts.FIX_CONTAINER_TIMEOUT_SECONDS
DEFAULT_VERIFY_TIMEOUT_SECONDS = _timeouts.VERIFY_CONTAINER_TIMEOUT_SECONDS

_CODE_ARCHIVE_KEY = "shared/repo.bundle"
_COMMIT_SHA_KEY = "shared/commit.sha"
_SNAPSHOT_META_KEY = "shared/snapshot.meta"
_SCAN_META_KEY = "shared/scan-meta.json"
_MAX_ARTIFACT_BYTES = 10 * 1024 * 1024
_MAX_MODEL_USAGE_BYTES = 16 * 1024
_MAX_MODELS_PER_TASK = 16
_MODE_ORDER = ("find", "fix", "verify")
_MODE_BY_COMMAND = {
    "find-diff": "find",
    "find": "find",
    "fix": "fix",
    "verify": "verify",
}


class LauncherError(Exception):
  """cm-runner or worker task could not be started or timed out."""


@dataclass
class RunResult:
  """Outcome of one cm-runner command.

  Attributes:
    exit_code: cm-runner's exit code (0 ok, 2 usage error, 3 failure).
    stdout: cm-runner's stdout, byte for byte.
    events: Optional parsed NDJSON events from stdout.
  """

  exit_code: int
  stdout: bytes = field(default=b"", repr=False)
  events: list[dict[str, Any]] = field(default_factory=list)

  def __post_init__(self) -> None:
    if isinstance(self.stdout, list):
      if not self.events:
        self.events = self.stdout
      self.stdout = b""

  @property
  def ok(self) -> bool:
    return self.exit_code == EXIT_OK

  def find_event(self, event_type: str) -> dict[str, Any] | None:
    """Returns the first stdout event whose `event` field is `event_type`."""
    for event in self.events:
      if event.get("event") == event_type:
        return event
    return None


def _read_model_env(
    env: Mapping[str, str],
    keys: Sequence[str],
    errors: list[str],
) -> str | None:
  """Resolves the first non-empty model var in `keys`, validating all set keys."""
  selected: str | None = None
  for key in keys:
    raw = env.get(key)
    if raw is None:
      continue
    if not isinstance(raw, str):
      errors.append(f"Invalid {key}: must be a string.")
      continue
    if "\x00" in raw:
      errors.append(f"Invalid {key}: must not contain NUL bytes.")
      continue
    stripped = raw.strip()
    if not stripped:
      continue
    try:
      validate_optional_model(stripped, var_name=key)
    except ValueError as exc:
      errors.append(str(exc))
      continue
    if selected is None:
      selected = stripped
  return selected


@attrs.define(frozen=True)
class ModelConfig:
  """Per-mode and global fallback LLM model selection for Zone 1 -> Zone 2.

  Precedence per mode:
    1. Mode-specific component/action input (`CODEMENDER_INPUT_<MODE>_MODEL`
       or `CODEMENDER_<MODE>_MODEL`)
    2. Mode-specific operator env (`CM_<MODE>_MODEL`)
    3. Global component/action input (`CODEMENDER_INPUT_MODEL` or
       `CODEMENDER_MODEL`)
    4. Global operator env (`CM_MODEL`)
    5. `None` (omit `CM_MODEL` so container/Terraform or `cm` defaults apply)
  """

  default: str | None = None
  find: str | None = None
  fix: str | None = None
  verify: str | None = None

  def __attrs_post_init__(self) -> None:
    validate_optional_model(self.default, var_name="CM_MODEL")
    validate_optional_model(self.find, var_name="CM_FIND_MODEL")
    validate_optional_model(self.fix, var_name="CM_FIX_MODEL")
    validate_optional_model(self.verify, var_name="CM_VERIFY_MODEL")

  def for_command(self, command: str) -> str | None:
    """Returns the effective model for a `RunManifest.command`, or `None`."""
    if command in ("find-diff", "find"):
      return self.find if self.find is not None else self.default
    if command == "fix":
      return self.fix if self.fix is not None else self.default
    if command == "verify":
      return self.verify if self.verify is not None else self.default
    return self.default

  @classmethod
  def from_env(cls, env: Mapping[str, str]) -> ModelConfig:
    """Parses and validates `CODEMENDER_*MODEL` and `CM_*MODEL` variables."""
    errors: list[str] = []
    default = _read_model_env(
        env, ("CODEMENDER_INPUT_MODEL", "CODEMENDER_MODEL", "CM_MODEL"), errors
    )
    find = _read_model_env(
        env,
        ("CODEMENDER_INPUT_FIND_MODEL", "CODEMENDER_FIND_MODEL", "CM_FIND_MODEL"),
        errors,
    )
    fix = _read_model_env(
        env,
        ("CODEMENDER_INPUT_FIX_MODEL", "CODEMENDER_FIX_MODEL", "CM_FIX_MODEL"),
        errors,
    )
    verify = _read_model_env(
        env,
        (
            "CODEMENDER_INPUT_VERIFY_MODEL",
            "CODEMENDER_VERIFY_MODEL",
            "CM_VERIFY_MODEL",
        ),
        errors,
    )
    if errors:
      raise ValueError("; ".join(errors))
    return cls(default=default, find=find, fix=fix, verify=verify)


def parse_task_model_usage(raw_bytes: bytes) -> tuple[str, ...]:
  """Validates untrusted Zone 2 `models.json` bytes and returns model names.

  Enforces size bounds, strict JSON object shape, `is_valid_model()` filtering,
  deduplication, and cardinality limits. Never raises and never echoes raw
  untrusted strings.
  """
  if (
      not isinstance(raw_bytes, (bytes, bytearray))
      or not raw_bytes
      or len(raw_bytes) > _MAX_MODEL_USAGE_BYTES
  ):
    return ()
  try:
    parsed = json.loads(raw_bytes.decode("utf-8"))
  except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError):
    return ()
  if not isinstance(parsed, Mapping):
    return ()
  raw_models = parsed.get("models")
  if not isinstance(raw_models, list):
    return ()
  seen: set[str] = set()
  collected: list[str] = []
  for item in raw_models:
    if len(collected) >= _MAX_MODELS_PER_TASK:
      break
    if not isinstance(item, str):
      continue
    model = item.strip()
    if not model or model in seen or not is_valid_model(model):
      continue
    seen.add(model)
    collected.append(model)
  return tuple(collected)


@attrs.define(frozen=True)
class TaskModelUsage:
  """Validated requested vs. actual model usage for a single worker task."""

  task_id: str
  mode: str
  requested: str | None = None
  used: tuple[str, ...] = ()

  def to_dict(self) -> dict[str, Any]:
    return {
        "task_id": self.task_id,
        "requested": self.requested,
        "used": list(self.used),
    }


@attrs.define(frozen=True)
class ModeModelUsage:
  """Aggregated requested vs. actual model usage for one mode (`find`/`fix`/`verify`)."""

  requested: str | None = None
  used: tuple[str, ...] = ()
  matched: bool | None = None
  tasks: tuple[TaskModelUsage, ...] = ()

  def to_dict(self, *, include_tasks: bool = True) -> dict[str, Any]:
    data: dict[str, Any] = {
        "requested": self.requested,
        "used": list(self.used),
        "matched": self.matched,
    }
    if include_tasks:
      data["tasks"] = [t.to_dict() for t in self.tasks]
    return data


@attrs.define(frozen=True)
class ModelUsageReport:
  """Aggregated Zone 1 model usage report across all executed modes."""

  modes: dict[str, ModeModelUsage] = attrs.field(factory=dict, hash=False)
  models_used: tuple[str, ...] = ()

  @classmethod
  def from_tasks(cls, tasks: Sequence[TaskModelUsage]) -> ModelUsageReport:
    """Aggregates per-task model usage records into a deterministic report."""
    grouped: dict[str, list[TaskModelUsage]] = {}
    for task in tasks:
      grouped.setdefault(task.mode, []).append(task)

    ordered_modes = [m for m in _MODE_ORDER if m in grouped] + sorted(
        m for m in grouped if m not in _MODE_ORDER
    )

    modes: dict[str, ModeModelUsage] = {}
    all_used_seen: set[str] = set()
    all_used: list[str] = []

    for mode in ordered_modes:
      mode_tasks = tuple(grouped[mode])
      requested = next(
          (t.requested for t in mode_tasks if t.requested is not None), None
      )
      mode_used_seen: set[str] = set()
      mode_used: list[str] = []
      for t in mode_tasks:
        for m in t.used:
          if m not in mode_used_seen:
            mode_used_seen.add(m)
            mode_used.append(m)
          if m not in all_used_seen:
            all_used_seen.add(m)
            all_used.append(m)
      used_tuple = tuple(mode_used)
      if requested is None or not used_tuple:
        matched: bool | None = None
      else:
        matched = used_tuple == (requested,)
      modes[mode] = ModeModelUsage(
          requested=requested,
          used=used_tuple,
          matched=matched,
          tasks=mode_tasks,
      )

    return cls(modes=modes, models_used=tuple(all_used))

  @property
  def has_records(self) -> bool:
    return bool(self.modes)

  def to_dict(self) -> dict[str, Any]:
    """Full `models.json` artifact representation (includes per-task details)."""
    return {
        "schema_version": 1,
        "modes": {
            mode: usage.to_dict(include_tasks=True)
            for mode, usage in self.modes.items()
        },
        "models_used": list(self.models_used),
    }

  def to_compact_dict(self) -> dict[str, Any]:
    """Compact mode-level representation suitable for CI step/job outputs."""
    return {
        "schema_version": 1,
        "modes": {
            mode: usage.to_dict(include_tasks=False)
            for mode, usage in self.modes.items()
        },
        "models_used": list(self.models_used),
    }

  def format_log_summary(self) -> str:
    """Returns a concise single-line summary for CI run logs."""
    if not self.modes:
      return ""
    parts: list[str] = []
    for mode, usage in self.modes.items():
      used_str = ",".join(usage.used) if usage.used else "unreported"
      req_str = usage.requested if usage.requested is not None else "default"
      parts.append(f"{mode}={used_str} (requested: {req_str})")
    return "CodeMender LLM model usage: " + "; ".join(parts)

  def mismatch_warnings(self) -> list[str]:
    """Returns warning messages for modes where actual models differed from requested."""
    warnings: list[str] = []
    for mode, usage in self.modes.items():
      if usage.matched is False and usage.requested is not None and usage.used:
        used_str = ", ".join(usage.used)
        if usage.requested in usage.used:
          warnings.append(
              f"Requested model {usage.requested!r} for {mode}, but cm used:"
              f" {used_str} (model fallback or override occurred)."
          )
        else:
          warnings.append(
              f"Requested model {usage.requested!r} for {mode}, but cm actually"
              f" used: {used_str}."
          )
    return warnings


@attrs.define(frozen=True)
class LauncherConfig:
  """Centralized execution limits, timeouts, and model defaults for Launcher."""

  max_parallel: int = DEFAULT_MAX_PARALLEL
  find_timeout_seconds: int = DEFAULT_FIND_TIMEOUT_SECONDS
  fix_timeout_seconds: int = DEFAULT_FIX_TIMEOUT_SECONDS
  verify_timeout_seconds: int = DEFAULT_VERIFY_TIMEOUT_SECONDS
  models: ModelConfig = attrs.field(factory=ModelConfig)


@attrs.define(frozen=True)
class ParallelTask:
  """Unit of parallel worker execution managed by run_parallel()."""

  task_id: str = ""
  manifest: RunManifest | None = None
  key: Any = None
  command: str = ""
  args: Sequence[str] = ()
  input_files: dict[str, bytes] = attrs.field(factory=dict, repr=False)
  output_file: str | None = None

  def __attrs_post_init__(self) -> None:
    if not self.task_id and self.key is not None:
      object.__setattr__(self, "task_id", str(self.key))
    elif not self.key and self.task_id:
      object.__setattr__(self, "key", self.task_id)
    if not self.command and self.manifest is not None:
      object.__setattr__(self, "command", self.manifest.command)


@attrs.define(frozen=True)
class ParallelResult:
  """Outcome of one `ParallelTask` from `Launcher.run_parallel`."""

  key: Any = None
  task_id: str = ""
  receipt: ExecutionReceipt | None = None
  exit_code: int | None = None
  output: bytes = attrs.field(default=b"", repr=False)
  log: str = attrs.field(default="", repr=False)
  error: str = ""

  def __attrs_post_init__(self) -> None:
    if not self.task_id and self.key is not None:
      object.__setattr__(self, "task_id", str(self.key))
    elif not self.key and self.task_id:
      object.__setattr__(self, "key", self.task_id)
    if self.exit_code is None and self.receipt is not None:
      object.__setattr__(self, "exit_code", self.receipt.exit_code)
    if self.error is None or self.exit_code == 3:
      object.__setattr__(self, "error", "")

  @property
  def ok(self) -> bool:
    if self.receipt is not None:
      return self.receipt.status == "SUCCESS" and not self.error
    return self.exit_code == EXIT_OK and not self.error


# Governing: docs/openspec/specs/launcher/spec.md#req-0003
@attrs.define(frozen=True)
class FindOutcome:
  """Outcome of a Launcher.find() execution."""

  scan_meta: ScanMetadata
  finding_ids: tuple[str, ...]
  sarif_report: dict[str, Any]
  receipt: ExecutionReceipt
  log: str = ""
  requested_model: str | None = None
  models_used: tuple[str, ...] = ()

  @property
  def ok(self) -> bool:
    return (
        self.receipt.status == "SUCCESS" and self.receipt.exit_code == EXIT_OK
    )


# Governing: docs/openspec/specs/launcher/spec.md#req-0004
@attrs.define(frozen=True)
class FixOutcome:
  """Outcome of one repair task yielded by Launcher.fix()."""

  finding_id: str
  diff: str
  receipt: ExecutionReceipt
  log: str = ""
  error: str = ""
  requested_model: str | None = None
  models_used: tuple[str, ...] = ()

  @property
  def ok(self) -> bool:
    return (
        self.receipt.status == "SUCCESS"
        and not self.error
        and bool(self.diff.strip())
    )


# Governing: docs/openspec/specs/launcher/spec.md#req-0005
@attrs.define(frozen=True)
class VerifyOutcome:
  """Outcome of one verification task yielded by Launcher.verify()."""

  finding_id: str
  status: str
  verified_sarif: dict[str, Any]
  receipt: ExecutionReceipt
  dismiss_reason: str = ""
  log: str = ""
  error: str = ""
  requested_model: str | None = None
  models_used: tuple[str, ...] = ()

  @property
  def ok(self) -> bool:
    return (
        self.receipt.status == "SUCCESS"
        and not self.error
        and self.status in ("DISMISSED", "VERIFIED", "OPEN")
    )


def _safe_git_env() -> dict[str, str]:
  return {
      "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
      "HOME": os.environ.get("HOME", "/tmp"),
      "LANG": "C.UTF-8",
      "GIT_TERMINAL_PROMPT": "0",
      "GIT_CONFIG_NOSYSTEM": "1",
      "GIT_CONFIG_GLOBAL": "/dev/null",
      "GIT_OPTIONAL_LOCKS": "0",
  }


def _resolve_head_sha(repo_dir: Path | str) -> str:
  """Resolves the current HEAD commit SHA in repo_dir via git rev-parse HEAD."""
  path = Path(repo_dir)
  safe_git_env = _safe_git_env()
  try:
    proc = subprocess.run(
        [
            "git",
            "-c",
            "core.fsmonitor=false",
            "rev-parse",
            "--verify",
            "HEAD",
        ],
        cwd=path,
        check=True,
        capture_output=True,
        text=True,
        env=safe_git_env,
    )
    sha = proc.stdout.strip()
    if not sha:
      raise ValidationError("git rev-parse HEAD returned an empty string.")
    return sha
  except (subprocess.SubprocessError, OSError) as exc:
    raise ValidationError(
        f"Failed to resolve git commit SHA in {path}: {exc}"
    ) from exc


def _resolve_ref_sha(repo_dir: Path | str, ref: str) -> str:
  """Resolves a git ref (branch, tag, FETCH_HEAD, etc.) to a commit SHA."""
  if validators.git_ref_error(ref) is not None:
    return ""
  path = Path(repo_dir)
  safe_git_env = _safe_git_env()
  try:
    proc = subprocess.run(
        [
            "git",
            "-c",
            "core.fsmonitor=false",
            "rev-parse",
            "--verify",
            "--end-of-options",
            f"{ref}^{{commit}}",
        ],
        cwd=path,
        check=True,
        capture_output=True,
        text=True,
        env=safe_git_env,
    )
    return proc.stdout.strip()
  except (subprocess.SubprocessError, OSError):
    return ""


# Governing: docs/openspec/specs/launcher/spec.md#req-0007
def _synthesize_fallback_receipt(
    task_id: str,
    exit_code: int,
    error_message: str,
    timestamp_start: str,
    duration_seconds: float = 0.0,
    command: str = "unknown",
    artifacts: dict[str, str] | None = None,
) -> ExecutionReceipt:
  """Synthesizes a fail-closed receipt matching ExecutionReceipt wire schema."""
  now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
  if command == "unknown":
    command_part = task_id.split("-")[0]
    if command_part == "find":
      command = "find-diff"
    elif command_part in ("fix", "verify", "init"):
      command = command_part

  return ExecutionReceipt(
      status="FAILURE",
      exit_code=exit_code if exit_code != 0 else 1,
      command=command,
      task_id=task_id,
      started_at=timestamp_start,
      completed_at=now_iso,
      duration_seconds=duration_seconds,
      finding_count=0,
      artifacts=artifacts if artifacts is not None else {},
      error=error_message
      or f"Worker process terminated abnormally (exit {exit_code}).",
  )


def _spill_runner_log(cache: ArtifactCache, task_id: str) -> None:
  """Tails bounded runner.log to stderr per REQ-0007 #3."""
  log_key = f"tasks/{task_id}/output/runner.log"
  try:
    if cache.exists(log_key):
      log_bytes = cache.get_bytes(log_key)
      bounded_bytes = (
          log_bytes[-65536:] if len(log_bytes) > 65536 else log_bytes
      )
      lines = bounded_bytes.decode("utf-8", errors="replace").splitlines()
      tail_lines = lines[-100:]
      if tail_lines:
        sys.stderr.write("\n".join(tail_lines) + "\n")
        sys.stderr.flush()
  except Exception as exc:  # pylint: disable=broad-exception-caught
    logger.debug("Failed to spill runner.log for task %s: %s", task_id, exc)


# Governing: docs/openspec/specs/launcher/spec.md#req-0001
# Governing: docs/openspec/specs/launcher/spec.md#req-0010
class Launcher(abc.ABC):
  """Starts cm-runner and returns its result (single or parallel).

  Implementations decide *where* cm-runner runs (local docker, Cloud Run,
  GKE, ...) and what is passed into that environment. They must never pass
  repository host tokens into the sandbox
  (docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md#req-0001).
  """

  def __init__(
      self,
      cache: ArtifactCache | None = None,
      config: LauncherConfig | None = None,
      *,
      explicit_timeout_seconds: int | None = None,
  ) -> None:
    self.cache: ArtifactCache | None = cache
    self._explicit_config: LauncherConfig | None = config
    self._explicit_timeout_seconds: int | None = explicit_timeout_seconds
    effective_config = config
    if explicit_timeout_seconds is not None:
      effective_config = (
          attrs.evolve(
              effective_config,
              find_timeout_seconds=explicit_timeout_seconds,
              fix_timeout_seconds=explicit_timeout_seconds,
              verify_timeout_seconds=explicit_timeout_seconds,
          )
          if effective_config is not None
          else LauncherConfig(
              find_timeout_seconds=explicit_timeout_seconds,
              fix_timeout_seconds=explicit_timeout_seconds,
              verify_timeout_seconds=explicit_timeout_seconds,
          )
      )
    self.config: LauncherConfig = effective_config or LauncherConfig()
    self._model_usage_lock = threading.Lock()
    self._task_model_usage: list[TaskModelUsage] = []
    self._task_model_usage_by_id: dict[str, TaskModelUsage] = {}

  # Governing: docs/openspec/specs/tech/components/timeouts/spec.md#req-0002
  def _resolve_timeout(
      self, command: str, per_call_timeout: int | None = None
  ) -> int:
    """Resolves 3-tier timeout: per-call > config/constructor > default."""
    if per_call_timeout is not None:
      return per_call_timeout
    if self._explicit_timeout_seconds is not None:
      return self._explicit_timeout_seconds
    if self._explicit_config is not None:
      if command == "find-diff":
        return self._explicit_config.find_timeout_seconds
      if command == "fix":
        return self._explicit_config.fix_timeout_seconds
      if command == "verify":
        return self._explicit_config.verify_timeout_seconds
    return _timeouts.default_container_timeout(command)

  def _require_cache(self) -> ArtifactCache:
    if self.cache is None:
      raise LauncherError("Launcher has no injected ArtifactCache.")
    return self.cache

  def __enter__(self) -> Launcher:
    return self

  def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
    self.stop()

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0002
  def ensure_repo_snapshot(
      self,
      repo_dir: Path | str,
      base_ref: str | None = "main",
      force: bool = False,
  ) -> str:
    """Packages repository into shared/repo.bundle within the injected cache.

    When ``base_ref`` is ``None`` (HEAD-only mode used by ``verify()``), any
    cached snapshot whose ``head_sha`` matches the local repository ``HEAD`` is
    reused without overwriting differential scan metadata.
    """
    cache = self._require_cache()
    if not isinstance(repo_dir, (Path, str)) or not str(repo_dir).strip():
      raise ValidationError("repo_dir must be a non-empty Path or string.")
    repo_path = Path(repo_dir).expanduser()
    if base_ref is not None:
      validators.check_git_ref(base_ref, field_name="base_ref")
    current_sha = _resolve_head_sha(repo_path)
    current_base_sha = (
        _resolve_ref_sha(repo_path, base_ref) if base_ref is not None else ""
    )

    if not force and cache.exists(_CODE_ARCHIVE_KEY):
      if cache.exists(_SNAPSHOT_META_KEY):
        try:
          raw_meta = cache.get_bytes(_SNAPSHOT_META_KEY).decode("utf-8")
          meta = json.loads(raw_meta)
          cached_head = meta.get("head_sha", "")
          cached_base_ref = meta.get("base_ref", "")
          cached_base_sha = meta.get("base_sha", "")

          head_matches = cached_head == current_sha
          if head_matches and base_ref is None:
            return _CODE_ARCHIVE_KEY

          base_ref_matches = cached_base_ref == base_ref
          if current_base_sha and cached_base_sha:
            base_sha_matches = cached_base_sha == current_base_sha
          elif not current_base_sha and not cached_base_sha:
            base_sha_matches = True
          else:
            base_sha_matches = False

          if head_matches and base_ref_matches and base_sha_matches:
            return _CODE_ARCHIVE_KEY
        except (
            ArtifactNotFoundError,
            ArtifactCacheError,
            json.JSONDecodeError,
        ):
          pass

    with tempfile.TemporaryDirectory() as tmp_dir:
      bundle_path = Path(tmp_dir) / "repo.bundle"
      create_repo_bundle(
          repo_dir=repo_path, dest_path=bundle_path, base_ref=base_ref
      )
      cache.put_repo_archive(bundle_path)
      cache.put_bytes(_COMMIT_SHA_KEY, current_sha.encode("utf-8"))
      meta_bytes = json.dumps({
          "head_sha": current_sha,
          "base_ref": base_ref or "",
          "base_sha": current_base_sha,
      }).encode("utf-8")
      cache.put_bytes(_SNAPSHOT_META_KEY, meta_bytes)

    return _CODE_ARCHIVE_KEY

  # Governing: docs/openspec/specs/launcher/spec.md#req-0007
  def run_worker(
      self,
      task_id: str,
      timeout_seconds: int | None = None,
  ) -> ExecutionReceipt:
    """Template method executing worker and guaranteeing an ExecutionReceipt."""
    cache = self._require_cache()
    start_monotonic = time.monotonic()
    start_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    command = "unknown"
    try:
      manifest = cache.get_manifest(task_id)
      command = manifest.command
    except (ArtifactNotFoundError, ArtifactCacheError, ValidationError):
      pass

    model = self.config.models.for_command(command)
    dispatch_error: Exception | None = None
    try:
      if model is not None:
        exit_code = self._dispatch_worker(
            task_id, timeout_seconds=timeout_seconds, model=model
        )
      else:
        exit_code = self._dispatch_worker(
            task_id, timeout_seconds=timeout_seconds
        )
    except NotImplementedError:
      raise
    except (TimeoutError, subprocess.TimeoutExpired) as exc:
      logger.warning("Worker dispatch timed out for task %s: %s", task_id, exc)
      dispatch_error = exc
      exit_code = 124
    except Exception as exc:  # pylint: disable=broad-exception-caught
      logger.exception("Worker dispatch raised exception for task %s", task_id)
      dispatch_error = exc
      exit_code = 1

    receipt: ExecutionReceipt | None = None
    try:
      candidate = cache.get_receipt(task_id)
      is_consistent = False
      if (
          exit_code == EXIT_OK
          and candidate.status == "SUCCESS"
          and candidate.exit_code == EXIT_OK
      ):
        is_consistent = True
      elif exit_code != EXIT_OK and candidate.status == "FAILURE":
        if candidate.exit_code == exit_code or (
            exit_code == 124 and candidate.exit_code in (124, 143)
        ):
          is_consistent = True

      if is_consistent:
        receipt = candidate
      else:
        logger.warning(
            "Worker exited with code %s but receipt has inconsistent status %s "
            "and exit_code %s for %s",
            exit_code,
            candidate.status,
            candidate.exit_code,
            task_id,
        )
    except (
        ArtifactNotFoundError,
        ArtifactCacheError,
        ValidationError,
    ) as exc:
      logger.warning(
          "Worker exited with code %s but receipt unreadable for %s: %s",
          exit_code,
          task_id,
          exc,
      )

    if receipt is None:
      duration = max(0.0, round(time.monotonic() - start_monotonic, 3))
      if dispatch_error is not None:
        if exit_code == 124:
          err_msg = f"Worker dispatch timed out: {dispatch_error}"
        else:
          err_msg = f"Dispatch failure: {dispatch_error}"
      elif exit_code == EXIT_OK:
        err_msg = (
            f"Worker exited with code {exit_code} without writing receipt."
        )
      elif exit_code == 124:
        err_msg = f"Worker task timed out (exit {exit_code})."
      else:
        err_msg = (
            f"Worker process terminated abnormally with exit code {exit_code}."
        )

      log_key = f"tasks/{task_id}/output/runner.log"
      fallback_artifacts: dict[str, str] = {}
      if cache.exists(log_key):
        fallback_artifacts["log"] = log_key

      receipt = _synthesize_fallback_receipt(
          task_id=task_id,
          exit_code=exit_code if exit_code != 0 else 1,
          error_message=err_msg,
          timestamp_start=start_iso,
          duration_seconds=duration,
          command=command,
          artifacts=fallback_artifacts,
      )
      try:
        cache.put_receipt(task_id, receipt)
      except (ArtifactCacheError, ValidationError) as exc:
        logger.warning(
            "Failed to writeback synthesized receipt for %s: %s", task_id, exc
        )

    # REQ-0007 #3: failure-spill runner.log to stderr on abnormal exit
    is_clean_no_fix = (
        command == "fix" or task_id.startswith("fix-")
    ) and receipt.exit_code == 3
    if receipt.exit_code != 0 and not is_clean_no_fix:
      _spill_runner_log(cache, task_id)

    self._record_task_model_usage(
        cache, task_id, receipt.command or command, model, receipt
    )

    return receipt

  def _record_task_model_usage(
      self,
      cache: ArtifactCache,
      task_id: str,
      command: str,
      requested_model: str | None,
      receipt: ExecutionReceipt,
  ) -> None:
    """Best-effort reads and validates untrusted Zone 2 `models.json`."""
    try:
      mode = _MODE_BY_COMMAND.get(command)
      if mode is None:
        return
      models_key = ""
      if receipt.artifacts and isinstance(receipt.artifacts, Mapping):
        models_key = str(receipt.artifacts.get("models") or "")
      if not models_key:
        models_key = f"tasks/{task_id}/output/models.json"
      used: tuple[str, ...] = ()
      try:
        raw = cache.get_bytes(models_key)
        used = parse_task_model_usage(raw)
        if raw and not used:
          logger.debug(
              "Ignored malformed or empty models.json for task %s.", task_id
          )
      except ArtifactNotFoundError:
        pass
      except (ArtifactCacheError, OSError, ValueError) as exc:
        logger.debug(
            "Could not read models.json for task %s: %s", task_id, exc
        )
      entry = TaskModelUsage(
          task_id=task_id,
          mode=mode,
          requested=requested_model,
          used=used,
      )
      with self._model_usage_lock:
        self._task_model_usage.append(entry)
        self._task_model_usage_by_id[task_id] = entry
    except Exception as exc:  # pylint: disable=broad-exception-caught
      logger.debug(
          "Best-effort model usage tracking failed for %s: %s", task_id, exc
      )

  def _get_task_model_usage(self, task_id: str) -> TaskModelUsage | None:
    """Returns the latest recorded `TaskModelUsage` for `task_id`, if any."""
    with self._model_usage_lock:
      return self._task_model_usage_by_id.get(task_id)

  def model_usage_report(self) -> ModelUsageReport:
    """Returns the aggregated Zone 1 `ModelUsageReport` for this launcher."""
    with self._model_usage_lock:
      snapshot = list(self._task_model_usage)
    return ModelUsageReport.from_tasks(snapshot)

  @abc.abstractmethod
  def _dispatch_worker(
      self,
      task_id: str,
      timeout_seconds: int | None = None,
      *,
      model: str | None = None,
  ) -> int:
    """Executes the container worker and returns the process exit code."""

  # Governing: docs/openspec/specs/launcher/spec.md#req-0003
  # Governing: docs/openspec/specs/tech/components/timeouts/spec.md#req-0002
  def find(
      self,
      repo_dir: Path | str,
      base_ref: str,
      *,
      diff_workers: int | None = None,
      timeout_seconds: int | None = None,
      find_diff_timeout_seconds: int | None = None,
  ) -> FindOutcome:
    """Orchestrates differential scanning and returns a FindOutcome."""
    cache = self._require_cache()

    validators.check_git_ref(base_ref, field_name="base_ref")

    if find_diff_timeout_seconds is not None:
      if (
          isinstance(find_diff_timeout_seconds, bool)
          or not isinstance(find_diff_timeout_seconds, int)
          or not (
              MIN_TIMEOUT_SEC <= find_diff_timeout_seconds <= MAX_TIMEOUT_SEC
          )
      ):
        raise ValidationError(
            f"find_diff_timeout_seconds must be between {MIN_TIMEOUT_SEC} and"
            f" {MAX_TIMEOUT_SEC}, got {find_diff_timeout_seconds!r}."
        )

    if timeout_seconds is None:
      if find_diff_timeout_seconds is not None:
        # Preserve the Layer 1 < Layer 2 overhead buffer when Layer 1 is
        # overridden without an explicit per-call or constructor container cap.
        derived_timeout = (
            find_diff_timeout_seconds + _timeouts.CONTAINER_OVERHEAD_BUFFER_SEC
        )
        if self._explicit_timeout_seconds is not None:
          timeout_seconds = self._explicit_timeout_seconds
        elif self.config.find_timeout_seconds != DEFAULT_FIND_TIMEOUT_SECONDS:
          timeout_seconds = max(
              derived_timeout, self.config.find_timeout_seconds
          )
        else:
          timeout_seconds = derived_timeout
      else:
        timeout_seconds = self.config.find_timeout_seconds

    if diff_workers is not None:
      if (
          isinstance(diff_workers, bool)
          or not isinstance(diff_workers, int)
          or not (MIN_DIFF_WORKERS <= diff_workers <= MAX_DIFF_WORKERS)
      ):
        raise ValidationError(
            f"diff_workers must be between {MIN_DIFF_WORKERS} and"
            f" {MAX_DIFF_WORKERS}, got {diff_workers!r}."
        )

    repo_path = Path(repo_dir)
    head_sha = _resolve_head_sha(repo_path)
    self.ensure_repo_snapshot(repo_path, base_ref=base_ref)

    task_id = "find"
    manifest = RunManifest(
        command="find-diff",
        task_id=task_id,
        base_ref=base_ref,
        diff_workers=diff_workers,
        find_diff_timeout_seconds=find_diff_timeout_seconds,
    )
    cache.put_manifest(task_id, manifest)

    receipt = self.run_worker(task_id, timeout_seconds=timeout_seconds)

    log_text = ""
    try:
      with tempfile.TemporaryDirectory() as tmp_dir:
        dest_log = Path(tmp_dir) / "runner.log"
        cache.get_task_output(task_id, "runner.log", dest_log)
        log_text = dest_log.read_text(encoding="utf-8", errors="replace")[
            :_MAX_ARTIFACT_BYTES
        ]
    except ArtifactNotFoundError:
      pass

    if receipt.exit_code != EXIT_OK or receipt.status != "SUCCESS":
      err_detail = receipt.error or log_text or "Unknown error"
      raise LauncherError(
          f"find-diff failed with exit code {receipt.exit_code} "
          f"(status={receipt.status}): {err_detail}"
      )

    sarif_bytes = b""
    try:
      with tempfile.TemporaryDirectory() as tmp_dir:
        dest = Path(tmp_dir) / "report.sarif"
        cache.get_task_output(task_id, "report.sarif", dest)
        sarif_bytes = dest.read_bytes()
    except ArtifactNotFoundError:
      pass

    if not sarif_bytes:
      try:
        sarif_bytes = cache.get_bytes(f"tasks/{task_id}/output/report.sarif")
      except ArtifactNotFoundError:
        pass

    if len(sarif_bytes) > _MAX_ARTIFACT_BYTES:
      raise LauncherError(
          "SARIF report exceeds maximum allowed size "
          f"({len(sarif_bytes)} > {_MAX_ARTIFACT_BYTES} bytes)"
      )

    try:
      sarif_doc = SarifDocument.from_json(sarif_bytes.decode("utf-8"))
    except Exception as exc:
      raise LauncherError(
          f"Failed to parse output SARIF from find task: {exc}"
      ) from exc

    findings = sarif_doc.to_findings()
    finding_ids_list: list[str] = []
    fingerprints: dict[str, str] = {}

    for idx, f in enumerate(findings):
      norm_id = f"finding-{idx + 1:03d}"
      finding_ids_list.append(norm_id)
      fingerprints[norm_id] = f.finding_id

      if f.document is not None:
        sarif_json = json.dumps(f.document, indent=2).encode("utf-8")
        with tempfile.TemporaryDirectory() as tmp_dir:
          tmp_root = Path(tmp_dir).resolve()
          f_path = (tmp_root / f"{norm_id}.sarif").resolve()
          f_path.write_bytes(sarif_json)
          cache.put_finding(norm_id, f_path)

    finding_ids = tuple(finding_ids_list)
    scan_meta = ScanMetadata(
        base_ref=base_ref,
        head_sha=head_sha,
        finding_ids=finding_ids,
        fingerprints=fingerprints,
    )
    cache.put_scan_meta(scan_meta)

    task_usage = self._get_task_model_usage(task_id)
    return FindOutcome(
        scan_meta=scan_meta,
        finding_ids=finding_ids,
        sarif_report=sarif_doc.data,
        receipt=receipt,
        log=log_text,
        requested_model=(
            task_usage.requested
            if task_usage is not None
            else self.config.models.for_command("find-diff")
        ),
        models_used=task_usage.used if task_usage is not None else (),
    )

  def _resolve_selection(
      self,
      finding_ids: Sequence[str] | None,
      shard: tuple[int, int] | None,
  ) -> list[str]:
    """Resolves finding IDs based on Mode A or Mode B selection."""
    cache = self._require_cache()

    if finding_ids is not None and shard is not None:
      raise ValidationError("Cannot specify both finding_ids and shard.")

    if shard is not None:
      if (
          not isinstance(shard, tuple)
          or len(shard) != 2
          or not isinstance(shard[0], int)
          or not isinstance(shard[1], int)
          or isinstance(shard[0], bool)
          or isinstance(shard[1], bool)
      ):
        raise ValidationError(
            f"Invalid shard (K, N): {shard}; must be a 2-tuple of ints."
        )
      k, n = shard
      if not (1 <= k <= n):
        raise ValidationError(
            f"Invalid shard (K, N): {shard}; must have 1 <= K <= N."
        )

    if finding_ids is not None:
      if isinstance(finding_ids, (str, bytes)) or not isinstance(
          finding_ids, Sequence
      ):
        raise ValidationError("finding_ids must be a sequence of strings.")
      selected = list(finding_ids)
    else:
      scan_meta = cache.get_scan_meta()
      selected = list(scan_meta.finding_ids)

    selected = list(dict.fromkeys(selected))

    for fid in selected:
      validators.check_finding_id(fid)

    if shard is not None:
      k, n = shard
      sorted_ids = sorted(selected)
      return sorted_ids[k - 1 :: n]

    return selected

  # Governing: docs/openspec/specs/launcher/spec.md#req-0004
  def fix(
      self,
      finding_ids: Sequence[str] | None = None,
      shard: tuple[int, int] | None = None,
      max_workers: int = DEFAULT_MAX_PARALLEL,
      timeout_seconds: int | None = None,
  ) -> Iterator[FixOutcome]:
    """Generates repair diffs for selected findings yielding FixOutcomes."""
    if max_workers == DEFAULT_MAX_PARALLEL and self.config.max_parallel:
      max_workers = self.config.max_parallel

    if (
        isinstance(max_workers, bool)
        or not isinstance(max_workers, int)
        or max_workers < 1
    ):
      raise ValidationError(f"max_workers must be >= 1, got {max_workers!r}.")

    if timeout_seconds is None:
      timeout_seconds = self.config.fix_timeout_seconds

    selected = self._resolve_selection(finding_ids, shard)
    return self._generate_fix_outcomes(
        selected=selected,
        max_workers=max_workers,
        timeout_seconds=timeout_seconds,
    )

  def _generate_fix_outcomes(
      self,
      selected: list[str],
      max_workers: int,
      timeout_seconds: int | None,
  ) -> Iterator[FixOutcome]:
    cache = self._require_cache()
    if not selected:
      return

    tasks: list[ParallelTask] = []
    for fid in selected:
      task_id = f"fix-{fid}"
      manifest = RunManifest(
          command="fix",
          task_id=task_id,
          finding_key=f"findings/{fid}.sarif",
      )
      cache.put_manifest(task_id, manifest)
      tasks.append(ParallelTask(task_id=task_id, manifest=manifest, key=fid))

    for result in self.run_parallel(
        tasks, max_workers=max_workers, timeout_seconds=timeout_seconds
    ):
      receipt = result.receipt
      fid = str(result.key or result.task_id.removeprefix("fix-"))
      task_id = result.task_id or f"fix-{fid}"

      if receipt is None:
        receipt = _synthesize_fallback_receipt(
            task_id=task_id,
            exit_code=result.exit_code if result.exit_code is not None else 1,
            error_message=result.error
            or "Worker execution did not produce a receipt.",
            timestamp_start=datetime.now(timezone.utc)
            .isoformat()
            .replace("+00:00", "Z"),
            duration_seconds=0.0,
            command="fix",
        )

      diff_text = ""
      log_text = ""
      error_msg = receipt.error or result.error or ""

      if receipt.ok:
        diff_bytes: bytes | None = None
        try:
          diff_bytes = cache.get_bytes(f"tasks/{task_id}/output/{fid}.diff")
        except ArtifactNotFoundError:
          pass

        if diff_bytes is not None:
          if len(diff_bytes) > _MAX_ARTIFACT_BYTES:
            error_msg = (
                f"Patch for finding {fid} exceeded maximum size "
                f"({len(diff_bytes)} > {_MAX_ARTIFACT_BYTES} bytes)"
            )
            diff_text = ""
          elif not diff_bytes:
            error_msg = f"Empty patch produced for finding {fid}"
            diff_text = ""
          else:
            diff_text = diff_bytes.decode("utf-8", errors="replace")
        elif not error_msg:
          error_msg = f"Patch artifact not found for finding {fid}"

      try:
        log_bytes = cache.get_bytes(f"tasks/{task_id}/output/runner.log")
        log_text = log_bytes[:_MAX_ARTIFACT_BYTES].decode(
            "utf-8", errors="replace"
        )
      except ArtifactNotFoundError:
        pass

      task_usage = self._get_task_model_usage(task_id)
      yield FixOutcome(
          finding_id=fid,
          diff=diff_text,
          receipt=receipt,
          log=log_text,
          error=error_msg,
          requested_model=(
              task_usage.requested
              if task_usage is not None
              else self.config.models.for_command("fix")
          ),
          models_used=task_usage.used if task_usage is not None else (),
      )

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0005
  def verify(
      self,
      repo_dir: Path | str,
      finding_ids: Sequence[str] | None = None,
      shard: tuple[int, int] | None = None,
      max_workers: int = DEFAULT_MAX_PARALLEL,
      timeout_seconds: int | None = None,
  ) -> Iterator[VerifyOutcome]:
    """Verifies candidate findings yielding VerifyOutcomes."""
    if not isinstance(repo_dir, (Path, str)) or not str(repo_dir).strip():
      raise ValidationError("repo_dir must be a non-empty Path or string.")

    if max_workers == DEFAULT_MAX_PARALLEL and self.config.max_parallel:
      max_workers = self.config.max_parallel

    if (
        isinstance(max_workers, bool)
        or not isinstance(max_workers, int)
        or max_workers < 1
    ):
      raise ValidationError(f"max_workers must be >= 1, got {max_workers!r}.")

    if timeout_seconds is None:
      timeout_seconds = self.config.verify_timeout_seconds

    selected = self._resolve_selection(finding_ids, shard)
    if selected:
      self.ensure_repo_snapshot(repo_dir, base_ref=None)
    return self._generate_verify_outcomes(
        selected=selected,
        max_workers=max_workers,
        timeout_seconds=timeout_seconds,
    )

  def _generate_verify_outcomes(
      self,
      selected: list[str],
      max_workers: int,
      timeout_seconds: int | None,
  ) -> Iterator[VerifyOutcome]:
    cache = self._require_cache()
    if not selected:
      return

    tasks: list[ParallelTask] = []
    for fid in selected:
      task_id = f"verify-{fid}"
      manifest = RunManifest(
          command="verify",
          task_id=task_id,
          finding_key=f"findings/{fid}.sarif",
      )
      cache.put_manifest(task_id, manifest)
      tasks.append(ParallelTask(task_id=task_id, manifest=manifest, key=fid))

    for result in self.run_parallel(
        tasks, max_workers=max_workers, timeout_seconds=timeout_seconds
    ):
      receipt = result.receipt
      fid = str(result.key or result.task_id.removeprefix("verify-"))
      task_id = result.task_id or f"verify-{fid}"

      if receipt is None:
        receipt = _synthesize_fallback_receipt(
            task_id=task_id,
            exit_code=result.exit_code if result.exit_code is not None else 1,
            error_message=result.error
            or "Worker execution did not produce a receipt.",
            timestamp_start=datetime.now(timezone.utc)
            .isoformat()
            .replace("+00:00", "Z"),
            duration_seconds=0.0,
            command="verify",
        )

      sarif_bytes = b""
      sarif_doc: SarifDocument | None = None
      sarif_dict: dict[str, Any] = {}
      sarif_parse_error: str = ""
      dismiss_reason = ""
      status = "ERROR"
      error_msg = receipt.error or result.error or ""

      if receipt.status == "SUCCESS":
        sarif_key = ""
        if receipt.artifacts and isinstance(receipt.artifacts, dict):
          sarif_key = receipt.artifacts.get("sarif", "")
        if not sarif_key:
          sarif_key = f"tasks/{task_id}/output/{fid}.sarif"

        try:
          sarif_bytes = cache.get_bytes(sarif_key)
        except ArtifactNotFoundError:
          pass

        if sarif_bytes:
          if len(sarif_bytes) > _MAX_ARTIFACT_BYTES:
            raise LauncherError(
                "SARIF report exceeds maximum allowed size "
                f"({len(sarif_bytes)} > {_MAX_ARTIFACT_BYTES} bytes)"
            )
          try:
            sarif_doc = SarifDocument.from_json(
                sarif_bytes.decode("utf-8", errors="replace")
            )
            sarif_dict = sarif_doc.data
          except Exception as exc:  # pylint: disable=broad-exception-caught
            sarif_parse_error = f"Failed to parse SARIF output: {exc}"
        else:
          sarif_parse_error = f"Missing SARIF output artifact for finding {fid}"

        if sarif_doc is not None:
          results = sarif_doc.results
          if results:
            first_result = results[0]
            props = (
                first_result.get("properties")
                if isinstance(first_result, dict)
                else None
            )
            dismiss_reason = (
                props.get("dismiss_reason", "")
                if isinstance(props, dict)
                else ""
            )
            prop_status = (
                props.get("status") if isinstance(props, dict) else None
            )
            if prop_status == "FALSE_POSITIVE":
              status = "DISMISSED"
            elif prop_status in ("DISMISSED", "VERIFIED", "OPEN"):
              status = prop_status
            else:
              status = "ERROR"
              if not error_msg:
                error_msg = (
                    f"Invalid or missing verification status: {prop_status!r}"
                )
          else:
            status = "ERROR"
            if not error_msg:
              error_msg = "SARIF contains no results"
        else:
          status = "ERROR"
          if not error_msg:
            error_msg = (
                sarif_parse_error or "Verification failed or unparseable SARIF"
            )
      else:
        status = "ERROR"
        if not error_msg:
          error_msg = "Verification worker failed"

      log_text = ""
      try:
        log_bytes = cache.get_bytes(f"tasks/{task_id}/output/runner.log")
        log_text = log_bytes[:_MAX_ARTIFACT_BYTES].decode(
            "utf-8", errors="replace"
        )
      except ArtifactNotFoundError:
        pass

      task_usage = self._get_task_model_usage(task_id)
      yield VerifyOutcome(
          finding_id=fid,
          status=status,
          verified_sarif=sarif_dict,
          receipt=receipt,
          dismiss_reason=dismiss_reason,
          log=log_text,
          error=error_msg,
          requested_model=(
              task_usage.requested
              if task_usage is not None
              else self.config.models.for_command("verify")
          ),
          models_used=task_usage.used if task_usage is not None else (),
      )

  def run(
      self,
      command: str,
      args: Sequence[str] = (),
      log_path: str | None = None,
  ) -> RunResult:
    """Runs `cm-runner <command> [args]` and waits for it to finish."""
    raise NotImplementedError

  def run_isolated(
      self,
      task: ParallelTask,
      src_workspace: str,
      temp_root: str | None = None,
      timeout_seconds: int | None = None,
  ) -> ParallelResult:
    """Runs one `ParallelTask` in an isolated workspace and out folder."""
    raise NotImplementedError

  def with_dirs(
      self,
      *,
      workspace_dir: str | None = None,
      cm_home_dir: str | None = None,
      out_dir: str | None = None,
      timeout_seconds: int | None = None,
  ) -> Launcher:
    """Returns a launcher configured with the given host directories."""
    del workspace_dir, cm_home_dir, out_dir, timeout_seconds
    return self

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0010
  def stop(self) -> None:
    """Stops any in-flight containers started by this launcher."""

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0006
  def run_parallel(
      self,
      tasks: Sequence[ParallelTask],
      *,
      src_workspace: str = "",
      temp_root: str | None = None,
      timeout_seconds: int | None = None,
      max_workers: int = DEFAULT_MAX_PARALLEL,
      on_Log: Callable[[ParallelResult], None] | None = None,
  ) -> Iterator[ParallelResult]:
    """Runs `tasks` in parallel (up to `max_workers`) in isolated containers."""
    if (
        isinstance(max_workers, bool)
        or not isinstance(max_workers, int)
        or max_workers < 1
    ):
      raise ValidationError(f"max_workers must be >= 1, got {max_workers!r}.")
    if not tasks:
      return

    workers = min(len(tasks), max_workers)
    pool = concurrent.futures.ThreadPoolExecutor(
        max_workers=workers, thread_name_prefix="codemender-parallel"
    )

    def _execute_task(t: ParallelTask) -> ParallelResult:
      if t.manifest is not None and self.cache is not None:
        self.cache.put_manifest(t.task_id, t.manifest)
        task_timeout = self._resolve_timeout(
            t.manifest.command, timeout_seconds
        )
        receipt = self.run_worker(t.task_id, timeout_seconds=task_timeout)
        return ParallelResult(
            key=t.key or t.task_id,
            task_id=t.task_id,
            receipt=receipt,
            exit_code=receipt.exit_code,
            log=receipt.error or "",
            error=(
                receipt.error
                if receipt.status != "SUCCESS" and receipt.exit_code != 3
                else ""
            ),
        )
      return self.run_isolated(
          t,
          src_workspace,
          temp_root,
          timeout_seconds,
      )

    futures = {pool.submit(_execute_task, task): task for task in tasks}
    finished = 0
    try:
      for future in concurrent.futures.as_completed(futures):
        finished += 1
        task = futures[future]
        try:
          result = future.result()
        except NotImplementedError:
          raise
        except Exception as e:  # pylint: disable=broad-exception-caught
          logger.exception(
              "Unexpected error in parallel task %r", task.key or task.task_id
          )
          result = ParallelResult(
              key=task.key,
              task_id=task.task_id,
              error=f"Unexpected error: {e}",
          )
        if on_Log is not None:
          on_Log(result)
        yield result
    finally:
      pool.shutdown(wait=False, cancel_futures=True)
      if finished < len(futures):
        self.stop()
      pool.shutdown(wait=True)
