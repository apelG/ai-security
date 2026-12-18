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

"""Host-agnostic CI Workflow Orchestrator for CodeMender."""

from collections.abc import Callable, Iterator, Mapping, Sequence
import contextlib
import dataclasses
import datetime
import enum
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import threading
from typing import Any

from codemender.cm import Finding
from codemender.runner.commands.find_diff import (
    MAX_TIMEOUT_SEC as MAX_FIND_DIFF_TIMEOUT_SECONDS,
    MIN_TIMEOUT_SEC as MIN_FIND_DIFF_TIMEOUT_SECONDS,
)
from codemender.sarif import SarifDocument, SarifError
from codemender.vcs.git import (
    SuggestionHunk,
    is_protected_config_path,
    normalize_repo_relative_path,
    parse_patch_to_suggestions,
)
from launcher.base import (
    DEFAULT_MAX_PARALLEL,
    FindOutcome,
    FixOutcome,
    Launcher,
    LauncherConfig,
    ModelConfig,
    ModelUsageReport,
    VerifyOutcome,
)
from launcher.cache import (
    ArtifactCache,
    ArtifactCacheError,
    ArtifactNotFoundError,
)
from launcher.validators import finding_id_error
from repohost import formatting
from repohost.base import RepoHost
from repohost.formatting import (
    CELL_FAILED,
    CELL_NO_FIX,
    CELL_PATCH,
    CELL_SUGGESTED,
    CELL_WORKING,
    FINDING_TAG_RE,
    STICKY_SUMMARY_MARKER,
    VERIFY_TAG_RE,
    VerifyReplyStatus,
    contains_code_fence,
    default_render_summary,
    default_render_verify_reply,
    extract_finding_index,
    format_cell_link,
    format_downgraded_patch_summary,
    format_suggestion_summary,
    mark_summary_finding_dismissed,
    reconstruct_finding_sarif,
    same_lines_note,
    split_line_segments,
    update_fence_state,
    verify_tag,
)
from repohost.models import (
    Comment,
    InvalidOutputError,
    OUTPUT_KEY_PATTERN,
    RepoHostError,
    SecurityGate,
    SecurityGateState,
    SuggestedEdit,
)
from repohost.rest import parse_utc_timestamp
from repohost.store import (
    ArtifactStore,
    ArtifactStoreError,
)

logger = logging.getLogger("codemender-workflow")

DEFAULT_VERIFY_LOCK_TTL_SECONDS = 45 * 60
DEFAULT_MAX_CONCURRENT_VERIFIES = 4

_HEX_SHA_PATTERN = re.compile(r"^[0-9a-fA-F]{40,64}\Z")
_FINDING_ID_PATTERN = formatting.SAFE_FINDING_ID_RE

_AUTHORIZED_ROLES = frozenset({
    "OWNER",
    "MEMBER",
    "COLLABORATOR",
    "REPORTER",
    "DEVELOPER",
    "MAINTAINER",
})


# ---------------------------------------------------------------------------
# Domain Models & Outcomes
# ---------------------------------------------------------------------------
class FindStatus(enum.StrEnum):
  """High-level outcome status of a `Workflow.run_find()` execution."""

  CLEAN = "CLEAN"
  ACTIONABLE = "ACTIONABLE"
  ERROR = "ERROR"


class VerifyStatus(enum.StrEnum):
  """High-level outcome status of a `Workflow.run_verify()` execution."""

  DISMISSED = "DISMISSED"
  VERIFIED = "VERIFIED"
  OPEN = "OPEN"
  ERROR = "ERROR"


@dataclasses.dataclass(frozen=True)
class WorkflowConfig:
  """Configuration settings governing Workflow execution.

  Attributes:
    workspace_dir: Local checkout path of the repository under analysis.
    fix_enabled: Whether to dispatch automated remediation after find.
    fail_on_findings: Whether to publish security gates on the head commit.
    max_parallel: Maximum concurrent fix workers passed to `Launcher.fix()`.
    diff_workers: Parallel diff analysis worker count for `Launcher.find()`.
    find_diff_timeout_seconds: Optional Layer 1 timeout override in seconds for
      `cm find --diff` (`None` uses `codemender.timeouts.FIND_DIFF_TIMEOUT_SEC`).
    verify_lock_ttl_seconds: Stale lock expiration window for in-progress
      verification replies.
    max_concurrent_verifies: Maximum simultaneous active verification locks
      permitted per pull/merge request.
    best_effort_summary: When True, log `RepoHostError` from summary upserts
      and continue rather than aborting `run_find()`.
  """

  workspace_dir: Path
  fix_enabled: bool = True
  fail_on_findings: bool = True
  max_parallel: int = 4
  diff_workers: int = 8
  find_diff_timeout_seconds: int | None = None
  verify_lock_ttl_seconds: int = DEFAULT_VERIFY_LOCK_TTL_SECONDS
  max_concurrent_verifies: int = DEFAULT_MAX_CONCURRENT_VERIFIES
  best_effort_summary: bool = False

  def __post_init__(self) -> None:
    """Coerces `workspace_dir` to `Path` and validates numeric bounds."""
    if not isinstance(self.workspace_dir, Path):
      object.__setattr__(self, "workspace_dir", Path(self.workspace_dir))
    if self.find_diff_timeout_seconds is not None and (
        isinstance(self.find_diff_timeout_seconds, bool)
        or not isinstance(self.find_diff_timeout_seconds, int)
        or not (
            MIN_FIND_DIFF_TIMEOUT_SECONDS
            <= self.find_diff_timeout_seconds
            <= MAX_FIND_DIFF_TIMEOUT_SECONDS
        )
    ):
      raise ValueError(
          "find_diff_timeout_seconds must be an integer between"
          f" {MIN_FIND_DIFF_TIMEOUT_SECONDS} and"
          f" {MAX_FIND_DIFF_TIMEOUT_SECONDS}"
      )
    if self.verify_lock_ttl_seconds < 0:
      raise ValueError("verify_lock_ttl_seconds must be non-negative")
    if self.max_concurrent_verifies < 1:
      raise ValueError("max_concurrent_verifies must be at least 1")


@dataclasses.dataclass(frozen=True)
class WorkflowFindOutcome:
  """Domain outcome returned by `Workflow.run_find()`.

  Attributes:
    status: Terminal find status (`CLEAN`, `ACTIONABLE`, or `ERROR`).
    finding_ids: Deduplicated finding identifiers detected during find.
    findings: Structured `Finding` objects extracted from the SARIF report.
    gate_state: Final published `SecurityGateState`, or `None` if gates are
      disabled.
    error: Optional fatal error description when `status` is `ERROR`.
  """

  status: FindStatus
  finding_ids: list[str] = dataclasses.field(default_factory=list)
  findings: list[Finding] = dataclasses.field(default_factory=list)
  gate_state: SecurityGateState | None = None
  error: str | None = None

  @property
  def ok(self) -> bool:
    """Returns True when find completed cleanly without fatal errors."""
    return (
        self.status in (FindStatus.CLEAN, FindStatus.ACTIONABLE)
        and self.error is None
    )


@dataclasses.dataclass(frozen=True)
class WorkflowVerifyOutcome:
  """Domain outcome returned by `Workflow.run_verify()`.

  Attributes:
    status: Terminal verification status (`DISMISSED`, `VERIFIED`, `OPEN`, or
      `ERROR`).
    dismissed: True only when the finding was refuted as not exploitable.
    finding_id: Identifier of the verified finding.
    reason: Optional human-readable verdict explanation.
    error: Optional error detail when `status` is `ERROR`.
    reply_posted: True when the final verdict or failure reply was posted to
      the review thread.
  """

  status: VerifyStatus
  dismissed: bool
  finding_id: str
  reason: str | None = None
  error: str | None = None
  reply_posted: bool = True

  @property
  def ok(self) -> bool:
    """Returns True when verification completed without fatal errors."""
    return (
        self.status
        in (
            VerifyStatus.DISMISSED,
            VerifyStatus.VERIFIED,
            VerifyStatus.OPEN,
        )
        and self.error is None
    )


@dataclasses.dataclass(frozen=True)
class TriggerEvent:
  """Inbound webhook event metadata for preflight authorization.

  Attributes:
    event_type: Host event category (e.g., `"issue_comment"`, `"note"`).
    change_id: Pull request or merge request identifier.
    comment_id: Optional identifier of the triggering comment.
    finding_id: Optional finding identifier extracted from the parent thread.
    actor: Optional username of the actor who triggered the event.
    actor_association: Optional repository role or author association.
    is_fork: True when the change originates from a fork repository.
    comment_body: Optional Markdown body of the triggering comment.
    parent_is_trusted_bot: Optional pre-verified trust signal for the parent
      comment author.
    parent_comment_id: Optional comment identifier of the parent thread root.
  """

  event_type: str
  change_id: str
  comment_id: str | None = None
  finding_id: str | None = None
  actor: str | None = None
  actor_association: str | None = None
  is_fork: bool = False
  comment_body: str | None = None
  parent_is_trusted_bot: bool | None = None
  parent_comment_id: str | None = None


@dataclasses.dataclass(frozen=True)
class PreflightOutcome:
  """Domain outcome returned by `Workflow.run_preflight()`.

  Attributes:
    should_run: True when the trigger passed all authorization and lock checks.
    reason: Human-readable explanation of the allow or reject decision.
    verify_reply_id: Optional comment ID of the newly posted in-progress lock
      reply when a lock was acquired during preflight.
  """

  should_run: bool
  reason: str
  verify_reply_id: str | None = None


# ---------------------------------------------------------------------------
# Security Helpers
# ---------------------------------------------------------------------------
def _safe_git_env() -> dict[str, str]:
  """Returns a scrubbed environment for git subprocess execution."""
  return {
      "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
      "HOME": os.environ.get("HOME", "/tmp"),
      "LANG": "C.UTF-8",
      "GIT_TERMINAL_PROMPT": "0",
      "GIT_CONFIG_NOSYSTEM": "1",
      "GIT_CONFIG_GLOBAL": "/dev/null",
      "GIT_OPTIONAL_LOCKS": "0",
  }


# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0002
# Governing: docs/adr/ADR-0003.md
def _get_workspace_head(workspace_dir: Path) -> str | None:
  """Returns the checked out Git commit SHA in workspace_dir if available."""
  try:
    res = subprocess.run(
        [
            "git",
            "-c",
            "core.fsmonitor=false",
            "rev-parse",
            "--verify",
            "HEAD",
        ],
        cwd=str(workspace_dir),
        env=_safe_git_env(),
        timeout=30,
        capture_output=True,
        text=True,
        check=True,
    )
    sha = res.stdout.strip()
    return sha if _HEX_SHA_PATTERN.match(sha) else None
  except (OSError, subprocess.SubprocessError):
    return None


def _parse_comment_timestamp(
    comment: Comment, *, prefer_updated: bool = False
) -> datetime.datetime | None:
  """Extracts a UTC-aware timestamp from a Comment's metadata attributes."""
  timestamps = (
      (comment.updated_at, comment.created_at)
      if prefer_updated
      else (comment.created_at, comment.updated_at)
  )
  for value in timestamps:
    parsed = parse_utc_timestamp(value)
    if parsed is not None:
      return parsed
  return None


def _is_fresh_lock(
    comment: Comment,
    ttl_seconds: int = DEFAULT_VERIFY_LOCK_TTL_SECONDS,
    now: datetime.datetime | None = None,
) -> bool:
  """Returns True if an in-progress verification lock comment is still fresh.

  Fail-closed when timestamp metadata is unavailable or unparseable, matching
  GitHub Actions runner lock semantics.
  """
  ts = _parse_comment_timestamp(comment, prefer_updated=True)
  if ts is None:
    return True
  current_time = now or datetime.datetime.now(datetime.UTC)
  if current_time.tzinfo is None:
    current_time = current_time.replace(tzinfo=datetime.UTC)
  age_seconds = (current_time - ts).total_seconds()
  return age_seconds < ttl_seconds


# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0008
_VERIFY_COMMAND_PATTERN = re.compile(
    r"(?<!\w)@codemender[ \t]+verify(?!\w)",
    re.IGNORECASE,
)
_INLINE_RAW_HTML_PATTERN = re.compile(
    r"<!--.*?-->|"
    r"<(pre|code|script|style|textarea)\b[^>]*>.*?</\1\s*>",
    re.IGNORECASE | re.DOTALL,
)


@dataclasses.dataclass(frozen=True)
class _VerifyTagEntry:
  """Parsed verification state tag extracted from a trusted bot comment."""

  timestamp: datetime.datetime | None
  comment_index: int
  tag_index: int
  comment: Comment
  state: str
  status: str


def _segment_has_verify_command(text: str) -> bool:
  """Returns True if text contains a verify command outside inline code."""
  segments, _ = split_line_segments(text)
  for is_code_span, segment_text in segments:
    if is_code_span:
      continue
    cleaned = (
        _INLINE_RAW_HTML_PATTERN.sub(" ", segment_text)
        if "<" in segment_text
        else segment_text
    )
    if _VERIFY_COMMAND_PATTERN.search(cleaned):
      return True
  return False


# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0008
def _has_verify_command(comment_body: str) -> bool:
  """Returns True if comment_body invokes verify outside code fences/spans."""
  if not comment_body:
    return False
  active_fence_delimiter = ""
  active_html_end_pattern: re.Pattern[str] | None = None
  paragraph_lines: list[str] = []

  def _flush_paragraph() -> bool:
    if not paragraph_lines:
      return False
    paragraph = "\n".join(paragraph_lines)
    paragraph_lines.clear()
    return _segment_has_verify_command(paragraph)

  normalized_text = comment_body.replace("\r\n", "\n").replace("\r", "\n")
  for line in normalized_text.split("\n"):
    prev_html_pattern = active_html_end_pattern
    active_fence_delimiter, is_fence_line, active_html_end_pattern = (
        update_fence_state(
            line, active_fence_delimiter, active_html_end_pattern
        )
    )
    if is_fence_line or active_fence_delimiter:
      if _flush_paragraph():
        return True
      continue

    is_raw_html = (
        prev_html_pattern is not None
        and prev_html_pattern.pattern != r"^\s*$"
    ) or (
        active_html_end_pattern is not None
        and active_html_end_pattern.pattern != r"^\s*$"
    )
    if is_raw_html:
      if _flush_paragraph():
        return True
      continue

    if not line.strip():
      if _flush_paragraph():
        return True
      continue

    is_container_html = (
        prev_html_pattern is not None or active_html_end_pattern is not None
    )
    if is_container_html:
      if _flush_paragraph():
        return True
      if _segment_has_verify_command(line):
        return True
      continue

    paragraph_lines.append(line)

  return _flush_paragraph()


# ---------------------------------------------------------------------------
# Workflow Engine
# ---------------------------------------------------------------------------
class Workflow:
  """Host-agnostic orchestrator for differential find, fix, and verify."""

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0001
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0010
  def __init__(
      self,
      host: RepoHost,
      launcher: Launcher,
      config: WorkflowConfig,
      artifact_store: ArtifactStore | None = None,
      render_summary: Callable[..., str] | None = None,
      render_verify_reply: Callable[..., str] | None = None,
  ) -> None:
    """Initializes a `Workflow` instance.

    Args:
      host: Repository host adapter for comments, gates, and CI outputs.
      launcher: Execution launcher handling `find`, `fix`, and `verify` tasks.
      config: Immutable `WorkflowConfig` controlling concurrency and gates.
      artifact_store: Optional store for persisting/hydrating SARIF artifacts.
      render_summary: Optional custom sticky summary Markdown formatter.
      render_verify_reply: Optional custom verification reply formatter.
    """
    self.host = host
    self.launcher = launcher
    self.config = config
    self.artifact_store = artifact_store
    self.render_summary = render_summary or default_render_summary
    self.render_verify_reply = (
        render_verify_reply or default_render_verify_reply
    )
    self._cancelled = False
    self._active_findings: list[Finding] = []
    self._cell_statuses: dict[str, str] = {}
    self._cell_urls: dict[str, str] = {}

  def _rendered_cell_statuses(self) -> dict[str, str]:
    """Builds summary cell display strings, linking cells with valid URLs."""
    return {
        fid: format_cell_link(status, self._cell_urls.get(fid))
        for fid, status in self._cell_statuses.items()
    }

  def _upsert_summary(self, body: str) -> None:
    """Posts or updates the sticky summary according to `WorkflowConfig`."""
    if not self.config.best_effort_summary:
      self.host.upsert_summary(body)
      return
    try:
      self.host.upsert_summary(body)
    except RepoHostError as exc:
      logger.warning("Could not post or update sticky summary: %s", exc)

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0006
  def cancel(self) -> None:
    """Cancels active workflow execution, stops launcher, and marks gates."""
    self._cancelled = True
    try:
      self.launcher.stop()
    except Exception as e:  # pylint: disable=broad-exception-caught
      logger.warning("Error stopping launcher during cancellation: %s", e)

    for fid in list(self._cell_statuses.keys()):
      if self._cell_statuses[fid] in (CELL_WORKING, "Pending"):
        self._cell_statuses[fid] = CELL_FAILED

    if self._active_findings:
      try:
        self.host.upsert_summary(
            self.render_summary(
                self._active_findings,
                self._rendered_cell_statuses(),
                error="Run was cancelled or interrupted.",
            )
        )
      except Exception as e:  # pylint: disable=broad-exception-caught
        logger.warning("Error updating summary during cancellation: %s", e)

    if self.config.fail_on_findings:
      try:
        self.host.set_security_gate(
            SecurityGate(
                state=SecurityGateState.ERROR,
                description="CodeMender: Scan interrupted or cancelled",
            )
        )
      except Exception as e:  # pylint: disable=broad-exception-caught
        logger.warning("Error updating security gate on cancellation: %s", e)

  def _deduplicate_findings(
      self, findings: Sequence[Finding]
  ) -> list[Finding]:
    """Marks previously commented findings and returns novel findings."""
    commented_kinds: dict[str, str] = {}
    commented_urls: dict[str, str] = {}
    try:
      existing = self.host.list_existing_comments()
      for comment in existing:
        fid = comment.finding_id
        if (
            not fid
            or not comment.is_bot_comment
            or comment.outdated
            or comment.kind not in ("suggestion", "patch")
        ):
          continue
        # Prefer suggestion status if multiple fix comments exist for a finding.
        prev_kind = commented_kinds.get(fid)
        if (
            prev_kind is None
            or (comment.kind == "suggestion" and prev_kind != "suggestion")
            or (
                comment.kind == prev_kind
                and not commented_urls.get(fid)
                and comment.url
            )
        ):
          commented_kinds[fid] = comment.kind
          if comment.url:
            commented_urls[fid] = comment.url
          else:
            commented_urls.pop(fid, None)
    except Exception as e:  # pylint: disable=broad-exception-caught
      logger.warning(
          "Could not list existing comments for deduplication: %s", e
      )

    for finding in findings:
      kind = commented_kinds.get(finding.finding_id)
      if kind is not None:
        self._cell_statuses[finding.finding_id] = (
            CELL_SUGGESTED if kind == "suggestion" else CELL_PATCH
        )
        existing_url = commented_urls.get(finding.finding_id)
        if existing_url:
          self._cell_urls[finding.finding_id] = existing_url

    return [f for f in findings if f.finding_id not in commented_kinds]

  _HUNK_RANGE_RE = re.compile(
      r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@"
  )

  @dataclasses.dataclass(frozen=True)
  class _PostedFix:
    """Tracks a remediation posted during the current run for overlap checks."""

    index: int
    lines_by_file: dict[str, set[int]]
    url: str
    comment_id: str

  @staticmethod
  def _reconcile_findings(
      find_outcome: FindOutcome,
      raw_findings: Sequence[Finding],
  ) -> tuple[list[Finding], dict[str, str], dict[str, str]]:
    """Deduplicates SARIF findings and maps task IDs to SARIF fingerprints."""
    unique_findings: list[Finding] = []
    seen_fps: set[str] = set()
    for finding in raw_findings:
      if finding.finding_id not in seen_fps:
        seen_fps.add(finding.finding_id)
        unique_findings.append(finding)

    reported_ids = list(find_outcome.finding_ids or [])
    scan_meta = getattr(find_outcome, "scan_meta", None)
    if isinstance(scan_meta, Mapping):
      meta_fps = scan_meta.get("fingerprints")
    else:
      meta_fps = getattr(scan_meta, "fingerprints", None)

    fp_to_task_id: dict[str, str] = {}
    task_to_fp: dict[str, str] = {}

    if isinstance(meta_fps, Mapping) and meta_fps:
      ordered_task_ids = list(
          dict.fromkeys(list(reported_ids) + list(meta_fps.keys()))
      )
      for task_id in ordered_task_ids:
        fp = meta_fps.get(task_id)
        if fp:
          task_to_fp[task_id] = fp
          fp_to_task_id.setdefault(fp, task_id)
    elif reported_ids and all(tid in seen_fps for tid in reported_ids):
      for tid in reported_ids:
        task_to_fp[tid] = tid
        fp_to_task_id.setdefault(tid, tid)
    elif len(reported_ids) == len(raw_findings):
      for tid, finding in zip(reported_ids, raw_findings, strict=True):
        task_to_fp[tid] = finding.finding_id
        fp_to_task_id.setdefault(finding.finding_id, tid)

    for finding in unique_findings:
      fp_to_task_id.setdefault(finding.finding_id, finding.finding_id)
      task_to_fp.setdefault(finding.finding_id, finding.finding_id)

    return unique_findings, fp_to_task_id, task_to_fp

  @staticmethod
  def _is_clean_no_fix(fix_outcome: FixOutcome) -> bool:
    """Returns True when a fix completed cleanly without producing a patch."""
    if (fix_outcome.diff or "").strip():
      return False
    receipt = fix_outcome.receipt
    if receipt is None:
      return False
    if receipt.exit_code == 3:
      return True
    error = fix_outcome.error or ""
    if receipt.status == "SUCCESS":
      return (
          not error
          or "Empty patch" in error
          or "not found" in error
      )
    return False

  @staticmethod
  def _strip_diff_header_path(raw: str, *, strip_prefix: bool = True) -> str:
    """Extracts a normalized repo-relative path from a diff header line."""
    token = raw.split("\t", 1)[0].strip()
    if len(token) >= 2 and token[0] == '"' and token[-1] == '"':
      token = token[1:-1]
    if not token or token == "/dev/null":
      return ""
    if strip_prefix and len(token) >= 2 and token[1] == "/":
      token = token[2:]
    return normalize_repo_relative_path(token)

  @classmethod
  def _extract_diff_paths(cls, patch: str) -> frozenset[str]:
    """Extracts repo-relative file paths from unified diff headers."""
    paths: set[str] = set()
    old_remaining = 0
    new_remaining = 0
    for raw_line in (patch or "").splitlines():
      if raw_line.startswith("diff --git "):
        old_remaining = 0
        new_remaining = 0
        continue
      if old_remaining > 0 or new_remaining > 0:
        if raw_line.startswith(" "):
          old_remaining = max(0, old_remaining - 1)
          new_remaining = max(0, new_remaining - 1)
          continue
        if raw_line.startswith("-"):
          old_remaining = max(0, old_remaining - 1)
          continue
        if raw_line.startswith("+"):
          new_remaining = max(0, new_remaining - 1)
          continue
        if raw_line.startswith("\\"):
          continue
        old_remaining = 0
        new_remaining = 0
      if raw_line.startswith("@@ "):
        match = cls._HUNK_RANGE_RE.match(raw_line)
        if match:
          old_remaining = (
              int(match.group(2)) if match.group(2) is not None else 1
          )
          new_remaining = (
              int(match.group(4)) if match.group(4) is not None else 1
          )
        continue
      if raw_line.startswith(("--- ", "+++ ")):
        parsed = cls._strip_diff_header_path(raw_line[4:])
        if parsed:
          paths.add(parsed)
      elif raw_line.startswith(
          ("rename from ", "rename to ", "copy from ", "copy to ")
      ):
        parsed = cls._strip_diff_header_path(
            raw_line.split(" ", 2)[2], strip_prefix=False
        )
        if parsed:
          paths.add(parsed)
    return frozenset(paths)

  @classmethod
  def _extract_changed_lines(
      cls,
      patch: str,
      hunks: Sequence[SuggestionHunk],
      touched_paths: frozenset[str] = frozenset(),
  ) -> dict[str, set[int]]:
    """Extracts 1-based HEAD line numbers per file for overlap detection."""
    by_file: dict[str, set[int]] = {}
    for hunk in hunks:
      if hunk.path and hunk.start_line > 0 and hunk.end_line >= hunk.start_line:
        by_file.setdefault(hunk.path, set()).update(
            range(hunk.start_line, hunk.end_line + 1)
        )
    single_touched = (
        normalize_repo_relative_path(next(iter(touched_paths)))
        if len(touched_paths) == 1
        else ""
    )
    current_path = single_touched
    old_remaining = 0
    new_remaining = 0
    for raw_line in (patch or "").split("\n"):
      if raw_line.startswith("diff --git "):
        current_path = single_touched
        old_remaining = 0
        new_remaining = 0
        continue
      if old_remaining > 0 or new_remaining > 0:
        if raw_line.startswith(" "):
          old_remaining = max(0, old_remaining - 1)
          new_remaining = max(0, new_remaining - 1)
        elif raw_line.startswith("-"):
          old_remaining = max(0, old_remaining - 1)
        elif raw_line.startswith("+"):
          new_remaining = max(0, new_remaining - 1)
        elif raw_line.startswith("\\"):
          continue
        else:
          old_remaining = 0
          new_remaining = 0
        if old_remaining > 0 or new_remaining > 0:
          continue
        # Only fall through if this non-hunk line ended the hunk early.
        if raw_line.startswith((" ", "-", "+")):
          continue
      if raw_line.startswith(("--- ", "+++ ")):
        if not single_touched:
          parsed = cls._strip_diff_header_path(raw_line[4:])
          if parsed:
            current_path = parsed
        if current_path:
          by_file.setdefault(current_path, set())
      elif raw_line.startswith("@@ ") and current_path:
        match = cls._HUNK_RANGE_RE.match(raw_line)
        if match:
          start = int(match.group(1))
          count = int(match.group(2)) if match.group(2) is not None else 1
          new_count = int(match.group(4)) if match.group(4) is not None else 1
          old_remaining = count
          new_remaining = new_count
          end = start if count == 0 else start + count - 1
          by_file.setdefault(current_path, set()).update(
              range(max(start, 1), max(end, 1) + 1)
          )
    return {k: v for k, v in by_file.items() if k}

  @staticmethod
  def _lines_overlap(
      first: Mapping[str, set[int]], second: Mapping[str, set[int]]
  ) -> bool:
    """Returns True when two file-to-line maps share at least one line."""
    return any(
        bool(lines & second.get(path, set())) for path, lines in first.items()
    )

  def _parse_fix_hunks(
      self, diff_text: str, touched_paths: frozenset[str]
  ) -> tuple[list[SuggestionHunk], list[str]]:
    """Parses a unified diff into suggestion hunks and structural blockers."""
    normalized_diff = diff_text
    lines = diff_text.splitlines()
    if (
        not any(line.startswith("diff --git ") for line in lines)
        and len(touched_paths) == 1
    ):
      only_path = next(iter(touched_paths))
      header_lines = [f"diff --git a/{only_path} b/{only_path}"]
      if any(line.startswith("--- /dev/null") for line in lines):
        header_lines.append("new file mode 100644")
      normalized_diff = "\n".join(header_lines) + "\n" + diff_text
    return parse_patch_to_suggestions(
        str(self.config.workspace_dir), normalized_diff
    )

  def _post_fix_remediation(
      self,
      finding: Finding | None,
      diff: str,
      head_aligned: bool,
      *,
      finding_index: int = 1,
      posted_fixes: list[_PostedFix] | None = None,
  ) -> str:
    """Posts a Tier 1 suggestion or downgraded Tier 2 patch comment.

    Returns:
      Canonical summary cell status (`CELL_SUGGESTED` or `CELL_PATCH`).
    """
    fid = finding.finding_id if finding else "unknown"
    diff_text = diff or ""
    has_valid_path = bool(finding and finding.file_path)
    touched_paths = self._extract_diff_paths(diff_text)
    hunks, blockers = self._parse_fix_hunks(diff_text, touched_paths)
    has_fence = any(
        contains_code_fence(line)
        for hunk in hunks
        for line in hunk.replacement_lines
    )
    lines_by_file = self._extract_changed_lines(
        diff_text, hunks, touched_paths
    )

    tracked = posted_fixes if posted_fixes is not None else []
    overlapping = [
        prev
        for prev in tracked
        if self._lines_overlap(lines_by_file, prev.lines_by_file)
    ]
    overlap_note = (
        same_lines_note([(prev.index, prev.url) for prev in overlapping])
        if overlapping
        else ""
    )

    all_paths = set(touched_paths)
    all_paths.update(h.path for h in hunks if h.path)
    is_multi_file = len(all_paths) > 1
    if finding and finding.file_path:
      all_paths.add(finding.file_path)
    is_protected = any(is_protected_config_path(p) for p in all_paths)

    tier1_eligible = (
        not is_protected
        and not is_multi_file
        and head_aligned
        and has_valid_path
        and not blockers
        and len(hunks) == 1
        and hunks[0].end_line > 0
        and not has_fence
    )
    if tier1_eligible:
      hunk = hunks[0]
      replacement = (
          "\n".join(hunk.replacement_lines)
          + ("\n" if hunk.replacement_lines else "")
      )
      start_line = hunk.start_line if hunk.start_line < hunk.end_line else None
      target_path = hunk.path or (finding.file_path if finding else "")
      suggested_edit = SuggestedEdit(
          finding_id=fid,
          patch=diff_text,
          file_path=target_path or None,
          line=hunk.end_line,
          start_line=start_line,
          summary=format_suggestion_summary(
              finding, overlap_note=overlap_note
          ),
          replacement=replacement,
      )
    else:
      if not has_valid_path:
        downgrade_reason = "missing file path for remediation target"
      elif is_protected:
        downgrade_reason = "modifies protected CI or CodeMender configuration"
      elif has_fence:
        downgrade_reason = "code fence markers in remediation patch"
      elif not head_aligned:
        downgrade_reason = (
            "local workspace commit does not match PR head SHA"
        )
      elif is_multi_file:
        downgrade_reason = "remediation modifies multiple files"
      elif blockers:
        downgrade_reason = "; ".join(blockers)
      elif len(hunks) > 1:
        downgrade_reason = "remediation spans multiple diff hunks"
      else:
        downgrade_reason = (
            "remediation diff could not be anchored as an inline suggestion"
        )

      if has_valid_path and finding and finding.file_path:
        target_path = normalize_repo_relative_path(finding.file_path)
      elif hunks:
        target_path = hunks[0].path
      elif len(touched_paths) == 1:
        target_path = normalize_repo_relative_path(next(iter(touched_paths)))
      else:
        target_path = ""

      can_attach_file = has_valid_path and bool(target_path)
      anchor_line: int | None = None
      if (
          can_attach_file
          and head_aligned
          and not has_fence
          and finding is not None
          and finding.start_line is not None
          and finding.start_line > 0
      ):
        anchor_line = finding.start_line

      suggested_edit = SuggestedEdit(
          finding_id=fid,
          patch=diff_text,
          file_path=target_path if can_attach_file else None,
          line=anchor_line,
          start_line=None,
          summary=format_downgraded_patch_summary(
              finding, downgrade_reason, overlap_note=overlap_note
          ),
          replacement=None,
      )

    posted = self.host.post_suggestion(suggested_edit)
    posted_url = posted.url if posted is not None else ""
    posted_cid = posted.comment_id if posted is not None else ""
    if posted_url:
      self._cell_urls[fid] = posted_url
    for prev in overlapping:
      if prev.comment_id:
        reply_body = same_lines_note([(finding_index, posted_url)])
        try:
          self.host.reply_to_comment(prev.comment_id, reply_body)
        except RepoHostError as e:
          logger.warning(
              "Could not post overlap reply to comment %s for finding %s: %s",
              prev.comment_id,
              fid,
              e,
          )
    if posted_fixes is not None:
      posted_fixes.append(
          self._PostedFix(
              index=finding_index,
              lines_by_file=lines_by_file,
              url=posted_url,
              comment_id=posted_cid,
          )
      )
    return (
        CELL_SUGGESTED
        if (posted is not None and posted.kind == "suggestion")
        else CELL_PATCH
    )

  def _fail_find(
      self,
      err: str,
      *,
      gate_description: str | None = None,
      finding_ids: list[str] | None = None,
      findings: list[Finding] | None = None,
      set_gate: bool = True,
  ) -> WorkflowFindOutcome:
    """Publishes an ERROR security gate (when enabled) and returns ERROR."""
    if set_gate and self.config.fail_on_findings:
      description = (
          gate_description
          if gate_description is not None
          else f"CodeMender: Scan execution failed: {err}"
      )
      self.host.set_security_gate(
          SecurityGate(
              state=SecurityGateState.ERROR,
              description=description,
          )
      )
    gate_state = (
        SecurityGateState.ERROR if self.config.fail_on_findings else None
    )
    return WorkflowFindOutcome(
        status=FindStatus.ERROR,
        finding_ids=list(finding_ids) if finding_ids is not None else [],
        findings=list(findings) if findings is not None else [],
        gate_state=gate_state,
        error=err,
    )

  def _finish_actionable_find(
      self,
      unique_findings: list[Finding],
      unique_finding_ids: list[str],
      *,
      include_remediation_suffix: bool = True,
  ) -> WorkflowFindOutcome:
    """Publishes a FAILURE security gate (when enabled) and returns outcome."""
    has_remediation = include_remediation_suffix and any(
        self._cell_statuses.get(f.finding_id) in (CELL_SUGGESTED, CELL_PATCH)
        for f in unique_findings
    )
    suffix = " (remediations suggested)" if has_remediation else ""
    if self.config.fail_on_findings:
      self.host.set_security_gate(
          SecurityGate(
              state=SecurityGateState.FAILURE,
              description=(
                  f"CodeMender: {len(unique_findings)} security finding(s)"
                  f" detected{suffix}"
              ),
          )
      )
    gate_state = (
        SecurityGateState.FAILURE if self.config.fail_on_findings else None
    )
    return WorkflowFindOutcome(
        status=FindStatus.ACTIONABLE,
        finding_ids=unique_finding_ids,
        findings=unique_findings,
        gate_state=gate_state,
    )

  def _process_fix_outcome(
      self,
      *,
      fp: str,
      finding: Finding | None,
      fix_outcome: FixOutcome,
      head_aligned: bool,
      finding_index: int,
      posted_fixes: list[_PostedFix],
  ) -> None:
    """Processes one worker `FixOutcome` with per-finding fault isolation."""
    try:
      if fix_outcome.ok and (fix_outcome.diff or "").strip():
        self._cell_statuses[fp] = self._post_fix_remediation(
            finding,
            fix_outcome.diff,
            head_aligned,
            finding_index=finding_index,
            posted_fixes=posted_fixes,
        )
      elif self._is_clean_no_fix(fix_outcome):
        self._cell_statuses[fp] = CELL_NO_FIX
      else:
        self._cell_statuses[fp] = CELL_FAILED
    except Exception as fix_err:  # pylint: disable=broad-exception-caught
      logger.warning(
          "Failed to process remediation for finding %s: %s", fp, fix_err
      )
      self._cell_statuses[fp] = CELL_FAILED

  def _upsert_progressive_summary(
      self, unique_findings: Sequence[Finding], finding_id: str
  ) -> None:
    """Updates the sticky summary after one finding (isolated best-effort)."""
    try:
      self.host.upsert_summary(
          self.render_summary(unique_findings, self._rendered_cell_statuses())
      )
    except Exception as sum_err:  # pylint: disable=broad-exception-caught
      logger.warning(
          "Could not update progressive summary after finding %s: %s",
          finding_id,
          sum_err,
      )

  def _abort_fixes(
      self, unique_findings: Sequence[Finding], err: Exception
  ) -> None:
    """Stops launcher workers and marks remaining working findings failed."""
    try:
      self.launcher.stop()
    except Exception as stop_err:  # pylint: disable=broad-exception-caught
      logger.warning(
          "Error stopping launcher after fix failure: %s", stop_err
      )
    for fid in list(self._cell_statuses.keys()):
      if self._cell_statuses[fid] in (CELL_WORKING, "Pending"):
        self._cell_statuses[fid] = CELL_FAILED
    try:
      self.host.upsert_summary(
          self.render_summary(
              unique_findings,
              self._rendered_cell_statuses(),
              error=f"Scan execution failed: {err}",
          )
      )
    except Exception as sum_err:  # pylint: disable=broad-exception-caught
      logger.warning(
          "Error updating summary after fix failure: %s", sum_err
      )

  def _cancelled_find_outcome(
      self,
      *,
      finding_ids: list[str] | None = None,
      findings: list[Finding] | None = None,
  ) -> WorkflowFindOutcome:
    """Returns a cancelled ERROR outcome without overwriting the gate."""
    return self._fail_find(
        "Scan interrupted or cancelled.",
        finding_ids=finding_ids,
        findings=findings,
        set_gate=False,
    )

  def _execute_fixes(
      self,
      unique_findings: list[Finding],
      unique_finding_ids: list[str],
      novel_findings: Sequence[Finding],
      fp_to_task_id: Mapping[str, str],
      task_to_fp: Mapping[str, str],
      head_aligned: bool,
  ) -> WorkflowFindOutcome | None:
    """Dispatches bounded-parallel fixes; returns ERROR outcome on abort."""
    if self._cancelled:
      return self._cancelled_find_outcome(
          finding_ids=unique_finding_ids,
          findings=unique_findings,
      )
    novel_task_ids = [
        fp_to_task_id.get(f.finding_id, f.finding_id) for f in novel_findings
    ]
    findings_by_id = {f.finding_id: f for f in unique_findings}
    finding_indices = {
        f.finding_id: idx for idx, f in enumerate(unique_findings, start=1)
    }
    posted_fixes: list[Workflow._PostedFix] = []

    try:
      fix_generator = self.launcher.fix(
          finding_ids=novel_task_ids,
          max_workers=self.config.max_parallel,
      )
      for fix_outcome in fix_generator:
        if self._cancelled:
          return self._cancelled_find_outcome(
              finding_ids=unique_finding_ids,
              findings=unique_findings,
          )
        fp = task_to_fp.get(fix_outcome.finding_id, fix_outcome.finding_id)
        self._process_fix_outcome(
            fp=fp,
            finding=findings_by_id.get(fp),
            fix_outcome=fix_outcome,
            head_aligned=head_aligned,
            finding_index=finding_indices.get(fp, 1),
            posted_fixes=posted_fixes,
        )
        if self._cancelled:
          return self._cancelled_find_outcome(
              finding_ids=unique_finding_ids,
              findings=unique_findings,
          )
        self._upsert_progressive_summary(unique_findings, fp)
      if self._cancelled:
        return self._cancelled_find_outcome(
            finding_ids=unique_finding_ids,
            findings=unique_findings,
        )
    except KeyboardInterrupt:
      self.cancel()
      return self._cancelled_find_outcome(
          finding_ids=unique_finding_ids,
          findings=unique_findings,
      )
    except Exception as e:  # pylint: disable=broad-exception-caught
      if self._cancelled:
        return self._cancelled_find_outcome(
            finding_ids=unique_finding_ids,
            findings=unique_findings,
        )
      logger.error("Error during parallel fix dispatch: %s", e)
      self._abort_fixes(unique_findings, e)
      return self._fail_find(
          str(e),
          finding_ids=unique_finding_ids,
          findings=unique_findings,
      )
    return None

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0002
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0003
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0005
  def run_find(self) -> WorkflowFindOutcome:
    """Orchestrates differential find and parallel remediation.

    Returns:
      `WorkflowFindOutcome` summarizing find status, findings, published
      security gate state, and any fatal error.
    """
    if self._cancelled:
      return self._cancelled_find_outcome()

    ctx = self.host.get_change_context()
    if (
        not ctx.change_id
        or not ctx.base_sha
        or not _HEX_SHA_PATTERN.match(ctx.base_sha)
        or not ctx.head_sha
        or not _HEX_SHA_PATTERN.match(ctx.head_sha)
    ):
      err = (
          "Invalid or missing change context: base_sha and head_sha must be"
          " valid hex commit hashes."
      )
      logger.error(
          "%s (base_sha=%r, head_sha=%r)", err, ctx.base_sha, ctx.head_sha
      )
      return self._fail_find(err)

    local_head = _get_workspace_head(self.config.workspace_dir)
    head_aligned = bool(
        local_head is not None and local_head.lower() == ctx.head_sha.lower()
    )

    if self._cancelled:
      return self._cancelled_find_outcome()

    if self.config.fail_on_findings:
      self.host.set_security_gate(
          SecurityGate(
              state=SecurityGateState.PENDING,
              description="CodeMender: Vulnerability scan in progress...",
          )
      )

    try:
      find_kwargs: dict[str, Any] = {
          "repo_dir": self.config.workspace_dir,
          "base_ref": ctx.base_sha,
          "diff_workers": self.config.diff_workers,
      }
      if self.config.find_diff_timeout_seconds is not None:
        find_kwargs["find_diff_timeout_seconds"] = (
            self.config.find_diff_timeout_seconds
        )
      find_outcome = self.launcher.find(**find_kwargs)
    except KeyboardInterrupt:
      self.cancel()
      return self._cancelled_find_outcome()
    except Exception as e:  # pylint: disable=broad-exception-caught
      if self._cancelled:
        return self._cancelled_find_outcome()
      logger.error("Find command failed or timed out: %s", e)
      return self._fail_find(str(e))

    if self._cancelled:
      return self._cancelled_find_outcome()

    if not find_outcome.ok:
      return self._fail_find(
          f"Find process failed with receipt: {find_outcome.receipt}"
      )

    reported_ids = list(find_outcome.finding_ids or [])
    try:
      sarif_doc = SarifDocument.from_dict(find_outcome.sarif_report)
      runs = sarif_doc.data.get("runs")
      if not runs:
        raise SarifError("SARIF report contains no runs.")
      if not all(isinstance(sarif_run, Mapping) for sarif_run in runs):
        raise SarifError("SARIF 'runs' entries must be JSON objects.")
      raw_findings = sarif_doc.to_findings()
    except SarifError as e:
      err = f"Failed to parse SARIF report: {e}"
      logger.error("%s", err)
      return self._fail_find(err, finding_ids=reported_ids)

    if reported_ids and len(raw_findings) < len(reported_ids):
      err = (
          f"Scan detected {len(reported_ids)} security finding(s)"
          f" but only {len(raw_findings)} parseable finding(s) were extracted"
          " from the SARIF report."
      )
      logger.error("%s", err)
      return self._fail_find(err, finding_ids=reported_ids)

    unique_findings, fp_to_task_id, task_to_fp = self._reconcile_findings(
        find_outcome, raw_findings
    )
    unique_finding_ids = [f.finding_id for f in unique_findings]
    self._active_findings = list(unique_findings)

    if not unique_findings:
      self._upsert_summary(self.render_summary([]))
      if self.config.fail_on_findings:
        self.host.set_security_gate(
            SecurityGate(
                state=SecurityGateState.SUCCESS,
                description="CodeMender: No security findings detected",
            )
        )
      gate_state = (
          SecurityGateState.SUCCESS if self.config.fail_on_findings else None
      )
      return WorkflowFindOutcome(
          status=FindStatus.CLEAN,
          finding_ids=[],
          findings=[],
          gate_state=gate_state,
      )

    initial_cell = CELL_WORKING if self.config.fix_enabled else CELL_NO_FIX
    self._cell_statuses = {
        f.finding_id: initial_cell for f in unique_findings
    }
    self._cell_urls = {}

    if not self.config.fix_enabled:
      self._upsert_summary(
          self.render_summary(unique_findings, self._rendered_cell_statuses())
      )
      return self._finish_actionable_find(
          unique_findings,
          unique_finding_ids,
          include_remediation_suffix=False,
      )

    novel_findings = self._deduplicate_findings(unique_findings)
    if self._cancelled:
      return self._cancelled_find_outcome(
          finding_ids=unique_finding_ids,
          findings=unique_findings,
      )
    self._upsert_summary(
        self.render_summary(unique_findings, self._rendered_cell_statuses())
    )
    if not novel_findings:
      return self._finish_actionable_find(unique_findings, unique_finding_ids)

    abort_outcome = self._execute_fixes(
        unique_findings=unique_findings,
        unique_finding_ids=unique_finding_ids,
        novel_findings=novel_findings,
        fp_to_task_id=fp_to_task_id,
        task_to_fp=task_to_fp,
        head_aligned=head_aligned,
    )
    if abort_outcome is not None:
      return abort_outcome

    return self._finish_actionable_find(unique_findings, unique_finding_ids)

  @staticmethod
  def _find_bot_verify_comments(
      existing_comments: Sequence[Comment],
      finding_id: str,
  ) -> tuple[Comment | None, Comment | None]:
    """Returns `(finding_comment, sticky_summary)` from trusted bot comments."""
    finding_matches: list[Comment] = []
    sticky_comment: Comment | None = None
    for comment in existing_comments:
      if not comment.is_bot_comment:
        continue
      body = comment.body or ""
      if sticky_comment is None and (
          comment.kind == "summary" or STICKY_SUMMARY_MARKER in body
      ):
        sticky_comment = comment
      tag_ids = [m.group(1) for m in FINDING_TAG_RE.finditer(body)]
      if comment.finding_id == finding_id or finding_id in tag_ids:
        finding_matches.append(comment)

    finding_comment: Comment | None = None
    for candidate in finding_matches:
      if candidate.kind in ("suggestion", "patch"):
        finding_comment = candidate
        break
    if finding_comment is None and finding_matches:
      finding_comment = finding_matches[0]
    return finding_comment, sticky_comment

  def _stage_verify_sarif(
      self,
      finding_id: str,
      sarif_data: Mapping[str, Any] | None,
  ) -> str:
    """Computes a cache-safe ID and stages finding SARIF into launcher cache."""
    if finding_id_error(finding_id) is None:
      cache_id = finding_id
    else:
      digest = hashlib.sha256(finding_id.encode("utf-8")).hexdigest()[:16]
      cache_id = f"verify_{digest}"

    cache = getattr(self.launcher, "cache", None)
    if cache is not None and sarif_data is not None:
      payload = json.dumps(dict(sarif_data), indent=2).encode("utf-8")
      with tempfile.TemporaryDirectory() as tmp_dir:
        sarif_path = Path(tmp_dir) / f"{cache_id}.sarif"
        sarif_path.write_bytes(payload)
        cache.put_finding(cache_id, sarif_path)
    return cache_id

  def _update_summary_dismissed(
      self,
      finding_id: str,
      *,
      existing_comments: Sequence[Comment] | None = None,
  ) -> None:
    """Marks the matching sticky summary row as dismissed (best-effort)."""
    if existing_comments is None:
      try:
        existing_comments = self.host.list_existing_comments()
      except RepoHostError as e:
        logger.warning(
            "Could not list existing comments to update summary for %s: %s",
            finding_id,
            e,
        )
        return

    finding_comment, sticky_comment = self._find_bot_verify_comments(
        existing_comments, finding_id
    )
    if sticky_comment is None or not sticky_comment.body:
      return

    finding_body = (
        (finding_comment.body or "") if finding_comment is not None else ""
    )
    row_index = extract_finding_index(finding_body)
    updated_summary = mark_summary_finding_dismissed(
        sticky_comment.body, finding_id, row_index=row_index
    )
    if updated_summary is None:
      return

    try:
      self.host.upsert_summary(updated_summary)
    except RepoHostError as e:
      logger.warning(
          "Could not update sticky summary to dismissed for %s: %s",
          finding_id,
          e,
      )

  def _hydrate_verify_sarif(
      self, finding_id: str
  ) -> tuple[Mapping[str, Any], Sequence[Comment] | None]:
    """Hydrates finding SARIF from `ArtifactStore` or trusted bot comments."""
    change_id = None
    try:
      ctx = self.host.get_change_context()
      change_id = ctx.change_id if ctx else None
    except RepoHostError as e:
      logger.warning(
          "Could not resolve change context during verify for %s: %s",
          finding_id,
          e,
      )

    sarif_data: Mapping[str, Any] | None = None
    if self.artifact_store is not None:
      try:
        sarif_data = self.artifact_store.get_finding_sarif(
            finding_id, change_id=change_id
        )
      except ArtifactStoreError as e:
        logger.warning(
            "Primary ArtifactStore lookup failed for finding %s: %s;"
            " falling back to trusted bot comments",
            finding_id,
            e,
        )
        sarif_data = None
      else:
        if not sarif_data:
          logger.warning(
              "ArtifactStore returned no SARIF for finding %s;"
              " falling back to trusted bot comments",
              finding_id,
          )
    else:
      logger.warning(
          "No ArtifactStore configured for finding %s;"
          " falling back to trusted bot comments",
          finding_id,
      )

    existing_comments: Sequence[Comment] | None = None
    if not sarif_data:
      try:
        existing_comments = self.host.list_existing_comments()
      except RepoHostError as e:
        logger.warning(
            "Could not list existing comments for SARIF fallback (%s): %s",
            finding_id,
            e,
        )
      finding_comment, sticky_comment = self._find_bot_verify_comments(
          existing_comments or (), finding_id
      )
      finding_body = (
          (finding_comment.body or "") if finding_comment is not None else ""
      )
      sticky_body = (
          (sticky_comment.body or "") if sticky_comment is not None else ""
      )
      sarif_data = reconstruct_finding_sarif(
          finding_id, finding_body, sticky_body
      )
    return sarif_data, existing_comments

  _VERIFY_VERDICTS: Mapping[
      str, tuple[VerifyStatus, str, VerifyReplyStatus, str | None]
  ] = {
      "DISMISSED": (
          VerifyStatus.DISMISSED,
          "DISMISSED",
          VerifyReplyStatus.DISMISSED,
          None,
      ),
      "VERIFIED": (
          VerifyStatus.VERIFIED,
          "VERIFIED",
          VerifyReplyStatus.VERIFIED,
          "Exploit reproduced on head",
      ),
      "OPEN": (
          VerifyStatus.OPEN,
          "OPEN",
          VerifyReplyStatus.OPEN,
          "Could not verify exploit",
      ),
  }

  def _fail_verify(
      self,
      comment_id: str,
      finding_id: str,
      err: str,
      *,
      reply_status: VerifyReplyStatus = VerifyReplyStatus.FAILED,
      tag_state: str | None = "failed",
      reply_reason: str | None = None,
      fallback_reply: str = "Verification failed.",
  ) -> WorkflowVerifyOutcome:
    """Posts a failure reply, emits dismissed=false, and returns ERROR."""
    display_fid = finding_id or "invalid"
    if reply_status is VerifyReplyStatus.CANCELLED and reply_reason is None:
      rendered = self.render_verify_reply(display_fid, reply_status)
    else:
      reason_arg = err if reply_reason is None else reply_reason
      rendered = (
          self.render_verify_reply(display_fid, reply_status, reason_arg)
          or fallback_reply
      )
    body = (
        f"{verify_tag(tag_state, finding_id)}\n{rendered}"
        if tag_state is not None
        else rendered
    )
    reply_posted = True
    try:
      self.host.reply_to_comment(comment_id, body)
    except RepoHostError as e:
      reply_posted = False
      logger.warning(
          "Could not post verify failure reply on comment %s for %s: %s",
          comment_id,
          finding_id,
          e,
      )
    self._safe_emit_ci_outputs({"dismissed": "false"})
    return WorkflowVerifyOutcome(
        status=VerifyStatus.ERROR,
        dismissed=False,
        finding_id=finding_id or "",
        error=err,
        reply_posted=reply_posted,
    )

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0010
  def run_verify(
      self,
      comment_id: str,
      finding_id: str,
      *,
      verify_reply_id: str | None = None,
  ) -> WorkflowVerifyOutcome:
    """Runs on-demand verification for a finding on a comment thread.

    Args:
      comment_id: Identifier of the thread or triggering comment to reply to.
      finding_id: Safe identifier of the finding to re-verify on head.
      verify_reply_id: Optional comment ID of an in-progress lock reply already
        posted during `run_preflight()`. When provided, skips posting a second
        in-progress acknowledgment and eyes reaction.

    Returns:
      `WorkflowVerifyOutcome` recording verification verdict, `dismissed` flag,
      and optional reason or error.
    """
    if not comment_id:
      self._safe_emit_ci_outputs({"dismissed": "false"})
      return WorkflowVerifyOutcome(
          status=VerifyStatus.ERROR,
          dismissed=False,
          finding_id=finding_id or "",
          error="Missing required comment_id for verification.",
          reply_posted=False,
      )

    if not finding_id or not _FINDING_ID_PATTERN.match(finding_id):
      err = (
          f"Invalid finding_id {finding_id!r}: must match safe finding"
          " identifier pattern."
      )
      return self._fail_verify(
          comment_id, finding_id or "", err, tag_state=None
      )

    if not (verify_reply_id or "").strip():
      try:
        self.host.add_reaction(comment_id, "eyes")
      except Exception as e:  # pylint: disable=broad-exception-caught
        logger.debug("Could not add reaction to comment %s: %s", comment_id, e)

      try:
        self.host.reply_to_comment(
            comment_id,
            f"{verify_tag('in-progress', finding_id)}\n"
            + self.render_verify_reply(
                finding_id, VerifyReplyStatus.IN_PROGRESS
            ),
        )
      except RepoHostError as e:
        logger.error(
            "Could not post in-progress verify reply on comment %s for %s: %s",
            comment_id,
            finding_id,
            e,
        )
        self._safe_emit_ci_outputs({"dismissed": "false"})
        return WorkflowVerifyOutcome(
            status=VerifyStatus.ERROR,
            dismissed=False,
            finding_id=finding_id,
            error=f"Failed to post verification acknowledgment: {e}",
            reply_posted=False,
        )

    try:
      sarif_data, existing_comments = self._hydrate_verify_sarif(finding_id)
    except KeyboardInterrupt:
      self.launcher.stop()
      return self._fail_verify(
          comment_id,
          finding_id,
          "Verification cancelled.",
          reply_status=VerifyReplyStatus.CANCELLED,
      )
    except Exception as e:
      logger.error(
          "Unexpected error hydrating SARIF for %s: %s", finding_id, e
      )
      self._fail_verify(
          comment_id,
          finding_id,
          str(e),
          fallback_reply="Verification failed.",
      )
      raise

    verify_outcome: VerifyOutcome | None = None
    try:
      cache_id = self._stage_verify_sarif(finding_id, sarif_data)
      outcomes = self.launcher.verify(
          repo_dir=self.config.workspace_dir,
          finding_ids=[cache_id],
          max_workers=1,
      )
      verify_outcome = next(iter(outcomes), None)
    except KeyboardInterrupt:
      self.launcher.stop()
      return self._fail_verify(
          comment_id,
          finding_id,
          "Verification cancelled.",
          reply_status=VerifyReplyStatus.CANCELLED,
      )
    except Exception as e:  # pylint: disable=broad-exception-caught
      logger.error("Launcher error during verification: %s", e)
      return self._fail_verify(
          comment_id,
          finding_id,
          str(e),
          fallback_reply="Verification failed.",
      )

    if verify_outcome is None or not verify_outcome.ok:
      err = (
          (verify_outcome.error if verify_outcome is not None else "")
          or "Verification worker failed"
      )
      return self._fail_verify(
          comment_id,
          finding_id,
          err,
          fallback_reply="Verification worker failed.",
      )

    dismiss_reason = (verify_outcome.dismiss_reason or "").strip()
    status_str = (verify_outcome.status or "").upper()
    verdict_spec = self._VERIFY_VERDICTS.get(status_str)
    if verdict_spec is None:
      return self._fail_verify(
          comment_id,
          finding_id,
          f"Unexpected status: {status_str}",
          reply_reason=f"Status: {status_str}",
          fallback_reply="Unexpected verification status.",
      )

    verify_status, tag_status, reply_status, default_reason = verdict_spec
    reason = dismiss_reason or default_reason
    dismissed = verify_status == VerifyStatus.DISMISSED
    try:
      self.host.reply_to_comment(
          comment_id,
          f"{verify_tag('done', finding_id, tag_status)}\n"
          + self.render_verify_reply(finding_id, reply_status, reason=reason),
      )
    except RepoHostError as e:
      logger.error(
          "Could not post verify verdict reply on comment %s for %s: %s",
          comment_id,
          finding_id,
          e,
      )
      self._safe_emit_ci_outputs({"dismissed": "false"})
      return WorkflowVerifyOutcome(
          status=VerifyStatus.ERROR,
          dismissed=False,
          finding_id=finding_id,
          error=f"Failed to post verification reply: {e}",
          reply_posted=False,
      )
    if dismissed:
      self._update_summary_dismissed(
          finding_id, existing_comments=existing_comments
      )
    self._safe_emit_ci_outputs({"dismissed": "true" if dismissed else "false"})
    return WorkflowVerifyOutcome(
        status=verify_status,
        dismissed=dismissed,
        finding_id=finding_id,
        reason=reason,
    )

  @staticmethod
  def _collect_verify_tags(
      existing: Sequence[Comment],
  ) -> dict[str, list[_VerifyTagEntry]]:
    """Extracts and chronologically sorts active trusted bot verify tags."""
    per_finding_events: dict[str, list[_VerifyTagEntry]] = {}
    for idx, comment in enumerate(existing):
      if not comment.is_bot_comment or comment.outdated:
        continue
      body = comment.body or ""
      ts = _parse_comment_timestamp(comment, prefer_updated=False)
      for tag_idx, match in enumerate(VERIFY_TAG_RE.finditer(body)):
        state = match.group(1)
        fid = match.group(2)
        status = (match.group(3) or "").strip()
        per_finding_events.setdefault(fid, []).append(
            _VerifyTagEntry(
                timestamp=ts,
                comment_index=idx,
                tag_index=tag_idx,
                comment=comment,
                state=state,
                status=status,
            )
        )

    for entries in per_finding_events.values():
      if all(entry.timestamp is not None for entry in entries):
        entries.sort(
            key=lambda e: (e.timestamp, e.comment_index, e.tag_index)
        )
    return per_finding_events

  def _reject_preflight(self, reason: str) -> PreflightOutcome:
    """Emits `should_run=false` CI output and returns a rejected outcome."""
    self._safe_emit_ci_outputs({"should_run": "false"})
    return PreflightOutcome(should_run=False, reason=reason)

  def _notify_preflight_rejection(
      self, event: TriggerEvent, body: str
  ) -> None:
    """Best-effort eyes reaction and thread reply on preflight rejection."""
    if event.comment_id:
      try:
        self.host.add_reaction(event.comment_id, "eyes")
      except RepoHostError as e:
        logger.warning(
            "Could not add reaction to comment %s: %s",
            event.comment_id,
            e,
        )
    reply_target = event.parent_comment_id or event.comment_id
    if reply_target:
      try:
        self.host.reply_to_comment(reply_target, body)
      except RepoHostError as e:
        logger.warning(
            "Could not post preflight notice reply on %s: %s",
            reply_target,
            e,
        )

  @staticmethod
  def _build_in_progress_tag(finding_id: str) -> str | None:
    """Returns a validated `in-progress` verify tag for `finding_id`."""
    try:
      candidate_tag = verify_tag("in-progress", finding_id)
    except ValueError:
      return None
    if (
        finding_id != finding_id.strip()
        or not VERIFY_TAG_RE.fullmatch(candidate_tag)
    ):
      return None
    return candidate_tag

  def _check_preflight_locks(
      self, event: TriggerEvent, existing: Sequence[Comment]
  ) -> tuple[PreflightOutcome | None, str | None]:
    """Evaluates parent trust, completed verdicts, and active verify locks."""
    resolved_finding_id = event.finding_id
    check_parent_trust = bool(
        event.parent_comment_id and event.parent_is_trusted_bot is None
    )
    if check_parent_trust:
      parent_comment = next(
          (c for c in existing if c.comment_id == event.parent_comment_id),
          None,
      )
      parent_fid = (
          parent_comment.finding_id if parent_comment is not None else None
      )
      if not parent_fid and parent_comment is not None and parent_comment.body:
        tag_match = formatting.FINDING_TAG_RE.search(parent_comment.body)
        if tag_match:
          parent_fid = tag_match.group(1)
      if (
          parent_comment is None
          or not parent_comment.is_bot_comment
          or parent_comment.kind in ("summary", "reply")
          or not parent_fid
          or (event.finding_id and parent_fid != event.finding_id)
      ):
        return (
            self._reject_preflight(
                "Parent comment is not a trusted CodeMender finding thread"
            ),
            None,
        )
      if resolved_finding_id is None:
        resolved_finding_id = parent_fid

    if not resolved_finding_id:
      return None, None

    if self._build_in_progress_tag(resolved_finding_id) is None:
      return (
          self._reject_preflight(
              f"Invalid finding_id: {resolved_finding_id!r}"
          ),
          None,
      )

    per_finding_events = self._collect_verify_tags(existing)
    ttl_seconds = self.config.verify_lock_ttl_seconds
    target_entries = per_finding_events.get(resolved_finding_id, [])
    if target_entries:
      latest = target_entries[-1]
      if latest.state == "in-progress":
        if _is_fresh_lock(latest.comment, ttl_seconds):
          return (
              self._reject_preflight(
                  "Verification already in-progress for finding"
                  f" {resolved_finding_id}"
              ),
              None,
          )
        logger.info(
            "Recovering stale in-progress verification lock for finding"
            " %s (comment %s)",
            resolved_finding_id,
            latest.comment.comment_id,
        )
      done_entry = next(
          (entry for entry in reversed(target_entries) if entry.state == "done"),
          None,
      )
      if done_entry is not None:
        status_label = (
            formatting.sanitize_line(done_entry.status or "DONE", limit=20)
            .replace("`", "'")
            .strip()
            or "DONE"
        )
        linked = formatting.format_cell_link(
            "this comment", done_entry.comment.url
        )
        link = linked if linked != "this comment" else "an earlier comment"
        self._notify_preflight_rejection(
            event,
            f"ℹ️ This finding was already verified (`{status_label}`) in"
            f" {link}.",
        )
        return (
            self._reject_preflight(
                f"Finding {resolved_finding_id} already verified"
                f" ({status_label})"
            ),
            None,
        )

    active_locks = sum(
        1
        for entries in per_finding_events.values()
        if entries[-1].state == "in-progress"
        and _is_fresh_lock(entries[-1].comment, ttl_seconds)
    )
    if active_locks >= self.config.max_concurrent_verifies:
      self._notify_preflight_rejection(
          event,
          "⚠️ Maximum concurrent verifications"
          f" ({self.config.max_concurrent_verifies}) reached on this change."
          " Please wait for an active verification to finish and try again.",
      )
      return (
          self._reject_preflight(
              "Maximum concurrent verifications"
              f" ({self.config.max_concurrent_verifies}) reached on this change"
          ),
          None,
      )
    return None, resolved_finding_id

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0008
  def run_preflight(self, event: TriggerEvent) -> PreflightOutcome:
    """Evaluates webhook event authorization and concurrency guards.

    Args:
      event: Inbound `TriggerEvent` describing the triggering comment and actor.

    Returns:
      `PreflightOutcome` indicating whether downstream verification should run,
      along with a reason and optional lock reply comment ID.
    """
    if event.is_fork:
      return self._reject_preflight("Untrusted fork execution rejected")

    actor = (event.actor or "").lower()
    if actor.endswith("[bot]") or actor.startswith("bot-"):
      return self._reject_preflight("Bot trigger rejected to prevent loops")

    role = (event.actor_association or "").upper()
    if role not in _AUTHORIZED_ROLES:
      return self._reject_preflight(
          f"Unauthorized actor role: {role or 'NONE'}"
      )

    if event.comment_body is not None and not _has_verify_command(
        event.comment_body
    ):
      return self._reject_preflight(
          "Comment does not contain a verify command"
      )

    if event.parent_is_trusted_bot is False:
      return self._reject_preflight(
          "Parent comment is not a trusted CodeMender finding thread"
      )

    resolved_finding_id = event.finding_id
    in_progress_tag: str | None = None
    if resolved_finding_id is not None:
      in_progress_tag = self._build_in_progress_tag(resolved_finding_id)
      if in_progress_tag is None:
        return self._reject_preflight(
            f"Invalid finding_id: {resolved_finding_id!r}"
        )

    check_parent_trust = bool(
        event.parent_comment_id and event.parent_is_trusted_bot is None
    )
    if resolved_finding_id or check_parent_trust:
      try:
        existing = self.host.list_existing_comments()
      except RepoHostError as e:
        logger.warning(
            "Could not check existing comments in preflight: %s", e
        )
        return self._reject_preflight(
            f"Could not verify existing comments: {e}"
        )
      rejection, resolved_finding_id = self._check_preflight_locks(
          event, existing
      )
      if rejection is not None:
        return rejection
      if resolved_finding_id is not None and in_progress_tag is None:
        in_progress_tag = self._build_in_progress_tag(resolved_finding_id)

    if event.comment_id:
      try:
        self.host.add_reaction(event.comment_id, "eyes")
      except RepoHostError as e:
        logger.warning(
            "Could not add reaction to comment %s: %s",
            event.comment_id,
            e,
        )

    reply_target = event.parent_comment_id or event.comment_id
    verify_reply_id: str | None = None
    if resolved_finding_id and reply_target and in_progress_tag is not None:
      in_progress_text = self.render_verify_reply(
          resolved_finding_id, VerifyReplyStatus.IN_PROGRESS
      )
      lock_body = f"{in_progress_tag}\n{in_progress_text}"
      try:
        reply = self.host.reply_to_comment(reply_target, lock_body)
      except RepoHostError as e:
        logger.warning(
            "Could not post verification lock reply on %s: %s",
            reply_target,
            e,
        )
        return self._reject_preflight(
            f"Could not acquire verification lock: {e}"
        )
      if reply is not None:
        verify_reply_id = reply.comment_id or None

    outputs: dict[str, str] = {"should_run": "true"}
    if verify_reply_id:
      outputs["verify_reply_id"] = verify_reply_id
    self._safe_emit_ci_outputs(outputs)
    return PreflightOutcome(
        should_run=True,
        reason="Authorized review comment trigger",
        verify_reply_id=verify_reply_id,
    )

  def _safe_emit_ci_outputs(self, outputs: Mapping[str, Any]) -> None:
    """Emits CI outputs after validating keys and values against injection."""
    if not isinstance(outputs, Mapping):
      raise InvalidOutputError(
          "CI outputs must be a mapping of key-value pairs"
      )
    sanitized: dict[str, str] = {}
    for k, v in outputs.items():
      if not isinstance(k, str) or not OUTPUT_KEY_PATTERN.match(k):
        raise InvalidOutputError(f"Invalid CI output key name: {k!r}")
      if not isinstance(v, (str, int, float, bool)):
        raise InvalidOutputError(
            f"Invalid CI output value for {k!r}: expected primitive string,"
            f" number, or boolean, got {type(v).__name__}"
        )
      val_str = "true" if v is True else ("false" if v is False else str(v))
      if any(
          c not in ("\n", "\r", "\t") and (ord(c) < 32 or ord(c) == 127)
          for c in val_str
      ):
        raise InvalidOutputError(
            f"CI output value for {k!r} contains control characters"
        )
      sanitized[k] = val_str
    self.host.emit_ci_outputs(sanitized)


# ---------------------------------------------------------------------------
# Shared CI Composition Helpers (Cloud Run, Artifact Export & Signal Handling)
# ---------------------------------------------------------------------------


# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0001
# Governing: docs/openspec/specs/tech/components/runner-attribution/spec.md#req-0002
def create_cloudrun_launcher(
    *,
    project: str,
    bucket: str,
    job_name: str,
    region: str,
    cache: ArtifactCache,
    log_level: str = "info",
    max_parallel: int = DEFAULT_MAX_PARALLEL,
    team_id: str | None = None,
    models: ModelConfig | None = None,
) -> Launcher:
  """Builds a `CloudRunLauncher` backed by `cache` with lazy SDK imports.

  `team_id` is the caller's `CM_TEAM_ID` to set on each execution: `None`
  forwards nothing, and `""` forwards an empty value, which removes the
  identifier. `models` configures optional per-mode and global `CM_MODEL`
  overrides resolved per task.
  """
  # Lazy-import Cloud Run SDK so local Docker mode works without [cloudrun].
  from launcher.cloudrun import (  # pylint: disable=g-import-not-at-top
      CloudRunClient,
      CloudRunConfig,
      CloudRunLauncher,
  )

  config = CloudRunConfig(
      project=project,
      bucket=bucket,
      job_name=job_name,
      region=region,
      team_id=team_id,
  )
  client = CloudRunClient(config)
  return CloudRunLauncher(
      client=client,
      log_level=log_level,
      cache=cache,
      config=LauncherConfig(
          max_parallel=max_parallel,
          models=models if models is not None else ModelConfig(),
      ),
  )


def write_artifact_bytes(
    out_root: Path, rel_path: str, data: bytes
) -> None:
  """Safely writes artifact bytes inside `out_root` without symlink escape."""
  if out_root.is_symlink():
    raise ValueError(f"Refusing symlinked artifact directory: {out_root}")
  parts = Path(rel_path).parts
  if not parts or rel_path.endswith(("/", "\\")):
    raise ValueError(f"Unsafe relative artifact path: {rel_path!r}")
  resolved_root = out_root.resolve()
  current = resolved_root
  for part in parts:
    if part in ("", ".", "..") or Path(part).is_absolute():
      raise ValueError(f"Unsafe relative artifact path: {rel_path!r}")
    current = current / part
    if current.is_symlink():
      raise ValueError(f"Refusing to write through symlink: {current}")
  resolved_target = current.resolve()
  if not resolved_target.is_relative_to(resolved_root):
    raise ValueError(f"Artifact path escapes out_dir: {rel_path!r}")
  current.parent.mkdir(parents=True, exist_ok=True)
  flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
  if hasattr(os, "O_NOFOLLOW"):
    flags |= os.O_NOFOLLOW
  fd = os.open(current, flags, 0o644)
  try:
    fh = os.fdopen(fd, "wb")
  except Exception:
    os.close(fd)
    raise
  with fh:
    fh.write(data)


def _export_cached_file(
    cache: ArtifactCache,
    out_root: Path,
    cache_key: str,
    relative_destination: str,
    *,
    skip_blank: bool = False,
) -> None:
  """Best-effort writes one cached artifact under `out_root` when present."""
  try:
    payload = cache.get_bytes(cache_key)
    if payload and (not skip_blank or payload.strip()):
      write_artifact_bytes(out_root, relative_destination, payload)
  except ArtifactNotFoundError:
    pass
  except (ArtifactCacheError, OSError, ValueError) as error:
    logger.warning("Could not export %s: %s", relative_destination, error)


# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0005
def export_scan_artifacts(
    cache: ArtifactCache | None,
    out_dir: str | Path | None,
) -> None:
  """Exports `report.sarif`, `report.md`, `findings/*.sarif`, `fixes/*.diff`."""
  if cache is None or not out_dir or not str(out_dir).strip():
    return
  out_root = Path(out_dir).expanduser()
  if out_root.is_symlink():
    logger.warning(
        "Refusing symlinked artifact output directory: %s", out_root
    )
    return
  try:
    out_root.mkdir(parents=True, exist_ok=True)
  except OSError as error:
    logger.warning("Could not create artifact output directory: %s", error)
    return

  for cache_key, relative_destination in (
      ("tasks/find/output/report.sarif", "report.sarif"),
      ("tasks/find/output/report.md", "report.md"),
  ):
    _export_cached_file(cache, out_root, cache_key, relative_destination)

  try:
    scan_meta = cache.get_scan_meta()
  except ArtifactNotFoundError as error:
    logger.debug("No scan metadata to export per-finding files: %s", error)
    return
  except ArtifactCacheError as error:
    logger.warning(
        "Could not read scan metadata to export per-finding files: %s",
        error,
    )
    return

  for finding_id in scan_meta.finding_ids:
    _export_cached_file(
        cache,
        out_root,
        f"findings/{finding_id}.sarif",
        f"findings/{finding_id}.sarif",
    )
    # Skip blank diffs because they indicate the fix produced no patch.
    _export_cached_file(
        cache,
        out_root,
        f"tasks/fix-{finding_id}/output/{finding_id}.diff",
        f"fixes/{finding_id}.diff",
        skip_blank=True,
    )


# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0005
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0007
def report_and_export_model_usage(
    launcher: Any,
    out_dir: str | Path | None,
    *,
    host: RepoHost | None = None,
    emit_github_annotations: bool = False,
) -> ModelUsageReport | None:
  """Best-effort logs, exports `models.json`, and emits CI model outputs.

  Never raises and never alters workflow exit codes.
  """
  try:
    report_fn = getattr(launcher, "model_usage_report", None)
    if not callable(report_fn):
      return None
    report = report_fn()
    if not isinstance(report, ModelUsageReport) or not report.has_records:
      return None

    summary = report.format_log_summary()
    if summary:
      logger.info("%s", summary)
    for warning in report.mismatch_warnings():
      logger.warning("%s", warning)
      if emit_github_annotations:
        print(f"::warning::{warning}")

    if out_dir and str(out_dir).strip():
      out_root = Path(out_dir).expanduser()
      if out_root.is_symlink():
        logger.warning(
            "Refusing symlinked artifact output directory for models.json: %s",
            out_root,
        )
      else:
        try:
          out_root.mkdir(parents=True, exist_ok=True)
          payload = (
              json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n"
          ).encode("utf-8")
          write_artifact_bytes(out_root, "models.json", payload)
        except (OSError, ValueError) as exc:
          logger.warning("Could not export models.json: %s", exc)

    if host is not None:
      try:
        models_used = ",".join(report.models_used)
        models_json = json.dumps(
            report.to_compact_dict(), separators=(",", ":"), sort_keys=True
        )
        host.emit_ci_outputs({
            "models_used": models_used,
            "models_json": models_json,
        })
      except Exception as exc:  # pylint: disable=broad-exception-caught
        logger.warning("Could not emit model usage CI outputs: %s", exc)

    return report
  except Exception as exc:  # pylint: disable=broad-exception-caught
    logger.debug("Best-effort model usage reporting skipped: %s", exc)
    return None


# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0006
@contextlib.contextmanager
def stop_on_signal() -> Iterator[None]:
  """Traps SIGINT/SIGTERM and raises KeyboardInterrupt once without I/O."""
  if threading.current_thread() is not threading.main_thread():
    yield
    return
  signalled: list[int] = []

  def handle(signum: int, frame: Any) -> None:
    del frame
    if not signalled:
      signalled.append(signum)
      raise KeyboardInterrupt

  previous = {
      sig: signal.signal(sig, handle) for sig in (signal.SIGINT, signal.SIGTERM)
  }
  try:
    yield
  finally:
    for sig, handler in previous.items():
      if handler is not None:
        signal.signal(sig, handler)
