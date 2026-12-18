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

# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0007
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0010
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0011
# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0008
# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0007
# Governing: docs/openspec/specs/tech/systems/codemender-runner/spec.md#req-0001
# Governing: docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md#req-0007

"""VCS-agnostic Markdown formatting, sanitization, and truncation helpers."""

from collections import defaultdict, deque
from collections.abc import Iterator, Mapping, Sequence
from enum import StrEnum
import re
from typing import Any

from codemender.cm import Finding
from codemender.sarif import SarifDocument, normalize_sarif_path

STICKY_SUMMARY_MARKER = "<!-- codemender-summary -->"
_FINDING_ID_TOKEN = r"(?:(?!--|\.\.)[A-Za-z0-9_.:-])+"
SAFE_FINDING_ID_RE = re.compile(rf"^{_FINDING_ID_TOKEN}\Z")
_VERIFY_STATUS_TOKEN_RE = re.compile(r"^[A-Za-z0-9_]+\Z")
FINDING_TAG_RE = re.compile(
    rf"<!-- codemender-finding:({_FINDING_ID_TOKEN}) -->"
)
VERIFY_TAG_RE = re.compile(
    r"<!-- codemender-verify:(in-progress|done|failed)"
    rf" finding:({_FINDING_ID_TOKEN})(?: status:([A-Za-z0-9_]+))? -->"
)

UNTESTED_NOTE = (
    "CodeMender made this fix on its own, without the other fixes on this"
    " change, and may not have built or tested it. Review it before you commit"
    " it."
)

DEFAULT_STATUS_DESCRIPTION_MAX_CHARACTERS = 140
MAX_FINDING_TITLE_LENGTH = 120
MAX_DESCRIPTION_LENGTH = 2000
MAX_COMMENT_HEADER_LENGTH = 2000

CELL_WORKING = "⏳ Working"
CELL_SUGGESTED = "✅ Suggested"
CELL_PATCH = "📎 Patch"
CELL_NO_FIX = "❌ No fix"
CELL_FAILED = "⚠️ Failed"
CELL_DISMISSED = "🚫 Dismissed"

SEVERITY_NOT_REPORTED = "Not reported"

_MARKDOWN_FENCE_PATTERN = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
_FENCE_RUN_PATTERN = re.compile(r"`{3,}|~{3,}")
_BACKTICK_RUN_PATTERN = re.compile(r"`+")
_UNSAFE_LINK_URL_CHARS = frozenset("()[]|<>@\"'\\ \t\n\r")
_LEADING_QUICK_ACTION_PATTERN = re.compile(r"^([\s>]*)/(\S)")
_MENTION_PATTERN = re.compile(r"(?<![A-Za-z0-9_])@(?=[A-Za-z0-9_])")
_DETAILS_TAG_PATTERN = re.compile(
    r"<(/?)details(?:\s+[^>]*)?>", re.IGNORECASE
)
_HTML_BLOCK_BLANK_LINE_END = re.compile(r"^\s*$")
_BLANK_LINE_SEPARATOR_RE = re.compile(r"\r?\n\s*\r?\n")
_PIPE_WITH_BACKSLASHES_RE = re.compile(r"(\\*)\|")
_CELL_LEADING_SLASH_RE = re.compile(r"^([\s>]*)/")
_GHA_FIX_HEADER_RE = re.compile(
    r"^[ \t]*\*\*CodeMender fix for finding (\d+):\*\*[ \t]+"
    r"([^\s·\n][^·\n]*)·[ \t]+`([^`\n]+)`[ \t]+·[ \t]+`([^`\n]+)`",
    re.MULTILINE,
)
_GHA_NUM_HEADER_RE = re.compile(
    r"^[ \t]*\*\*(\d+)\.[ \t]+([^\s`\n][^`\n]*)`([^`\n]+)`"
    r"[ \t]*(?:—|--|-)[ \t]*([^\s\n][^\n]*?)\*\*",
    re.MULTILINE,
)
_GHA_SIMPLE_NUM_RE = re.compile(
    r"^[ \t]*\*\*(\d+)\.[ \t]+[^\s*\n][^*\n]*\*\*", re.MULTILINE
)
_GENERIC_FIX_HEADER_RE = re.compile(
    r"^[ \t]*Fix for[ \t]+([^\s:]+)[ \t]*:[ \t]*([^\s\n][^\n]*)$",
    re.MULTILINE,
)
_TABLE_SEP_CELL_RE = re.compile(r"^:?-+:?\Z")
_MD_LINK_RE = re.compile(r"^\[([^\]]+)\]\([^)]*\)\Z")
_LINE_RANGE_RE = re.compile(r"^(\d+)(?:-(\d+))?\Z")

# CommonMark Type 6 block-level HTML tags.
# Note: <details> and <summary> are handled as Markdown container elements in
# GLFM (and by close_open_fences_and_details) rather than raw fence-suppressing
# HTML blocks.
_HTML_BLOCK_TYPE_6_START = re.compile(
    r"^ {0,3}</?(?:"
    r"address|article|aside|base|basefont|bquote|blockquote|body|caption|"
    r"center|col|colgroup|dd|dialog|dir|div|dl|dt|fieldset|"
    r"figcaption|figure|footer|form|frame|frameset|h[1-6]|head|header|hr|"
    r"html|iframe|legend|li|link|main|menu|menuitem|nav|noframes|ol|"
    r"optgroup|option|p|param|section|source|table|tbody|td|tfoot|"
    r"th|thead|title|tr|track|ul"
    r")(?:\s|/?>|$)",
    re.IGNORECASE,
)

# Type 7: complete open or closing tag on a line by itself
# (excluding details/summary).
_HTML_BLOCK_TYPE_7_START = re.compile(
    r"^ {0,3}(?:"
    r"<(?!/?(?:details|summary)\b)[A-Za-z][A-Za-z0-9-]*"
    r"(?:\s+[A-Za-z_:][A-Za-z0-9_.:-]*"
    r'(?:\s*=\s*(?:[^\s"\'=<>`]+|\'[^\']*\'|"[^"]*"))?)*'
    r"\s*/?>"
    r"|"
    r"</(?!details|summary\b)[A-Za-z][A-Za-z0-9-]*\s*>"
    r")\s*$",
    re.IGNORECASE,
)

_HTML_BLOCK_START_END: tuple[tuple[re.Pattern[str], re.Pattern[str]], ...] = (
    # Type 1: <script, <pre, <style, <textarea
    (
        re.compile(
            r"^ {0,3}<(?:script|pre|style|textarea)(?:[\s>]|$)", re.IGNORECASE
        ),
        re.compile(r"</(?:script|pre|style|textarea)\s*>", re.IGNORECASE),
    ),
    # Type 2: <!--
    (
        re.compile(r"^ {0,3}<!--"),
        re.compile(r"-->"),
    ),
    # Type 3: <?
    (
        re.compile(r"^ {0,3}<\?"),
        re.compile(r"\?>"),
    ),
    # Type 4: <![A-Za-z]
    (
        re.compile(r"^ {0,3}<![A-Za-z]"),
        re.compile(r">"),
    ),
    # Type 5: <![CDATA[
    (
        re.compile(r"^ {0,3}<!\[CDATA\["),
        re.compile(r"\]\]>"),
    ),
    # Type 6: HTML block tags
    (
        _HTML_BLOCK_TYPE_6_START,
        _HTML_BLOCK_BLANK_LINE_END,
    ),
    # Type 7: complete open or closing tag on a line by itself
    (
        _HTML_BLOCK_TYPE_7_START,
        _HTML_BLOCK_BLANK_LINE_END,
    ),
)
_NO_HTML_TRACKING = object()
_DEFAULT_TRUNCATION_NOTICE = (
    "\n\n---\n"
    "*⚠️ This comment was truncated because it exceeded the maximum"
    " character limit.*"
)


class VerifyReplyStatus(StrEnum):
  """Verification reply display states aligned with `cm verify` outcomes."""

  IN_PROGRESS = "IN_PROGRESS"
  VERIFIED = "VERIFIED"
  DISMISSED = "DISMISSED"
  OPEN = "OPEN"
  CANCELLED = "CANCELLED"
  FAILED = "FAILED"


def finding_tag(finding_id: str) -> str:
  """Returns the hidden HTML marker that tags a comment for `finding_id`.

  Accepts finding identifiers and SARIF fingerprints matching
  `[A-Za-z0-9_.:-]+` (including single hyphens such as `finding-001`), while
  rejecting `--`, `..`, whitespace, and HTML/path delimiters.

  Args:
    finding_id: Non-empty finding fingerprint or identifier without whitespace,
      `--`, `..`, or HTML comment delimiter characters.

  Returns:
    HTML comment marker `<!-- codemender-finding:<finding_id> -->`.

  Raises:
    ValueError: If `finding_id` is empty or contains unsafe characters.
  """
  cleaned_finding_id = (finding_id or "").strip()
  if not cleaned_finding_id or not SAFE_FINDING_ID_RE.match(cleaned_finding_id):
    raise ValueError(f"Invalid finding_id for tag: {finding_id!r}")
  return f"<!-- codemender-finding:{cleaned_finding_id} -->"


def verify_tag(state: str, finding_id: str, status: str = "") -> str:
  """Returns the hidden HTML marker that tags a verification reply comment.

  Args:
    state: Verification lifecycle state (`"in-progress"`, `"done"`, or
      `"failed"`).
    finding_id: Safe finding identifier validated by `finding_tag()`.
    status: Optional terminal outcome wire token (`"VERIFIED"`, `"DISMISSED"`,
      or `"OPEN"`).

  Returns:
    Hidden HTML comment marker `<!-- codemender-verify:... -->`.

  Raises:
    ValueError: If `finding_id`, `state`, or `status` is invalid.
  """
  finding_tag(finding_id)
  if state not in ("in-progress", "done", "failed"):
    raise ValueError(f"Invalid verify state: {state!r}")
  cleaned_status = (status or "").strip()
  if cleaned_status and not _VERIFY_STATUS_TOKEN_RE.match(cleaned_status):
    raise ValueError(f"Invalid verify status: {status!r}")
  status_suffix = f" status:{cleaned_status}" if cleaned_status else ""
  return (
      f"<!-- codemender-verify:{state}"
      f" finding:{finding_id.strip()}{status_suffix} -->"
  )


def code_fence(markdown_text: str) -> str:
  """Returns a backtick fence wider than any backtick run in `markdown_text`."""
  longest_backtick_run = max(
      (
          len(backtick_run)
          for backtick_run in _BACKTICK_RUN_PATTERN.findall(markdown_text or "")
      ),
      default=0,
  )
  return "`" * max(3, longest_backtick_run + 1)


def format_suggestion_block(
    replacement_text: str,
    *,
    lines_above: int | None = None,
    lines_below: int = 0,
) -> str:
  """Formats an inline Markdown suggestion block for GitHub or GitLab.

  When `lines_above` is `None`, emits standard GitHub `suggestion` syntax.
  When `lines_above` is provided, emits GitLab `suggestion:-<above>+<below>`
  range offset syntax.
  """
  normalized_replacement = (
      "" if replacement_text is None else str(replacement_text)
  )
  if normalized_replacement and not normalized_replacement.endswith("\n"):
    normalized_replacement += "\n"
  fence_delimiter = code_fence(normalized_replacement)
  if lines_above is None:
    info_string = "suggestion"
  else:
    if lines_above < 0 or lines_below < 0:
      raise ValueError(
          "Suggestion range offsets lines_above and lines_below must be"
          " non-negative"
      )
    info_string = f"suggestion:-{lines_above}+{lines_below}"
  return (
      f"{fence_delimiter}{info_string}\n"
      f"{normalized_replacement}{fence_delimiter}"
  )


def split_line_segments(
    line: str,
    *,
    allow_code_spans: bool = True,
) -> tuple[list[tuple[bool, str]], bool]:
  """Splits `line` into code-span segments and reports unclosed backticks.

  Pairs each opening run of backticks with the next run of the exact same
  length per CommonMark inline code rules. When `allow_code_spans` is False
  (because an earlier line in the same paragraph had an unmatched backtick),
  the entire line is treated as plain text so an unclosed multi-line code span
  cannot hide `@` mentions or `<details>` tags from the sanitizer.
  """
  if not allow_code_spans:
    return ([(False, line)], True)

  backtick_matches = list(_BACKTICK_RUN_PATTERN.finditer(line))
  if not backtick_matches:
    return ([(False, line)], False)

  segments: list[tuple[bool, str]] = []
  has_unclosed_backtick = False
  cursor = 0
  match_index = 0
  while match_index < len(backtick_matches):
    opening_match = backtick_matches[match_index]
    opening_delimiter = opening_match.group(0)
    closing_index: int | None = None
    for candidate_index in range(match_index + 1, len(backtick_matches)):
      if backtick_matches[candidate_index].group(0) == opening_delimiter:
        closing_index = candidate_index
        break

    # An unmatched backtick run is literal text in CommonMark, but could pair
    # with another backtick on the next line of the same paragraph.
    if closing_index is None:
      has_unclosed_backtick = True
      match_index += 1
      continue

    if opening_match.start() > cursor:
      segments.append((False, line[cursor : opening_match.start()]))
    closing_match = backtick_matches[closing_index]
    segments.append((True, line[opening_match.start() : closing_match.end()]))
    cursor = closing_match.end()
    match_index = closing_index + 1

  if cursor < len(line):
    segments.append((False, line[cursor:]))
  return (segments, has_unclosed_backtick)


def update_fence_state(
    line: str,
    active_fence_delimiter: str,
    active_html_end_pattern: Any = _NO_HTML_TRACKING,
) -> Any:
  """Updates Markdown code-fence and HTML-block state for `line`.

  Tracks fenced code blocks opened with at least 3 backticks or tildes and up
  to 3 leading spaces. CommonMark HTML blocks (such as `<!-- ... -->` or
  `<pre>...</pre>`) cannot be interrupted by fenced code blocks, so fence
  openers are suppressed while an HTML block is active.
  """
  in_html = (
      active_html_end_pattern is not _NO_HTML_TRACKING
      and active_html_end_pattern is not None
  )
  if in_html:
    end_match = active_html_end_pattern.search(line)
    new_html_pattern = None if end_match else active_html_end_pattern
    if active_html_end_pattern is _NO_HTML_TRACKING:
      return (active_fence_delimiter, False)
    return (active_fence_delimiter, False, new_html_pattern)

  if active_fence_delimiter:
    fence_match = _MARKDOWN_FENCE_PATTERN.match(line)
    if not fence_match:
      if active_html_end_pattern is _NO_HTML_TRACKING:
        return (active_fence_delimiter, False)
      return (active_fence_delimiter, False, None)

    fence_delimiter, info_string = (
        fence_match.group(1),
        fence_match.group(2),
    )
    if (
        fence_delimiter[0] == active_fence_delimiter[0]
        and len(fence_delimiter) >= len(active_fence_delimiter)
        and not info_string.strip()
    ):
      new_fence = ""
    else:
      new_fence = active_fence_delimiter
    if active_html_end_pattern is _NO_HTML_TRACKING:
      return (new_fence, True)
    return (new_fence, True, None)

  # When neither fence nor HTML block is active, check for an HTML block start.
  for start_re, end_re in _HTML_BLOCK_START_END:
    start_match = start_re.match(line)
    if start_match:
      end_match = end_re.search(line, start_match.end())
      new_html_pattern = None if end_match else end_re
      if active_html_end_pattern is _NO_HTML_TRACKING:
        return ("", False)
      return ("", False, new_html_pattern)

  # Check if line starts a fenced code block.
  fence_match = _MARKDOWN_FENCE_PATTERN.match(line)
  if not fence_match:
    if active_html_end_pattern is _NO_HTML_TRACKING:
      return ("", False)
    return ("", False, None)

  fence_delimiter, info_string = (
      fence_match.group(1),
      fence_match.group(2),
  )
  if fence_delimiter[0] in info_string:
    if active_html_end_pattern is _NO_HTML_TRACKING:
      return ("", False)
    return ("", False, None)

  if active_html_end_pattern is _NO_HTML_TRACKING:
    return (fence_delimiter, True)
  return (fence_delimiter, True, None)


def sanitize_markdown_commands_and_mentions(markdown_text: str) -> str:
  """Neutralizes `/` quick actions and `@` mentions outside code blocks.

  VCS platforms interpret lines starting with `/command` (including inside `>`
  blockquotes) as quick actions such as `/approve` or `/label`, and send
  notifications for `@user` or `@group` mentions. Because comments may embed
  untrusted text from scan findings or source diffs, this function escapes
  leading `/` as `&#47;` and `@` mentions as `&#64;` in normal prose while
  leaving fenced code blocks and balanced inline code spans untouched.
  """
  sanitized_lines: list[str] = []
  active_fence_delimiter = ""
  active_html_end_pattern: re.Pattern[str] | None = None
  paragraph_has_unclosed_backtick = False

  normalized_text = markdown_text.replace("\r\n", "\n").replace("\r", "\n")
  for line in normalized_text.split("\n"):
    prev_in_html = active_html_end_pattern is not None
    active_fence_delimiter, is_fence_line, active_html_end_pattern = (
        update_fence_state(
            line, active_fence_delimiter, active_html_end_pattern
        )
    )
    is_in_html_block = prev_in_html or (active_html_end_pattern is not None)

    # Leave fence delimiters and lines inside fenced code blocks untouched.
    if is_fence_line or active_fence_delimiter:
      paragraph_has_unclosed_backtick = False
      sanitized_lines.append(line)
      continue

    # Blank lines end the current Markdown paragraph and reset backtick state.
    if not line.strip():
      paragraph_has_unclosed_backtick = False
      sanitized_lines.append(line)
      continue

    # Reset backtick state if line was inside or ended an HTML block.
    if is_in_html_block:
      paragraph_has_unclosed_backtick = False

    segments, paragraph_has_unclosed_backtick = split_line_segments(
        line,
        allow_code_spans=not paragraph_has_unclosed_backtick,
    )
    if is_in_html_block:
      paragraph_has_unclosed_backtick = False

    rebuilt_segments: list[str] = []
    for segment_index, (is_code_span, segment_text) in enumerate(segments):
      if is_code_span:
        rebuilt_segments.append(segment_text)
        continue
      updated_segment = segment_text
      # Quick actions only trigger at the start of a line (after optional
      # whitespace or blockquote `>` markers), so only check segment 0.
      if segment_index == 0:
        updated_segment = _LEADING_QUICK_ACTION_PATTERN.sub(
            r"\1&#47;\2", updated_segment, count=1
        )
      updated_segment = _MENTION_PATTERN.sub("&#64;", updated_segment)
      rebuilt_segments.append(updated_segment)
    sanitized_lines.append("".join(rebuilt_segments))

  return "\n".join(sanitized_lines)


def close_open_fences_and_details(
    markdown_text: str,
    *,
    close_details: bool = True,
) -> str:
  """Closes any unclosed Markdown code fence or `<details>` block in text.

  When a long comment is truncated mid-block, appending matching closing fence
  delimiters and (when `close_details=True`) `</details>` tags keeps the
  appended truncation notice outside any code block or collapsed section.
  """
  active_fence_delimiter = ""
  active_html_end_pattern: re.Pattern[str] | None = None
  open_details_count = 0
  paragraph_has_unclosed_backtick = False

  normalized_text = markdown_text.replace("\r\n", "\n").replace("\r", "\n")
  for line in normalized_text.split("\n"):
    prev_in_html = active_html_end_pattern is not None
    prev_html_pattern = active_html_end_pattern
    active_fence_delimiter, is_fence_line, active_html_end_pattern = (
        update_fence_state(
            line, active_fence_delimiter, active_html_end_pattern
        )
    )
    if is_fence_line or active_fence_delimiter:
      paragraph_has_unclosed_backtick = False
      continue

    if not line.strip():
      paragraph_has_unclosed_backtick = False
      continue

    is_in_raw_html = (
        prev_in_html and prev_html_pattern is not _HTML_BLOCK_BLANK_LINE_END
    ) or (
        active_html_end_pattern is not None
        and active_html_end_pattern is not _HTML_BLOCK_BLANK_LINE_END
    )
    if is_in_raw_html:
      paragraph_has_unclosed_backtick = False
      continue

    if not close_details:
      continue

    segments, paragraph_has_unclosed_backtick = split_line_segments(
        line,
        allow_code_spans=not paragraph_has_unclosed_backtick,
    )
    for is_code_span, segment_text in segments:
      if is_code_span:
        continue
      for tag_match in _DETAILS_TAG_PATTERN.finditer(segment_text):
        if tag_match.group(1):
          open_details_count = max(0, open_details_count - 1)
        else:
          open_details_count += 1

  closing_suffix = ""
  if active_fence_delimiter:
    closing_suffix += f"\n{active_fence_delimiter}"
  if close_details and open_details_count > 0:
    closing_suffix += "\n</details>" * open_details_count
  return markdown_text + closing_suffix


def terminate_open_fence(markdown_text: str) -> str:
  """Closes any unclosed Markdown code fence at the end of `markdown_text`."""
  return close_open_fences_and_details(markdown_text, close_details=False)


def truncate_markdown_comment(
    markdown_text: str,
    *,
    maximum_characters: int,
    truncation_notice: str,
    close_details: bool = True,
) -> str:
  """Truncates a Markdown comment on a line boundary and closes open blocks.

  Preserves a leading `STICKY_SUMMARY_MARKER` line so future runs can still
  find and update the truncated comment, closes any open code fences (and
  `<details>` blocks when `close_details=True`), and appends `truncation_notice`
  within `maximum_characters`.
  """
  if len(markdown_text) <= maximum_characters:
    return markdown_text
  if maximum_characters <= 0:
    return ""

  # Reserve space for the truncation notice plus typical closing tags.
  marker_prefix = f"{STICKY_SUMMARY_MARKER}\n"
  search_start = (
      len(marker_prefix) if markdown_text.startswith(marker_prefix) else 0
  )
  initial_budget = max(
      search_start, maximum_characters - len(truncation_notice) - 32
  )
  prefix = markdown_text[:initial_budget]
  last_newline_index = prefix.rfind("\n", search_start)
  if last_newline_index > 0:
    head_text = prefix[:last_newline_index]
  elif search_start > 0:
    head_text = STICKY_SUMMARY_MARKER
  else:
    head_text = prefix

  # If closing deeply nested `<details>` tags or a long fence delimiter pushes
  # the candidate over the limit, trim additional lines from `head_text`.
  candidate = (
      close_open_fences_and_details(head_text, close_details=close_details)
      + truncation_notice
  )
  while len(candidate) > maximum_characters:
    excess_characters = len(candidate) - maximum_characters
    cutoff_index = max(search_start, len(head_text) - excess_characters)
    next_newline_index = head_text.rfind("\n", search_start, cutoff_index)
    if next_newline_index > 0:
      head_text = head_text[:next_newline_index]
    elif search_start > 0 and head_text != STICKY_SUMMARY_MARKER:
      head_text = STICKY_SUMMARY_MARKER
    elif 0 <= cutoff_index < len(head_text):
      head_text = head_text[:cutoff_index]
    else:
      return candidate[:maximum_characters]
    candidate = (
        close_open_fences_and_details(head_text, close_details=close_details)
        + truncation_notice
    )
  return candidate


def truncate_status_description(
    description: str | None,
    maximum_characters: int = DEFAULT_STATUS_DESCRIPTION_MAX_CHARACTERS,
) -> str:
  """Truncates a commit status description to `maximum_characters`."""
  description_text = description or ""
  if len(description_text) <= maximum_characters:
    return description_text
  if maximum_characters <= 3:
    return description_text[: max(0, maximum_characters)]
  return description_text[: maximum_characters - 3] + "..."


def sanitize_line(value: Any, limit: int = 1000) -> str:
  """Collapses whitespace in `value` to one line and truncates to `limit`."""
  collapsed_text = " ".join(("" if value is None else str(value)).split())
  if len(collapsed_text) > limit:
    collapsed_text = collapsed_text[: limit - 1] + "…"
  return collapsed_text


def join_blocks(tag: str, header: str, paragraphs: Sequence[str]) -> str:
  """Joins a hidden HTML marker `tag`, `header`, and non-empty `paragraphs`."""
  top_block = "\n".join(
      line_text
      for line_text in ((tag or "").strip(), sanitize_line(header))
      if line_text
  )
  return "\n\n".join(
      block_text for block_text in (top_block, *paragraphs) if block_text
  )


def patch_stats(patch_text: str) -> tuple[int, int, int]:
  """Returns `(file_count, added_lines, deleted_lines)` for a unified diff."""
  file_count = 0
  added_lines = 0
  deleted_lines = 0
  in_hunk = False
  for line in (patch_text or "").splitlines():
    if line.startswith("diff --git "):
      file_count += 1
      in_hunk = False
    elif line.startswith("@@ "):
      in_hunk = True
    elif in_hunk:
      if line.startswith("+"):
        added_lines += 1
      elif line.startswith("-"):
        deleted_lines += 1
  return (file_count, added_lines, deleted_lines)


def _extract_comment_paragraphs(
    reason: str, notes: Sequence[str]
) -> list[str]:
  """Splits prose blocks on blank lines and sanitizes each paragraph."""
  # Splitting before sanitize_line() preserves paragraph breaks and prevents a
  # long earlier paragraph from truncating later warnings.
  paragraphs: list[str] = []
  for raw_block in (reason, *(notes or ())):
    if not raw_block:
      continue
    for raw_paragraph in _BLANK_LINE_SEPARATOR_RE.split(str(raw_block)):
      cleaned_paragraph = sanitize_line(raw_paragraph)
      if cleaned_paragraph:
        paragraphs.append(cleaned_paragraph)
  return paragraphs


def format_patch_comment(
    *,
    tag: str,
    header: str,
    reason: str,
    patch: str,
    notes: Sequence[str] = (),
    artifacts_url: str = "",
    maximum_characters: int = 65536,
    collapsible: bool = True,
    change_noun: str = "PR",
    artifacts_label: str = "workflow run's artifacts",
    truncation_notice: str | None = None,
) -> str:
  """Formats the body of a fallback patch comment with a diff block.

  Args:
    tag: Hidden HTML finding marker (`finding_tag(finding_id)`).
    header: Finding summary header line.
    reason: One-sentence explanation of why the fix is not an inline suggestion.
    patch: Unified diff string.
    notes: Optional note lines to include above the diff block.
    artifacts_url: Optional URL to the CI job or workflow run artifacts.
    maximum_characters: Maximum allowed comment length on the target VCS.
    collapsible: Whether to wrap the diff in HTML `<details><summary>` tags.
      Set to `False` for platforms that strip raw HTML tags.
    change_noun: Short noun for the change request (`"PR"` or `"MR"`).
    artifacts_label: Human-readable label for the CI artifacts link.
    truncation_notice: Optional custom truncation notice if final fallback
      truncation is needed.

  Returns:
    Formatted Markdown comment body within `maximum_characters`.
  """
  normalized_patch = "" if patch is None else str(patch)
  intro_block = join_blocks(
      tag, header, _extract_comment_paragraphs(reason, notes)
  )
  file_count, added_lines, deleted_lines = patch_stats(normalized_patch)
  file_noun = "file" if file_count == 1 else "files"
  if collapsible:
    section_header = (
        f"<details><summary>Show the fix ({file_count} {file_noun},"
        f" +{added_lines} \u2212{deleted_lines})</summary>"
    )
    section_footer = "</details>"
  else:
    section_header = (
        f"**Show the fix ({file_count} {file_noun},"
        f" +{added_lines} \u2212{deleted_lines})**"
    )
    section_footer = ""

  artifacts_link = (
      f"[{artifacts_label}]({artifacts_url})"
      if artifacts_url.startswith(("http://", "https://"))
      else artifacts_label
  )
  apply_steps = (
      "To apply it, save the diff above as `fix.diff` at the root of a"
      f" checkout of this {change_noun}'s branch, then run"
      " `git apply fix.diff`."
  )
  if "\r" in normalized_patch:
    apply_steps += (
        " It has Windows line endings, which copying from this page loses, so"
        f" if `git apply` rejects it, use the patch in the {artifacts_link}."
    )
  cut_note = (
      "This fix is too long for a comment, so only its start is shown. To"
      f" apply it, download the full patch from the {artifacts_link}, save it"
      f" as `fix.diff` at the root of a checkout of this {change_noun}'s"
      " branch, then run `git apply fix.diff`."
  )

  def _render_patch_body(shown_patch: str, is_cut: bool) -> str:
    fence_delimiter = code_fence(shown_patch)
    trailing_newline = (
        "" if not shown_patch or shown_patch.endswith("\n") else "\n"
    )
    diff_block = (
        f"{fence_delimiter}diff\n{shown_patch}{trailing_newline}"
        f"{fence_delimiter}"
    )
    detail_blocks = (
        [cut_note, diff_block] if is_cut else [diff_block, apply_steps]
    )
    return "\n\n".join(
        block_text
        for block_text in [
            intro_block,
            section_header,
            *detail_blocks,
            section_footer,
        ]
        if block_text
    )

  rendered_body = _render_patch_body(normalized_patch, is_cut=False)
  if len(rendered_body) <= maximum_characters:
    return rendered_body

  shown_patch = normalized_patch
  for _ in range(5):
    rendered_body = _render_patch_body(shown_patch, is_cut=True)
    excess_characters = len(rendered_body) - maximum_characters
    if excess_characters <= 0:
      return rendered_body
    keep_characters = max(len(shown_patch) - excess_characters, 0)
    last_newline_index = shown_patch.rfind("\n", 0, keep_characters)
    shown_patch = (
        shown_patch[: last_newline_index + 1]
        if last_newline_index >= 0
        else shown_patch[:keep_characters]
    )

  effective_truncation_notice = (
      _DEFAULT_TRUNCATION_NOTICE
      if truncation_notice is None
      else truncation_notice
  )
  return truncate_markdown_comment(
      rendered_body,
      maximum_characters=maximum_characters,
      truncation_notice=effective_truncation_notice,
      close_details=collapsible,
  )


def same_lines_note(overlapping_findings: Sequence[tuple[int, str]]) -> str:
  """Builds the conflict warning note when two fixes touch overlapping lines."""
  reference_parts = [
      f"[finding {finding_index}]({comment_url})"
      if comment_url
      else f"finding {finding_index}"
      for finding_index, comment_url in overlapping_findings
  ]
  if len(reference_parts) == 1:
    which_fixes = f"the fix for {reference_parts[0]}"
    remaining_label = "the other finding"
  else:
    joined_references = (
        f"{', '.join(reference_parts[:-1])} and {reference_parts[-1]}"
    )
    which_fixes = f"the fixes for {joined_references}"
    remaining_label = "the other findings"
  return (
      f"This fix changes the same lines as {which_fixes}. Commit only one of"
      f" them; CodeMender checks {remaining_label} again on the next push."
  )


def _truncate_text(text: str, max_length: int) -> str:
  """Truncates `text` to `max_length` characters, appending '…' if trimmed."""
  if max_length <= 0:
    return ""
  if len(text) <= max_length:
    return text
  if max_length == 1:
    return "…"
  return text[: max_length - 1] + "…"


def _index_markdown_delimiters(
    text: str,
) -> tuple[dict[int, int], dict[int, int]]:
  """Maps opening `[` and `(` indices to matching closers in linear time."""
  runs_by_len: dict[int, deque[int]] = defaultdict(deque)
  length = len(text)
  idx = 0
  while idx < length:
    if text[idx] == "`":
      start = idx
      while idx < length and text[idx] == "`":
        idx += 1
      runs_by_len[idx - start].append(start)
    else:
      idx += 1

  close_bracket: dict[int, int] = {}
  close_paren: dict[int, int] = {}
  bracket_stack: list[int] = []
  paren_stack: list[int] = []

  idx = 0
  while idx < length:
    ch = text[idx]
    if ch == "\\" and idx + 1 < length:
      idx += 2
      continue
    if ch == "`":
      start = idx
      while idx < length and text[idx] == "`":
        idx += 1
      run_len = idx - start
      queue = runs_by_len[run_len]
      while queue and queue[0] <= start:
        queue.popleft()
      if queue:
        idx = queue.popleft() + run_len
      continue
    if ch == "[":
      bracket_stack.append(idx)
    elif ch == "]" and bracket_stack:
      close_bracket[bracket_stack.pop()] = idx
    elif ch == "(":
      paren_stack.append(idx)
    elif ch == ")" and paren_stack:
      close_paren[paren_stack.pop()] = idx
    idx += 1

  return close_bracket, close_paren


def strip_markdown_images(text: str) -> str:
  """Strips or neutralizes Markdown image syntax in strict linear time.

  Removes inline (`![alt](url)`), reference (`![alt][id]`), shortcut (`![id]`),
  and consecutive-`!` (`!![exfil]`) Markdown image tokens while neutralizing
  any unclosed `![` prefix so zero `![` sequences remain.
  """
  if "![" not in text:
    return text
  close_bracket, close_paren = _index_markdown_delimiters(text)
  length = len(text)
  out: list[str] = []
  idx = 0
  while idx < length:
    if text[idx] != "!":
      out.append(text[idx])
      idx += 1
      continue
    bang_end = idx
    while bang_end < length and text[bang_end] == "!":
      bang_end += 1
    if bang_end >= length or text[bang_end] != "[":
      out.append(text[idx:bang_end])
      idx = bang_end
      continue
    open_b = bang_end
    if open_b not in close_bracket:
      out.append("[")
      idx = open_b + 1
      continue
    end = close_bracket[open_b]
    dest = end + 1
    while dest < length and text[dest] in " \t":
      dest += 1
    if dest < length and text[dest] in "\r\n":
      if text[dest] == "\r" and dest + 1 < length and text[dest + 1] == "\n":
        dest += 2
      else:
        dest += 1
      while dest < length and text[dest] in " \t":
        dest += 1
    if dest < length and text[dest] == "(" and dest in close_paren:
      end = close_paren[dest]
    elif dest < length and text[dest] == "[" and dest in close_bracket:
      end = close_bracket[dest]
    idx = end + 1
  return "".join(out)


def _escape_markdown_pipes(text: str) -> str:
  """Escapes unescaped `|` characters without breaking existing `\\|`."""
  return _PIPE_WITH_BACKSLASHES_RE.sub(
      lambda m: (
          m.group(0) if len(m.group(1)) % 2 == 1 else f"{m.group(1)}\\|"
      ),
      text,
  )


def _sanitize_truncated_cell(text: str, max_length: int) -> str:
  """Strips images and truncates raw text before escaping HTML/Markdown."""
  return sanitize_markdown_cell(
      _truncate_text(strip_markdown_images(str(text)), max_length)
  )


def sanitize_markdown_cell(text: str) -> str:
  """Sanitizes text for Markdown table cells and notification comments.

  Escapes unescaped pipes without double-escaping `\\|`, escapes raw HTML angle
  brackets, strips Markdown image syntax in linear time, and idempotently
  neutralizes leading `/` quick actions (`&#47;`) and `@` mentions (`&#64;`)
  matching `sanitize_markdown_commands_and_mentions()`.

  Args:
    text: Raw untrusted text to embed inside a Markdown table cell or summary.

  Returns:
    Single-line sanitized Markdown string safe for host rendering.
  """
  if not text:
    return ""
  # Strip Markdown image embeds to block external tracking/exfiltration beacons
  # fetched automatically by GitHub/GitLab image proxies.
  sanitized = strip_markdown_images(str(text))
  # Escape unescaped pipes so untrusted text cannot split Markdown table cells.
  sanitized = _escape_markdown_pipes(sanitized)
  lines = sanitized.splitlines()
  if not lines:
    return ""
  escaped_lines: list[str] = []
  for line in lines:
    # Neutralize leading `/` commands (e.g., GitLab quick actions) and `@`
    # mentions so untrusted findings cannot trigger host actions or pings.
    escaped_line = _CELL_LEADING_SLASH_RE.sub(r"\1&#47;", line, count=1)
    escaped_line = _MENTION_PATTERN.sub("&#64;", escaped_line)
    # Escape angle brackets to block raw HTML injection (e.g., <img>/<script>).
    escaped_line = escaped_line.replace("<", "&lt;").replace(">", "&gt;")
    escaped_lines.append(escaped_line)
  # Collapse multi-line values into a single line so table rows remain valid.
  non_empty = [line for line in escaped_lines if line.strip()]
  if not non_empty:
    return " ".join(line for line in escaped_lines if line)
  return " ".join(non_empty)


def contains_code_fence(text: str) -> bool:
  """Returns True when `text` contains a run of 3+ backticks or tildes."""
  return bool(_FENCE_RUN_PATTERN.search(text or ""))


def neutralize_code_fences(text: str) -> str:
  """Breaks up any run of 3+ backticks or tildes to prevent fence injection."""
  return _FENCE_RUN_PATTERN.sub(lambda m: " ".join(m.group(0)), text)


def sanitize_markdown_multiline(text: str) -> str:
  """Sanitizes untrusted Markdown comment prose while preserving paragraphs.

  Neutralizes fenced code delimiters and strips multi-line Markdown image
  beacons across the full text before sanitizing each non-blank line via
  `sanitize_markdown_cell()`, keeping blank-line paragraph breaks and bullet
  lists readable in review comments.
  """
  if not text:
    return ""
  cleaned = strip_markdown_images(neutralize_code_fences(str(text)))
  sanitized_lines: list[str] = []
  previous_blank = False
  for raw_line in cleaned.splitlines():
    if not raw_line.strip():
      if sanitized_lines and not previous_blank:
        sanitized_lines.append("")
        previous_blank = True
      continue
    previous_blank = False
    line = sanitize_markdown_cell(raw_line)
    if not sanitized_lines:
      line = line.lstrip()
    sanitized_lines.append(line)
  while sanitized_lines and not sanitized_lines[-1]:
    sanitized_lines.pop()
  return "\n".join(sanitized_lines)


def format_cell_link(status: str, url: str | None) -> str:
  """Wraps a summary cell in a safe Markdown link when `url` is valid."""
  clean_url = (url or "").strip()
  if not clean_url or not clean_url.startswith(("http://", "https://")):
    return status
  if any(
      ch in _UNSAFE_LINK_URL_CHARS or ord(ch) < 0x20 for ch in clean_url
  ):
    return status
  return f"[{status}]({clean_url})"


def format_suggestion_summary(
    finding: Finding | None,
    *,
    overlap_note: str = "",
) -> str:
  """Formats the sanitized Markdown summary for a Tier 1 inline suggestion."""
  if finding:
    safe_rule = sanitize_markdown_cell(finding.rule_id)
    safe_msg = sanitize_markdown_multiline(finding.message)
    base_summary = neutralize_code_fences(
        f"Fix for {safe_rule}: {safe_msg}"
        if safe_msg
        else f"Fix for {safe_rule}"
    )
  else:
    base_summary = "Fix"
  summary_parts = [base_summary, UNTESTED_NOTE]
  if overlap_note:
    summary_parts.append(overlap_note)
  return "\n\n".join(summary_parts)


def format_downgraded_patch_summary(
    finding: Finding | None,
    downgrade_reason: str,
    *,
    overlap_note: str = "",
) -> str:
  """Formats the sanitized Markdown summary for a downgraded patch comment."""
  safe_reason = neutralize_code_fences(sanitize_markdown_cell(downgrade_reason))
  summary_parts: list[str] = []
  if finding:
    safe_rule = sanitize_markdown_cell(finding.rule_id)
    headline = next(
        (
            ln.strip()
            for ln in (finding.message or "").splitlines()
            if ln.strip()
        ),
        "",
    )
    safe_headline = sanitize_markdown_cell(headline)
    header_line = (
        f"Fix for {safe_rule}: {safe_headline}"
        if safe_headline
        else f"Fix for {safe_rule}"
    )
    if not header_line.endswith((".", "!", "?")):
      header_line += "."
    summary_parts.append(neutralize_code_fences(header_line))
  summary_parts.extend([
      f"Suggestion was downgraded to plain comment due to {safe_reason}.",
      UNTESTED_NOTE,
  ])
  if overlap_note:
    summary_parts.append(overlap_note)
  return "\n\n".join(summary_parts)


# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0011
def _severity_label(finding: Finding) -> str:
  """Returns the title-cased Severity cell text for `finding`.

  Renders only `Finding.severity` (never the SARIF `level`), so findings
  without a decoded severity read `Not reported`.
  """
  severity = finding.severity.strip()
  return severity.title() if severity else SEVERITY_NOT_REPORTED


def _render_summary_row(finding: Finding, status: str) -> str:
  """Formats a single sanitized Markdown summary table row for `finding`."""
  severity = _severity_label(finding)
  rule = finding.rule_id or "—"
  details = finding.title or finding.message or "—"
  location = finding.file_path or "—"
  if finding.start_line:
    location = f"{location}:{finding.start_line}"
  return (
      f"| {sanitize_markdown_cell(finding.finding_id)}"
      f" | {sanitize_markdown_cell(severity)}"
      f" | {_sanitize_truncated_cell(rule, MAX_FINDING_TITLE_LENGTH)}"
      f" | {_sanitize_truncated_cell(details, MAX_FINDING_TITLE_LENGTH)}"
      f" | {sanitize_markdown_cell(location)}"
      f" | {sanitize_markdown_cell(status)} |"
  )


def _sanitize_comment_header(header: str | None) -> str | None:
  """Sanitizes and bounds an optional summary comment header (REQ-0007).

  Strips NUL bytes, Markdown image beacons, and code fences before truncating
  to `MAX_COMMENT_HEADER_LENGTH`, then escapes pipes, raw HTML angle brackets,
  leading `/` quick actions, and `@` mentions via `sanitize_markdown_multiline`
  while preserving links, inline formatting, bullet lists, and paragraphs.
  """
  if header is None:
    return None
  raw = str(header).replace("\x00", "")
  if not raw.strip():
    return None
  cleaned = strip_markdown_images(neutralize_code_fences(raw))
  truncated = _truncate_text(cleaned.strip(), MAX_COMMENT_HEADER_LENGTH)
  sanitized = sanitize_markdown_multiline(truncated)
  return sanitized or None


def default_render_summary(
    findings: Sequence[Finding],
    cell_statuses: Mapping[str, str] | None = None,
    error: str | None = None,
    *,
    comment_header: str | None = None,
) -> str:
  """Default portable Markdown summary table formatter (REQ-0007, REQ-0009).

  Args:
    findings: Ordered sequence of deduplicated security findings.
    cell_statuses: Optional map of finding ID to canonical status cell text.
    error: Optional fatal scan or cancellation error message. Rendered above
      the findings table when `findings` is non-empty, or standalone otherwise.
    comment_header: Optional sanitized Markdown header text placed after the
      summary heading and immediately before findings/status content.

  Returns:
    Markdown comment body prefixed with `STICKY_SUMMARY_MARKER`.
  """
  cell_statuses = cell_statuses or {}
  safe_header = _sanitize_comment_header(comment_header)
  safe_error = (
      _sanitize_truncated_cell(error, MAX_DESCRIPTION_LENGTH)
      if error
      else None
  )
  if not findings:
    if safe_error is not None:
      lines = [STICKY_SUMMARY_MARKER]
      if safe_header is not None:
        lines.extend([safe_header, ""])
      lines.extend(["❌ **CodeMender scan failed.**", "", safe_error])
      return "\n".join(lines) + "\n"
    lines = [
        STICKY_SUMMARY_MARKER,
        "## CodeMender Scan Summary",
        "",
    ]
    if safe_header is not None:
      lines.extend([safe_header, ""])
    lines.append("✅ **No security findings detected.**")
    return "\n".join(lines) + "\n"
  lines = [
      STICKY_SUMMARY_MARKER,
      "## CodeMender Scan Summary",
      "",
  ]
  if safe_header is not None:
    lines.extend([safe_header, ""])
  if safe_error is not None:
    lines.extend([
        "❌ **CodeMender scan failed.**",
        "",
        safe_error,
        "",
    ])
  lines.extend([
      "| Finding ID | Severity | Rule | Finding | Location | Fix Status |",
      "| :--- | :--- | :--- | :--- | :--- | :--- |",
  ])
  for finding in findings:
    status = cell_statuses.get(finding.finding_id, CELL_WORKING)
    lines.append(_render_summary_row(finding, status))
  return "\n".join(lines) + "\n"


def default_render_verify_reply(
    finding_id: str,
    status: VerifyReplyStatus,
    reason: str | None = None,
) -> str:
  """Default portable verification reply comment formatter (REQ-0007).

  Args:
    finding_id: Identifier of the finding being verified.
    status: `VerifyReplyStatus` aligned with `cm verify` wire tokens
      (`IN_PROGRESS`, `VERIFIED`, `DISMISSED`, `OPEN`, `CANCELLED`, `FAILED`).
    reason: Optional explanation or error detail (truncated and sanitized).

  Returns:
    Human-readable Markdown reply message for the verification thread.

  Raises:
    ValueError: If `status` is not a valid `VerifyReplyStatus`.
  """
  try:
    resolved = (
        status
        if isinstance(status, VerifyReplyStatus)
        else VerifyReplyStatus(status)
    )
  except ValueError as err:
    raise ValueError(f"Unsupported verify reply status: {status!r}") from err

  safe_fid = sanitize_markdown_cell(finding_id)
  safe_reason = _sanitize_truncated_cell(
      (reason or "").strip(), MAX_DESCRIPTION_LENGTH
  )
  if resolved is VerifyReplyStatus.IN_PROGRESS:
    return f"⏳ CodeMender is verifying finding {safe_fid}..."
  if resolved is VerifyReplyStatus.DISMISSED:
    detail = f" Reason: {safe_reason}" if safe_reason else ""
    return (
        f"✅ **Dismissed (`DISMISSED`)** — CodeMender refuted finding"
        f" {safe_fid} as not exploitable.{detail} The proposed fix can be"
        " disregarded."
    )
  if resolved is VerifyReplyStatus.VERIFIED:
    detail = f" Details: {safe_reason}" if safe_reason else ""
    return (
        f"🚨 **Verified (`VERIFIED`)** — CodeMender confirmed finding"
        f" {safe_fid} is exploitable.{detail} Review and apply the proposed"
        " fix."
    )
  if resolved is VerifyReplyStatus.OPEN:
    detail = f" Details: {safe_reason}" if safe_reason else ""
    return (
        f"ℹ️ **Inconclusive (`OPEN`)** — CodeMender could neither confirm nor"
        f" refute finding {safe_fid}.{detail} Review the finding and proposed"
        " fix manually."
    )
  if resolved is VerifyReplyStatus.CANCELLED:
    detail = f" ({safe_reason})" if safe_reason else ""
    return (
        f"⚠️ **Verification cancelled** for finding {safe_fid}{detail}."
        " You can retry verification by commenting again."
    )
  error_detail = safe_reason or "Unknown error"
  return (
      f"⚠️ **Verification failed** for finding {safe_fid}: {error_detail}."
      " You can retry verification by commenting again."
  )


def _normalize_sarif_level(raw: str) -> str | None:
  """Maps a rendered severity label or emoji back to a SARIF level."""
  text = (raw or "").strip()
  if not text:
    return None
  if "🔴" in text:
    return "error"
  if "🟠" in text:
    return "warning"
  if "🟡" in text:
    return "note"
  words = set(re.findall(r"[a-z]+", text.lower()))
  if not words:
    return None
  if words & {"error", "critical", "high"} and words <= {
      "error",
      "critical",
      "high",
      "severity",
  }:
    return "error"
  if words & {"warning", "medium", "moderate"} and words <= {
      "warning",
      "medium",
      "moderate",
      "severity",
  }:
    return "warning"
  if words & {"note", "low", "info", "informational"} and words <= {
      "note",
      "low",
      "info",
      "informational",
      "severity",
  }:
    return "note"
  return None


def _parse_location_cell(raw: str) -> tuple[str, int, int]:
  """Extracts `(normalized_path, start_line, end_line)` from a table cell."""
  text = (raw or "").strip()
  link_match = _MD_LINK_RE.match(text)
  if link_match:
    text = link_match.group(1).strip()
  text = text.strip("`").strip()
  if not text or text in ("—", "-", "no location"):
    return ("", 1, 1)
  raw_path = text
  start_line = 1
  end_line = 1
  if ":" in text:
    prefix, suffix = text.rsplit(":", 1)
    range_match = _LINE_RANGE_RE.match(suffix)
    if range_match:
      raw_path = prefix.strip()
      start_line = max(1, int(range_match.group(1)))
      end_raw = range_match.group(2)
      end_line = max(start_line, int(end_raw)) if end_raw else start_line
  norm = normalize_sarif_path(raw_path)
  if not norm:
    return ("", 1, 1)
  return (norm, start_line, end_line)


def _unescaped_pipe_indices(line: str) -> list[int]:
  """Returns indices of `|` characters not preceded by an odd run of `\\`."""
  indices: list[int] = []
  backslashes = 0
  for i, ch in enumerate(line):
    if ch == "\\":
      backslashes += 1
    elif ch == "|":
      if backslashes % 2 == 0:
        indices.append(i)
      backslashes = 0
    else:
      backslashes = 0
  return indices


def _split_table_cells(line: str) -> list[str] | None:
  """Splits a pipe-delimited Markdown table row into unescaped cell values."""
  stripped = line.strip()
  if not (stripped.startswith("|") and stripped.endswith("|")):
    return None
  indices = _unescaped_pipe_indices(line)
  if len(indices) < 3:
    return None
  return [
      line[indices[i] + 1 : indices[i + 1]].strip().replace(r"\|", "|")
      for i in range(len(indices) - 1)
  ]


def _iter_markdown_table_lines(
    text: str,
) -> Iterator[
    tuple[str, str, str, list[str] | None, list[str] | None]
]:
  """Yields `(raw_line, line_body, line_ending, headers, cells)` per line.

  Non-table lines, separator lines, and header rows yield `cells=None`. Data
  rows yield the unescaped cell list along with the active lowercase header
  names (or `None` when the table has no header row).
  """
  raw_lines = text.splitlines(keepends=True)
  headers: list[str] | None = None
  for idx, raw_line in enumerate(raw_lines):
    if raw_line.endswith("\r\n"):
      line_body, line_ending = raw_line[:-2], "\r\n"
    elif raw_line.endswith("\n"):
      line_body, line_ending = raw_line[:-1], "\n"
    else:
      line_body, line_ending = raw_line, ""

    cells = _split_table_cells(line_body)
    if cells is None:
      headers = None
      yield raw_line, line_body, line_ending, None, None
      continue

    if all(bool(_TABLE_SEP_CELL_RE.match(c)) for c in cells):
      yield raw_line, line_body, line_ending, headers, None
      continue

    if idx + 1 < len(raw_lines):
      next_body = raw_lines[idx + 1].rstrip("\r\n")
      next_cells = _split_table_cells(next_body)
      if next_cells and all(
          bool(_TABLE_SEP_CELL_RE.match(c)) for c in next_cells
      ):
        headers = [c.lower() for c in cells]
        yield raw_line, line_body, line_ending, headers, None
        continue

    yield raw_line, line_body, line_ending, headers, cells


def _is_finding_section_heading(line: str, index: int) -> bool:
  """Returns True when `line` is a `#### <index>. <title>` heading."""
  stripped = line.lstrip(" \t")
  if not stripped.startswith("####"):
    return False
  rest = stripped[4:]
  if not rest or rest[0] not in (" ", "\t"):
    return False
  rest = rest.lstrip(" \t")
  prefix = f"{index}."
  if not rest.startswith(prefix):
    return False
  after = rest[len(prefix) :]
  return bool(after and after[0] in (" ", "\t") and after.strip())


def _extract_finding_section_fields(
    sticky_body: str, index: int
) -> tuple[str, str]:
  """Extracts `(details, raw_location)` from a `#### <index>. ...` section."""
  details = ""
  raw_location = ""
  in_section = False
  for line in sticky_body.splitlines():
    if in_section:
      if line.startswith("- "):
        if not details and line.startswith("- **Details:**"):
          after = line[len("- **Details:**") :]
          if after[:1] in (" ", "\t") and after.strip():
            details = after.strip()
        elif not raw_location and line.startswith("- **Location:**"):
          after = line[len("- **Location:**") :]
          if after[:1] in (" ", "\t") and after.strip():
            raw_location = after.strip()
        if details and raw_location:
          break
        continue
      in_section = False
    if _is_finding_section_heading(line, index):
      in_section = True
  return details, raw_location


def extract_finding_index(comment_body: str) -> int | None:
  """Extracts the 1-based finding index from a rendered CodeMender comment."""
  body = comment_body or ""
  for pattern in (
      _GHA_FIX_HEADER_RE,
      _GHA_NUM_HEADER_RE,
      _GHA_SIMPLE_NUM_RE,
  ):
    match = pattern.search(body)
    if match:
      return int(match.group(1))
  return None


# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0010
def reconstruct_finding_sarif(
    finding_id: str,
    finding_comment_body: str = "",
    sticky_body: str = "",
) -> dict[str, Any]:
  """Reconstructs a deterministic 1-result SARIF 2.1.0 dict from comments.

  Args:
    finding_id: Stable finding identifier to embed in `partialFingerprints`.
    finding_comment_body: Markdown body of the trusted bot finding comment.
    sticky_body: Optional Markdown body of the trusted bot sticky summary.

  Returns:
    Single-result SARIF 2.1.0 dict built via `SarifDocument.from_finding()`.
  """
  rule_id = "unknown"
  level = "warning"
  level_from_comment = False
  title = ""
  details = ""
  file_path = ""
  start_line = 1
  end_line = 1
  index: int | None = None

  comment_body = finding_comment_body or ""
  header_match = _GHA_FIX_HEADER_RE.search(
      comment_body
  ) or _GHA_NUM_HEADER_RE.search(comment_body)
  if header_match:
    index = int(header_match.group(1))
    parsed_level = _normalize_sarif_level(header_match.group(2))
    if parsed_level is not None:
      level = parsed_level
      level_from_comment = True
    rule_id = header_match.group(3).strip() or rule_id
    title = header_match.group(4).strip()
  else:
    generic_match = _GENERIC_FIX_HEADER_RE.search(comment_body)
    if generic_match:
      rule_id = generic_match.group(1).strip() or rule_id
      title = generic_match.group(2).strip()
    else:
      index = extract_finding_index(comment_body)

  if sticky_body:
    for _, _, _, headers, cells in _iter_markdown_table_lines(sticky_body):
      if cells is None:
        continue
      first_cell = cells[0].strip("`").strip()
      matches_row = first_cell == finding_id or (
          index is not None and first_cell == str(index)
      )
      if not matches_row:
        continue

      if headers and len(headers) == len(cells):
        row = dict(zip(headers, cells, strict=True))
        if not level_from_comment:
          row_level = _normalize_sarif_level(
              row.get("severity") or row.get("level") or ""
          )
          if row_level is not None:
            level = row_level
        row_rule = (
            (row.get("rule") or row.get("rule id") or "").strip("`").strip()
        )
        if row_rule and row_rule != "—" and rule_id == "unknown":
          rule_id = row_rule
        row_loc = row.get("location") or row.get("file") or ""
        loc_path, loc_start, loc_end = _parse_location_cell(row_loc)
        if loc_path and not file_path:
          file_path, start_line, end_line = loc_path, loc_start, loc_end
        row_title = (
            row.get("title") or row.get("finding") or row.get("message") or ""
        ).strip()
        if row_title and row_title != "—" and not title:
          title = row_title
      elif len(cells) >= 4:
        col1_level = _normalize_sarif_level(cells[1])
        if col1_level is not None:
          if not level_from_comment:
            level = col1_level
          col2_rule = cells[2].strip("`").strip()
          if col2_rule and col2_rule != "—" and rule_id == "unknown":
            rule_id = col2_rule
          loc_path, loc_start, loc_end = _parse_location_cell(cells[3])
          if loc_path and not file_path:
            file_path, start_line, end_line = loc_path, loc_start, loc_end
        else:
          col1_rule = cells[1].strip("`").strip()
          if col1_rule and col1_rule != "—" and rule_id == "unknown":
            rule_id = col1_rule
          loc_path, loc_start, loc_end = _parse_location_cell(cells[2])
          if loc_path and not file_path:
            file_path, start_line, end_line = loc_path, loc_start, loc_end
          col3_title = cells[3].strip()
          if not title and col3_title and col3_title != "—":
            title = col3_title
      break

    if index is not None:
      section_details, section_location = _extract_finding_section_fields(
          sticky_body, index
      )
      if section_details:
        details = section_details
      if not file_path and section_location:
        file_path, start_line, end_line = _parse_location_cell(section_location)

  if title and details:
    message = f"{title}: {details}"
  elif title:
    message = title
  elif details:
    message = details
  else:
    message = ""

  return SarifDocument.from_finding(
      Finding(
          finding_id=finding_id,
          rule_id=rule_id,
          level=level,
          message=message,
          file_path=file_path,
          start_line=start_line,
          end_line=end_line,
      )
  ).data


# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
def mark_summary_finding_dismissed(
    sticky_body: str,
    finding_id: str,
    *,
    row_index: int | None = None,
) -> str | None:
  """Rewrites the matching sticky summary row's status cell to `CELL_DISMISSED`.

  Args:
    sticky_body: Existing sticky summary Markdown comment body.
    finding_id: Target finding identifier to match in column 0.
    row_index: Optional 1-based numeric finding index for numbered summary rows.

  Returns:
    Updated summary Markdown body when at least one row changed, or `None` if
    no matching status cell was modified.
  """
  if not sticky_body:
    return None
  updated_lines: list[str] = []
  changed = False
  for raw_line, line_body, line_ending, headers, cells in (
      _iter_markdown_table_lines(sticky_body)
  ):
    if cells is not None:
      first_cell = cells[0].strip("`").strip()
      matches_row = first_cell == finding_id or (
          row_index is not None and first_cell == str(row_index)
      )
      has_status_col = headers is None or (
          len(headers) == len(cells)
          and ("fix" in headers[-1] or "status" in headers[-1])
      )
      if matches_row and has_status_col:
        pipe_indices = _unescaped_pipe_indices(line_body)
        if len(pipe_indices) >= 3:
          new_line = (
              f"{line_body[: pipe_indices[-2] + 1]}"
              f" {CELL_DISMISSED} "
              f"{line_body[pipe_indices[-1]:]}{line_ending}"
          )
          if new_line != raw_line:
            changed = True
          updated_lines.append(new_line)
          continue
    updated_lines.append(raw_line)
  return "".join(updated_lines) if changed else None
