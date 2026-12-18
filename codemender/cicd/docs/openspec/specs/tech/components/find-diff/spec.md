<!--
sdd_spec_id: docs/openspec/specs/tech/components/find-diff/spec.md
sdd_level: COMPONENT
sdd_implements:
  - docs/openspec/specs/tech/systems/codemender-runner/spec.md
  - docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md
sdd_extends: NONE
-->

# Find-Diff Component Specification: Differential Vulnerability Scanning (`cm-runner find-diff`)

**Implements Spec:** [CodeMender Runner](../../systems/codemender-runner/spec.md), [Security and Trust Zones](../../systems/security-and-trust-zones/spec.md)

**Extends Spec:** NONE

**Governing Journeys:**
- **Pull Request / Merge Request Contributor (`pr-author`)**: See [User Journeys](../../../index.md#user-journeys) (`docs/openspec/specs/journeys/pr-automated-remediation/spec.md`) for fast impact-aware differential scanning on proposed code changes.
- **Platform & Security Operator (`ci-operator`)**: As an operator integrating `cm-runner find-diff` into CI/CD or standalone runs, I want deterministic SARIF 2.1.0 `stdout` output, optional `report.sarif` / `report.md` artifacts, bounded worker concurrency, and clean repository working trees.

## Overview

This specification defines the functional requirements, command-line interface,
SARIF `stdout` output contract, and `--out` artifact contract for the
`cm-runner find-diff` subcommand.

`cm-runner find-diff` provides a streamlined CLI command built on CodeMender's
native impact-aware differential scanner
(`cm find <repo> -y --bypass-warning --diff=<base> --diff-workers=<N> --fail-on NONE`) followed
by report extraction (`cm report --format sarif`, and `cm report --format md`
when `--out` is specified). It relies on `cm`'s built-in defaults for diff
filtering and impact resolution while configuring `--diff-workers` (default
`8`, configurable from `1` to `16`) for parallelization, leaves the `cm` sandbox
intact, writes a single compact (non-pretty-printed)
[OASIS SARIF v2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
JSON document to `stdout`, and optionally writes `report.sarif` and `report.md`
to a caller-specified `--out` directory.

This specification is governed by and references:

- [CodeMender Find Modes (`cm find`, `--diff`, `--deep`)](https://docs.cloud.google.com/gemini-enterprise-agent-platform/agents/codemender/find-modes)
  — Official Google Cloud documentation for `cm find` scanning modes and flags.
- [CodeMender Runner System Specification](../../systems/codemender-runner/spec.md) and [Security and Trust Zones](../../systems/security-and-trust-zones/spec.md)
- [ADR-0002: Split-Stream Machine-Readable CLI Output and Exit Code Contract](../../../../../adr/ADR-0002.md)
- [ADR-0005: Single Multi-Platform Repository with Independently Installable Packages](../../../../../adr/ADR-0005.md)
- [ADR-0003: Environment Variable Scrubbing When Running `cm`](../../../../../adr/ADR-0003.md)
- [Timeouts Component Specification](../timeouts/spec.md) — Layer 1 inner `cm` CLI and report budgets.

## Requirements

### REQ-0001: CLI Subcommand Registration & Minimal Argument Surface {#req-0001}

The `cm-runner` CLI MUST provide the `find-diff` subcommand (running automatic
`init` beforehand unless `--no-init` is passed).

To keep the CLI surface lean and rely on `cm`'s defaults and
[Security and Trust Zones REQ-0008](../../systems/security-and-trust-zones/spec.md#req-0008)
configuration layering, `find-diff` MUST accept only the following
command-specific flags:

- `--repo PATH`: Path to the target Git repository to scan (default: `.`).
- `--base REF`: Target Git reference (branch, tag, or commit SHA, such as
  `origin/main`) to diff against (default: `HEAD`).
- `--out DIR`: Optional directory path where report artifacts (`report.sarif`
  and `report.md`) are written.
- `--diff-workers N`: Optional number of concurrent workers for `cm find --diff`
  (default: `8`, valid range: `1..16`).
- `--timeout-sec SECONDS`: Optional timeout override in seconds for the
  `cm find --diff` subprocess (default: Layer 1 `FIND_DIFF_TIMEOUT_SEC`, valid
  range: `1..86400`).

All user-supplied filesystem paths (`--repo` and `--out`) MUST be normalized to
resolved absolute paths with user home expansion so user home directory prefixes (`~`),
relative segments (`..`), and symlinks are deterministically resolved.

#### Scenario: Default Differential Scan Invocation

- **GIVEN** a valid Git repository in the current working directory
- **WHEN** `cm-runner find-diff` is invoked with no optional flags
- **THEN** the command resolves `--repo` to the current working directory,
  targets `--base HEAD`, leaves `--out` unset by default, and defaults
  `--diff-workers` to `8`.

#### Scenario: Tilde Expansion on Repository and Output Paths

- **GIVEN** a caller invokes `cm-runner find-diff --repo ~/project --out ~/out`
- **WHEN** `cm-runner find-diff` resolves the arguments
- **THEN** both `--repo` and `--out` are expanded to
  absolute paths under the user's home directory rather than treated as literal
  relative `~` directories.

______________________________________________________________________

### REQ-0002: Input Validation & Pre-Flight Checks {#req-0002}

The `find-diff` command MUST validate all CLI options, target paths, and the
target Git reference prior to invoking `cm find`:

1. **Command-Line Argument Validation (Exit Code `2`):**
   - If `--repo` does not exist or is not a directory,
     `cm-runner find-diff` MUST log the reason to `stderr`, write nothing to `stdout`,
     and return exit code `2`.
   - If `--base` is empty or contains only whitespace, `cm-runner find-diff` MUST log the
     reason to `stderr`, write nothing to `stdout`, and return exit code `2`.
   - If `--out` points to an existing regular file rather than a directory,
     `cm-runner find-diff` MUST log the reason to `stderr`, write nothing to `stdout`,
     and return exit code `2`.
   - If `--diff-workers` is not an integer between `1` and `16`, `cm-runner find-diff`
     MUST log the reason to `stderr`, write nothing to `stdout`, and return exit
     code `2`.
   - If `--timeout-sec` is supplied and is not a finite number between `1` and
     `86400`, `cm-runner find-diff` MUST log the reason to `stderr`, write
     nothing to `stdout`, and return exit code `2`.
1. **Git Repository & Base Reference Pre-Flight Checks (Exit Code `3`):**
   - Before invoking `cm find --diff`, `find-diff` MUST verify that `--repo`
     resides inside a valid Git working tree. If not, the command MUST exit
     early, logging the error to `stderr`, writing nothing to `stdout`, and
     returning exit code `3`.
   - Before invoking `cm find --diff`, `find-diff` MUST verify that `--base` is
     a valid, existing Git commit reference in `--repo` that does not start with
     `-` (e.g., via `git rev-parse --verify --quiet --end-of-options <base>^{commit}`). If
     `--base` is invalidly formatted or does not resolve to an existing
     reference in `--repo`, the command MUST exit early without spawning `cm`,
     log the error to `stderr`, write nothing to `stdout`, and return exit code
     `3`.

#### Scenario: Rejecting Non-Directory `--repo` Argument

- **GIVEN** `/workspace/src/app.py` is a regular file (or `/nonexistent` does
  not exist)
- **WHEN** `cm-runner find-diff --repo /workspace/src/app.py` is executed
- **THEN** `cm-runner find-diff` logs an error to `stderr`, emits zero
  bytes on `stdout`, and exits with code `2`.

#### Scenario: Rejecting Empty Base Reference

- **GIVEN** a caller supplies an empty or whitespace-only `--base` argument
- **WHEN** `cm-runner find-diff --base ""` or `cm-runner find-diff --base "   "`
  is executed
- **THEN** `cm-runner find-diff` exits early before running Git or `cm find`,
  writes a usage error to `stderr`, emits zero bytes on `stdout`, and exits with
  code `2`.

#### Scenario: Rejecting Out-of-Range `--diff-workers`

- **GIVEN** a caller supplies `--diff-workers 0` or `--diff-workers 17`
- **WHEN** `cm-runner find-diff --diff-workers 17` is executed
- **THEN** `cm-runner find-diff` exits early before running Git or `cm find`,
  writes a usage error naming `--diff-workers` and the `1..16` range to
  `stderr`, emits zero bytes on `stdout`, and exits with code `2`. A
  non-integer value (e.g., `--diff-workers abc`) is rejected by the argument
  parser, also with exit code `2` and nothing on `stdout`.

#### Scenario: Non-Git Directory Target

- **GIVEN** `/tmp/not-a-repo` is an existing directory that is not a Git working
  tree
- **WHEN** `cm-runner find-diff --repo /tmp/not-a-repo` is executed
- **THEN** the Git pre-flight check fails fast, logs the error to `stderr`,
  emits zero bytes on `stdout`, and exits with code `3`.

#### Scenario: Exiting Early When `--base` Is Invalidly Formatted or Does Not Exist

- **GIVEN** `--base` is invalidly formatted (e.g., `origin/..bad..ref`) or does
  not exist in `--repo` (e.g., `origin/nonexistent`)
- **WHEN** `cm-runner find-diff --base origin/nonexistent` is executed
- **THEN** the Git pre-flight check fails before `cm` is invoked, logs the invalid/missing reference error to
  `stderr`, emits zero bytes on `stdout`, and exits with code `3`.

______________________________________________________________________

### REQ-0003: Two-Step Differential Scan & SARIF Extraction (`cm find --diff` + `cm report --format sarif`) {#req-0003}

In accordance with [ADR-0005](../../../../../adr/ADR-0005.md),
`cm-runner find-diff` MUST operate strictly against the local Git repository and
`cm` CLI without communicating with repository hosting APIs, running `cm` with
closed `stdin`, separate `stdout`/`stderr` capture, and explicit timeouts.

`cm-runner find-diff` MUST execute the differential scan and report extraction
in two steps via `cm`, relying on `cm find --diff` to filter
findings to those relevant to the diff:

1. **Step 1 — Differential Scan (`cm find --diff`):** Invoke `cm` in `--repo`
   using `cm`'s built-in defaults for diff filtering, neighbor depth, and
   sandbox isolation, with `--diff-workers=<N>`:
   - Positional target `<repo_path>` and non-interactive confirmation flag `-y`.
   - `--bypass-warning` to bypass the interactive responsibility confirmation in non-interactive CI environments (matching `cm fix` and `cm verify`).
   - `--diff=<base_ref>` (where `<base_ref>` defaults to `HEAD`).
   - `--diff-workers=<N>` (default `8` unless the
     caller passes `--diff-workers`; valid range `1..16`, as supported by `cm`).
   - `--fail-on NONE` so that `cm find --diff` does not exit with code `1` when
     vulnerabilities are discovered, allowing `cm-runner` to distinguish clean
     scan completion (exit `0`) from genuine execution errors (exit `3`).
   - Outer circuit-breaker timeout governed by the Layer 1 `find-diff` budget
     in [Timeouts](../timeouts/spec.md#req-0001) (sized above `cm find --diff`'s
     per-file `--diff-job-timeout`), unless overridden via `--timeout-sec`.
   - All human-readable progress output produced by `cm find --diff` on its
     subprocess `stdout` and `stderr` MUST be forwarded to `cm-runner`'s
     `stderr`.
1. **Step 2 — SARIF Report Extraction (`cm report --format sarif`):** Once
   `cm find --diff` completes with exit code `0`, invoke
   `cm report --format sarif` in `--repo` under the Layer 1 `report` timeout
   ([Timeouts](../timeouts/spec.md#req-0001))
   to extract the SARIF 2.1.0 report from subprocess `stdout` while forwarding
   any subprocess `stderr` diagnostic lines to `cm-runner`'s `stderr`.

#### Scenario: Running `cm find --diff` Followed by `cm report --format sarif`

- **GIVEN** `--repo /workspace` and `--base origin/main`
- **WHEN** `cm-runner find-diff --repo /workspace --base origin/main` executes
- **THEN** `cm` is first invoked with
  `["find", "/workspace", "-y", "--bypass-warning", "--diff=origin/main", "--diff-workers=8", "--fail-on", "NONE"]`
  in `/workspace` under the Layer 1 `find-diff` timeout, and upon exit code `0`
  is next invoked with `["report", "--format", "sarif"]` in `/workspace` under
  the Layer 1 `report` timeout ([Timeouts](../timeouts/spec.md#req-0001)).

#### Scenario: Passing a Caller-Selected `--diff-workers` to `cm find --diff`

- **GIVEN** `--repo /workspace`, `--base origin/main`, and `--diff-workers 16`
- **WHEN** `cm-runner find-diff --repo /workspace --base origin/main --diff-workers 16`
  executes
- **THEN** `cm` is first invoked with
  `["find", "/workspace", "-y", "--bypass-warning", "--diff=origin/main", "--diff-workers=16", "--fail-on", "NONE"]`.

#### Scenario: Forwarding `cm` Progress Streams to `stderr` While Preserving `stdout` Purity

- **GIVEN** `cm find --diff` writes progress banners
  (`"Impact-Aware PR Delta Scan"`) to its subprocess `stdout` and `stderr`, and
  `cm report --format sarif` writes session diagnostics to its subprocess
  `stderr` and SARIF JSON to its subprocess `stdout`
- **WHEN** `cm-runner find-diff` executes
- **THEN** all `cm find --diff` output and `cm report` `stderr` lines are routed
  to `cm-runner`'s `stderr`, and `cm-runner`'s `stdout` contains only the
  single-line SARIF 2.1.0 JSON output.

#### Scenario: Enforcing Outer Timeout Bounds

- **GIVEN** `cm find --diff` hangs beyond its Layer 1 timeout
  ([Timeouts](../timeouts/spec.md#req-0001))
- **WHEN** the subprocess times out
- **THEN** `cm-runner find-diff` logs a timeout diagnostic to `stderr`, does not
  call `cm report`, emits zero bytes to `stdout`, and exits with code `3`.

______________________________________________________________________

### REQ-0004: Subprocess Environment Passthrough & Working Tree Cleanliness {#req-0004}

In accordance with [ADR-0003](../../../../../adr/ADR-0003.md),
`cm-runner find-diff` MUST pass the caller's environment unmodified when
spawning `cm` without denylist environment scrubbing, inheriting the container
environment so that parent `cm` can
authenticate to the CodeMender backend via GCP Application Default Credentials
while `cm`'s native sandbox manages the isolated child worker environment and
scratch temporary directory.
`cm-runner find-diff` MUST NOT create a `.codemender_cache/` directory or any
other untracked files inside `--repo`.

#### Scenario: Passing Inherited Environment Without `.codemender_cache` Pollution

- **GIVEN** a clean Git repository at `/workspace`
- **WHEN** `cm-runner find-diff --repo /workspace` invokes `cm`
- **THEN** `cm` receives the inherited environment unmodified without denylist
  scrubbing, and no `/workspace/.codemender_cache` or untracked files are
  created inside `/workspace`.

______________________________________________________________________

### REQ-0005: Compact Single-Line SARIF 2.1.0 Output on `stdout` {#req-0005}

On successful scan completion (exit code `0`), `cm-runner find-diff` MUST parse
the
[OASIS SARIF v2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
JSON document produced by `cm report --format sarif` and write it to `stdout` as
a **single, compact (non-pretty-printed) UTF-8 JSON line** terminated by `\n`:

1. **Single-Line Compact SARIF Document:** `stdout` MUST contain exactly 1 line
   consisting of the serialized
   [OASIS SARIF v2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
   JSON object with no embedded newlines.
1. **Clean Runs (`0` Findings):** When zero findings are discovered, `stdout`
   MUST still emit the valid single-line SARIF 2.1.0 JSON document with
   `"results": []` inside `runs[0]`.

#### Concrete `stdout` Examples

**Example 1 — Raw `stdout` when 2 findings are discovered (exact 1-line compact
SARIF 2.1.0 output):**

```json
{"$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json", "version": "2.1.0", "runs": [{"tool": {"driver": {"name": "CodeMender", "version": "0.16.0"}}, "results": [{"ruleId": "CWE-78", "level": "error", "message": {"text": "OS Command Injection in archive extractor: Untrusted filename user_archive is passed directly to os.system('/bin/sh -c'), allowing shell metacharacter injection."}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/archive/unpack.py"}, "region": {"startLine": 18, "endLine": 19}}}]}, {"ruleId": "CWE-89", "level": "error", "message": {"text": "SQL Injection in user lookup query: User-supplied user_id is interpolated directly into the SQL query string without parameterization."}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/db/users.py"}, "region": {"startLine": 42, "endLine": 45}}}]}]}]}
```

**Example 2 — Raw `stdout` when 0 findings are discovered (exact 1-line compact
SARIF 2.1.0 output with empty `results`):**

```json
{"$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json", "version": "2.1.0", "runs": [{"tool": {"driver": {"name": "CodeMender", "version": "0.16.0"}}, "results": []}]}
```

#### Scenario: Emitting Compact Single-Line SARIF on `stdout`

- **GIVEN** `cm report --format sarif` returns a multi-line SARIF 2.1.0 JSON
  document with 2 findings
- **WHEN** `cm-runner find-diff` completes
- **THEN** `stdout` contains exactly 1 line (no pretty-printing) that parses as
  a valid SARIF 2.1.0 JSON object with 2 entries in `runs[0].results`, and the
  command exits with code `0`.

#### Scenario: Clean Diff with Zero Findings

- **GIVEN** `cm report --format sarif` returns a SARIF 2.1.0 document with zero
  findings (`"results": []`)
- **WHEN** `cm-runner find-diff` completes
- **THEN** `stdout` contains 1 compact SARIF 2.1.0 JSON line with
  `"results": []`, a human-readable clean summary is logged to `stderr`, and the
  command exits with code `0`.

______________________________________________________________________

### REQ-0006: Report Artifact Generation (`--out`) {#req-0006}

When `--out DIR` is specified, `cm-runner find-diff` MUST create `DIR` if it
does not exist and write the following two artifacts inside `DIR` before writing
the SARIF document to `stdout`:

1. `report.sarif`: The
   [OASIS SARIF v2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
   JSON document retrieved from `cm report --format sarif`.
1. `report.md`: The GitHub-Flavored Markdown report retrieved by invoking
   `cm report --format md` in `--repo` under the Layer 1 `report` timeout
   ([Timeouts](../timeouts/spec.md#req-0001)).

When `--out` is omitted, `cm-runner find-diff` MUST NOT invoke
`cm report --format md` and MUST NOT write report files to the repository
working tree or any other directory outside `~/.codemender`.

#### Scenario: Writing `report.sarif` and `report.md` to `--out` Directory

- **GIVEN** `--out /tmp/cm-artifacts` is passed and 1 finding is discovered
- **WHEN** `cm-runner find-diff --out /tmp/cm-artifacts` completes
- **THEN** `cm` is invoked with `["report", "--format", "md"]` after
  `["report", "--format", "sarif"]`, `/tmp/cm-artifacts/report.sarif` and
  `/tmp/cm-artifacts/report.md` are created with valid contents, and the
  repository working tree remains clean (`git status --porcelain` is unchanged).

______________________________________________________________________

### REQ-0007: Coarse Exit Codes & Failure Atomicity {#req-0007}

`cm-runner find-diff` MUST enforce the coarse exit code contract defined in
[ADR-0002](../../../../../adr/ADR-0002.md):

- `0`: The differential scan and report extraction completed
  without execution errors, regardless of whether `0` or $N$ findings were
  discovered.
- `2`: Invalid CLI arguments (e.g., unknown flags,
  non-directory `--repo`, empty `--base` reference, `--diff-workers` outside
  `1..16`, `--timeout-sec` outside `1..86400`, or `--out` pointing to an
  existing regular file).
- `3`: Any execution failure, including a missing or
  broken `cm` binary, non-Git `--repo` workspace, invalidly formatted or
  non-existent `--base` Git reference, non-zero exit from `cm find --diff` or
  `cm report`, Layer 1 timeout expiration
  ([Timeouts](../timeouts/spec.md#req-0001)), unreadable/corrupt SARIF JSON output from
  `cm report --format sarif`, or filesystem write failure in `--out`.

On any exit code `2` or `3`, `cm-runner find-diff` MUST NOT emit any bytes to
`stdout`, guaranteeing that failed runs never produce corrupt or misleading
output for downstream CI stages.

#### Scenario: Malformed or Empty SARIF Output from `cm report --format sarif`

- **GIVEN** `cm find --diff` and `cm report --format sarif` exit with code `0`,
  but `cm report --format sarif` writes truncated or invalid JSON to `stdout`
- **WHEN** `cm-runner find-diff` attempts to parse the SARIF output
- **THEN** the command logs a parse failure diagnostic to `stderr`, emits zero
  bytes to `stdout`, and exits with code `3`.

#### Scenario: Non-Zero `cm` Exit Code on Backend or Scan Failure

- **GIVEN** `cm find --diff` encounters a backend gRPC error or hits its
  per-file `--diff-job-timeout` session limit
- **WHEN** `cm find --diff` exits with return code `1` and writes an error to
  `stderr`
- **THEN** `cm-runner find-diff` forwards the error details to `stderr`, skips
  `cm report`, emits zero bytes to `stdout`, and exits with code `3`.

#### Scenario: Atomic Failure When `--out` Directory Cannot Be Written

- **GIVEN** `cm report --format sarif` returns 2 findings, but
  `--out /dev/null/invalid` cannot be created or written
- **WHEN** `cm-runner find-diff --out /dev/null/invalid` attempts to write
  `report.sarif` and `report.md`
- **THEN** artifact generation runs before `stdout` emission, so `stdout`
  remains completely empty (`0` bytes), the error is logged to `stderr`, and the
  command exits with code `3`.
