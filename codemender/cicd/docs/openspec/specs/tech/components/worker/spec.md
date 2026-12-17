<!--
sdd_spec_id: docs/openspec/specs/tech/components/worker/spec.md
sdd_level: COMPONENT
sdd_implements:
  - docs/openspec/specs/tech/systems/codemender-runner/spec.md
  - docs/openspec/specs/tech/systems/distributed-execution-and-transit/spec.md
  - docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md
sdd_extends: docs/openspec/specs/tech/components/runner-container-packaging/spec.md
-->

# Worker Component Specification: Sandbox Container Worker (`launcher.worker` / `cm-worker`)

**Implements Spec:** [CodeMender Runner](../../systems/codemender-runner/spec.md), [Distributed Execution and Transit](../../systems/distributed-execution-and-transit/spec.md), [Security and Trust Zones](../../systems/security-and-trust-zones/spec.md)

**Extends Spec:** [Runner Container Packaging](../runner-container-packaging/spec.md)

**Governing Journeys:** [User Journeys](../../../index.md#user-journeys) (`docs/openspec/specs/journeys/pr-automated-remediation/spec.md`, `docs/openspec/specs/journeys/pr-on-demand-verify/spec.md`)
- **Pull Request Contributor (`pr-author`)**: As a developer waiting on
  automated security scans and patch suggestions, I want the sandbox container
  worker (`cm-worker`) to execute `find-diff`, `fix`, and `verify` tasks
  deterministically across local Docker/gVisor and Google Cloud Run Jobs,
  preserving executable file modes in my repository and capturing clear failure
  logs when a run fails or is preempted.
- **CI / Security Operator (`ci-operator`)**: As a security
  lead governing untrusted code execution in
  [Runner Container Packaging](../runner-container-packaging/spec.md), I need the
  inside-container worker to run with zero repository host credentials
  (`packages/repohost` never imported or installed), rehydrate Git bundle
  snapshots safely via `git clone`, isolate each task in
  container-private scratch storage (`/tmp/work`), and communicate exclusively
  through a scoped `ArtifactCache`.

## Overview

This specification defines the normative command-line interface, dependency
injection boundaries, 4-step task execution protocol, snapshot rehydration
security controls, structured receipt contract, and preemption signal handling
for `launcher.worker.Worker` and the `cm-worker` console script entrypoint in
`packages/launcher`.

As established in
the [CodeMender Runner System Design](../../systems/codemender-runner/design.md)
(Decision 2 and Runtime Contracts), `Launcher` (on the trusted outer CI host) and
`Worker` (inside the untrusted sandbox container) form the client and server
halves of a unified container execution protocol. Whether a container is started
locally under Docker/gVisor (`runsc`) or remotely on Google Cloud Run Jobs or
GKE, the same container image (`docker/runner.Dockerfile`, governed by
[Runner Container Packaging](../runner-container-packaging/spec.md)) sets
`ENTRYPOINT ["cm-worker"]` and invokes `Worker.run_task(task_id)` against an
injected `ArtifactCache` ([ArtifactCache](../artifact-cache/spec.md):
`launcher.cache.ArtifactCache` / `open_artifact_cache`). Standalone local runs
outside of a CI/CD pipeline can still use the same container image directly by
overriding the entrypoint (`docker run --entrypoint cm-runner`).

Detailed component architecture, data models (`RunManifest` and
`ExecutionReceipt`), sequence flows, and error/exit-code mappings are specified
in [design.md](design.md).

This specification is governed by and references:
- [CodeMender Runner System Design](../../systems/codemender-runner/design.md)
  (Decision 2 and Runtime Contracts): Unified `Worker` (`cm-worker`) 4-step execution
  protocol, `ArtifactCache` dependency injection, and Two-Way Door container
  invariants.
- [ADR-0005](../../../../../adr/ADR-0005.md):
  Three-package workspace layout (`packages/{codemender,launcher,repohost}`),
  co-located unit tests, and `cm-worker = "launcher.worker:main"` entrypoint.
- [Distributed Execution and Transit System Specification](../../systems/distributed-execution-and-transit/spec.md)
  and [Design](../../systems/distributed-execution-and-transit/design.md):
  Bounded-history Git bundle transit (`shared/repo.bundle`), container-private
  ephemeral scratch hydration, structured execution receipts, failure-spill
  logging, and preemption exit-code handling (`0`, `2`, `3`, `130`, `143`).
- [Security and Trust Zones System Specification](../../systems/security-and-trust-zones/spec.md)
  and [Design](../../systems/security-and-trust-zones/design.md):
  Zone 2 container isolation, Git bundle rehydration (`REQ-0003`), and global
  `~/.codemender/config.yaml` baseline vs. directional
  `.codemender/{config,command_policy}.yaml` project configuration (`REQ-0008`).
- [ADR-0003](../../../../../adr/ADR-0003.md): Subprocess
  environment pass-through without denylist scrubbing or
  `<repo_dir>/.codemender_cache` redirection.
- [ADR-0002](../../../../../adr/ADR-0002.md):
  Split-stream output purity (`stderr` for human diagnostics, coarse exit codes
  `0`, `2`, `3`, and cross-boundary `--out` artifacts).
- [Runner Container Packaging](../runner-container-packaging/spec.md): Lean runner container
  packaging (`docker/runner.Dockerfile`) with `ENTRYPOINT ["cm-worker"]`.
- [Find-Diff](../find-diff/spec.md), [Fix](../fix/spec.md), and
  [Verify](../verify/spec.md): Downstream `cm-runner` subcommand contracts
  (bounded Git history, clean working tree invariants, SARIF `properties.status`,
  and raw binary diff output).
- [RepoHost](../repohost/spec.md),
  [GitHub](../github/spec.md), and
  [GitLab](../gitlab/spec.md): Outer CI/CD orchestration workflows,
  `no_fix` vs. infrastructure failure reporting, and sandbox container mount/env
  contracts.
- [Launcher Component Specification](../launcher/spec.md) and [Design](../launcher/design.md):
  Host-side `Launcher` client staging, local Docker / Cloud Run dispatch,
  cancellation, and receipt/log recovery counterpart realized jointly with
  `ArtifactCache` and `Worker`.
- [ArtifactCache](../artifact-cache/spec.md) (`launcher.cache.ArtifactCache`, `open_artifact_cache`,
  `RunManifest`, `ExecutionReceipt`, and
  `launcher.cache.errors.ArtifactCacheError`): Typed client-worker communication
  protocol (`vcs-cloudrun-comms`) and short-lived `file://` / `gs://` artifact
  cache abstraction seam over `fsspec`.

______________________________________________________________________

## Requirements

### REQ-0001: `cm-worker` CLI Entrypoint & Argument Validation {#req-0001}

`packages/launcher/pyproject.toml` MUST register the console script entrypoint
`cm-worker = "launcher.worker:main"` under `[project.scripts]`.

The `cm-worker` CLI entrypoint MUST accept the following command-line flags:
1. `--cache-uri <URI>`: **Required.** Non-empty `file://` or `gs://` URI
   identifying the scoped `ArtifactCache` root.
2. `--task-id <ID>`: **Required.** Non-empty logical task identifier matching a
   single path segment (e.g., `find`, `fix-finding-001`, `verify-finding-001`).
   To prevent cache path traversal, `--task-id` MUST NOT be empty, whitespace-only,
   `.`, `..`, or contain path or scheme separators (`/`, `\`, or `:`).
3. `--work-dir <DIR>`: **Optional.** Local container-private scratch directory
   path (default: `/tmp/work`, expanding `~` and rejecting empty/whitespace
   values, symbolic links, or existing non-directories with exit code `2`).

`cm-worker` MUST emit zero bytes to `sys.stdout` across all execution paths
(both success and failure) per [ADR-0002](../../../../../adr/ADR-0002.md) and the
[Distributed Execution and Transit System Design](../../systems/distributed-execution-and-transit/design.md).
If required flags are missing, empty, or invalid, or if unknown flags are
supplied, `cm-worker` MUST write a diagnostic error message to `sys.stderr`,
emit zero bytes to `sys.stdout`, and exit with code `2`
([ADR-0002](../../../../../adr/ADR-0002.md)). If
opening the `ArtifactCache` for `--cache-uri` raises `CacheConfigurationError`,
`CachePermissionError`, or `CacheTransientError` ([ArtifactCache](../artifact-cache/spec.md)),
`cm-worker` MUST log the failure to `sys.stderr`, emit zero bytes to
`sys.stdout`, and exit with code `3`.

#### Scenario: Valid CLI Invocation Dispatches Worker Task

- **GIVEN** a populated `ArtifactCache` at `file:///cache` with task `find`
- **WHEN** `cm-worker --cache-uri file:///cache --task-id find` is invoked
- **THEN** `cm-worker` connects to the `ArtifactCache` at `file:///cache`,
  executes task `find` using the default `/tmp/work` scratch directory, emits
  zero bytes to `stdout`, and exits with the task's resulting exit code.

#### Scenario: Missing or Invalid CLI Arguments Return Exit Code 2

- **GIVEN** a caller invokes `cm-worker` without `--task-id` or with an invalid
  traversal task ID `--task-id ../escape`
- **WHEN** argument validation runs
- **THEN** `cm-worker` logs a usage error to `stderr`, writes nothing to
  `stdout`, and exits with code `2`.

______________________________________________________________________

### REQ-0002: DI, Package Isolation & Lazy Imports {#req-0002}

`Worker` MUST accept its `ArtifactCache` backend, local scratch directory path
(defaulting to `/tmp/work`), and an optional injectable CodeMender CLI adapter
(defaulting to locating and verifying the `cm` binary on `$PATH` on demand) via dependency injection so
that unit and integration tests can supply local cache backends and mocked
`codemender` adapters/handlers without network, cloud, or subprocess
dependencies.

To preserve the security and packaging invariants of
[ADR-0005](../../../../../adr/ADR-0005.md) and
the [CodeMender Runner System Design](../../systems/codemender-runner/design.md)
(Decision 2):
1. `Worker` MUST perform all transit reads and writes exclusively through the
   injected `ArtifactCache` protocol interface ([ArtifactCache](../artifact-cache/spec.md):
   `get_manifest`, `get_repo_archive`, `get_finding`, `put_task_output`,
   `put_receipt` and their underlying `ArtifactCache` primitives) and MUST NOT
   directly invoke `google.cloud.storage`, `gcloud storage`, or `gsutil`.
2. Both `Launcher` (client) and `Worker` (server) MUST depend downward on
   `launcher.cache` (`Launcher --> ArtifactCache <-- Worker`) for shared wire
   models (`RunManifest`, `ExecutionReceipt`) so neither peer
   imports the other.
3. `packages/launcher` (including `launcher.worker`) MUST contain zero imports
   of `packages/repohost` (`repohost`).
4. When `--cache-uri` uses the `file://` scheme, `cm-worker`
   MUST NOT import `google.cloud` or `gcsfs`, satisfying the Two-Way Door
   lazy-import invariant.

#### Scenario: Local `file://` Execution Without Cloud SDK Installed

- **GIVEN** optional cloud storage packages (`gcsfs` and `google.cloud`) are
  unavailable in the Python environment and `--cache-uri file:///tmp/cache` is
  provided
- **WHEN** `cm-worker --cache-uri file:///tmp/cache --task-id find` runs
- **THEN** `cm-worker` resolves the local `ArtifactCache` and completes the task
  without raising `ImportError` or `ModuleNotFoundError`.

#### Scenario: Zero `repohost` Imports in `launcher.worker`

- **GIVEN** all Python modules under `packages/launcher/src/launcher/`
- **WHEN** module imports are inspected
- **THEN** no module imports `repohost` or any submodule of `repohost`.

______________________________________________________________________

### REQ-0003: Step 1 — Scratch Initialization & Task Manifest Resolution (`RunManifest`) {#req-0003}

At the start of a task execution (before reading `manifest.json`), `Worker` MUST
clean any pre-existing contents under `work_dir` (default `/tmp/work`) and
create three separate sibling directories: `work_dir / "repo"`,
`work_dir / "inputs"`, and `work_dir / "out"`, initializing
`work_dir / "out" / "runner.log"`. Keeping `inputs/` and `out/` strictly outside
`work_dir / "repo"` guarantees that staged inputs and logs never dirty the
repository working tree ([Fix](../fix/spec.md) `REQ-0003`, [Verify](../verify/spec.md) `REQ-0003`) and
that `work_dir / "out" / "runner.log"` is ready to capture Step 1 validation
errors. `Worker` MUST also clean `work_dir` in a `finally` block after Step 4
output publication completes.

In Step 1, `Worker` MUST read and validate `tasks/<task_id>/input/manifest.json`
from `ArtifactCache` and deserialize it into a `RunManifest`:

1. **Supported Commands:** `RunManifest.command` MUST be one of `init`,
   `find-diff`, `fix`, or `verify`.
2. **Command-Specific & Optional Field Validation:**
   - For `find-diff`: `base_ref` MUST be a non-empty string specifying the Git
     base ref or SHA for differential scanning (`None` for `init`, `fix`, and
     `verify`).
   - For `fix` and `verify`: `finding_key` MUST be a canonical
     `findings/<id>.sarif` relative cache key whose `<id>` stem is a valid single
     path segment without `..`, `/`, `\`, or `:`.
   - When `diff_workers` is provided, it MUST be an integer in the inclusive
     range `1..16` ([Find-Diff](../find-diff/spec.md) `REQ-0002`).
3. **Failure Handling (`ArtifactCacheError` & Validation Mapping):**
   - **Exit Code `2`:** If reading `manifest.json` raises
     `ArtifactNotFoundError`, `ArtifactIntegrityError`, or
     `InvalidCacheKeyError`, or if `manifest.json` specifies an unknown
     `command`, omits required command-specific fields, or provides an
     out-of-range field (`ValidationError` / `ValueError`), `Worker` MUST log
     the validation error to `stderr` and `work_dir / "out" / "runner.log"`,
     publish an `ExecutionReceipt` with `status="FAILURE"`, `exit_code=2`, and
     a non-empty `error` string to `tasks/<task_id>/output/receipt.json` (along
     with `tasks/<task_id>/output/runner.log`), and return exit code `2`.
   - **Exit Code `3`:** If reading `manifest.json`
     raises `CacheConfigurationError`, `CachePermissionError`, or
     `CacheTransientError`, `Worker` MUST log the error to `stderr` and
     `work_dir / "out" / "runner.log"`, attempt to publish a failure
     `ExecutionReceipt` (`status="FAILURE"`, `exit_code=3`, and a non-empty
     `error` string), spill `runner.log` to `sys.stderr` if cache upload fails,
     and return exit code `3`.

#### Scenario: Valid `fix` Manifest Resolves Finding Key

- **GIVEN** `tasks/fix-finding-001/input/manifest.json` sets `command="fix"`,
  `task_id="fix-finding-001"`, and `finding_key="findings/finding-001.sarif"`
- **WHEN** `Worker` executes Step 1 for task `fix-finding-001`
- **THEN** `work_dir / "repo"`, `work_dir / "inputs"`, and `work_dir / "out"`
  are initialized cleanly and `RunManifest` is parsed with `command="fix"` and
  `finding_key="findings/finding-001.sarif"`.

#### Scenario: Missing `finding_key` for `fix` Task Fails With Exit Code 2

- **GIVEN** `tasks/fix-001/input/manifest.json` specifies `{"command": "fix"}`
  without `finding_key`
- **WHEN** `Worker` executes task `fix-001`
- **THEN** `Worker` writes the validation error to
  `work_dir / "out" / "runner.log"`, publishes `tasks/fix-001/output/receipt.json`
  with `status="FAILURE"`, `exit_code=2`, and a non-empty `error` message,
  uploads `tasks/fix-001/output/runner.log`, and returns `2`.

______________________________________________________________________

### REQ-0004: Step 2 — Scratch Rehydration via Git Bundle {#req-0004}

In Step 2, for all repository-backed commands (`init`, `find-diff`, `fix`,
`verify`), `Worker` MUST stage inputs into `work_dir / "inputs"` and materialize
the target repository into `work_dir / "repo"` while keeping `work_dir / "repo"`
free of untracked staging or output files ([Fix](../fix/spec.md) `REQ-0003`,
[Verify](../verify/spec.md) `REQ-0003`):

1. Download `shared/repo.bundle` from `ArtifactCache` to
   `work_dir / "inputs" / "repo.bundle"`.
2. Rehydrate the repository into `work_dir / "repo"`:
   - `Worker` MUST clone the repository by executing `git clone --quiet` from
     `work_dir / "inputs" / "repo.bundle"` into `work_dir / "repo"`.
   - `Worker` MUST check out `HEAD` in detached state (`git checkout --detach HEAD`).
   - Rehydration through `git clone` guarantees that Git's native packfile validation
     verifies object integrity, restores POSIX executable permissions (`0o755`),
     initializes a pristine `.git/config`, leaves `.git/hooks` inactive, and ensures
     a clean working tree and index.
3. **Git Safe Directory Registration:** `Worker` MUST attempt to register the unpacked
   repository path `work_dir / "repo"` as a trusted Git `safe.directory` (within a
   bounded timeout, ignoring missing `git` or non-fatal `git config` errors).
4. **Single-Finding SARIF Staging (`fix` and `verify`):** For `fix` and `verify`
   commands, `Worker` MUST download `manifest.finding_key` from `ArtifactCache`
   into `work_dir / "inputs" / <original_filename>` (outside `work_dir / "repo"`)
   so the original finding filename stem (e.g., `finding-001.sarif`) is
   preserved when `codemender` writes `<stem>.diff` or `<stem>.sarif` into
   `work_dir / "out"`.

If fetching `shared/repo.bundle` or `manifest.finding_key` from `ArtifactCache`
raises `ArtifactNotFoundError`, `ArtifactIntegrityError`, or
`InvalidCacheKeyError`, or if `git clone` fails, `Worker` MUST record an
`ExecutionReceipt` with `status="FAILURE"`, `exit_code=2`, and a non-empty `error`
string and return `2`. If `ArtifactCache` raises `CacheConfigurationError`,
`CachePermissionError`, or `CacheTransientError` during workspace staging,
`Worker` MUST record a failure receipt with `exit_code=3` and a non-empty
`error` string (or spill `runner.log` to `sys.stderr` if cache upload fails) and
return `3`.

#### Scenario: Rehydrating Repository from Bundle With Executable Script Permissions

- **GIVEN** `shared/repo.bundle` containing commits with an executable script `scripts/build.sh` (mode `0o755`)
- **WHEN** `Worker` materializes the workspace into `/tmp/work/repo` via `git clone`
- **THEN** `/tmp/work/repo/.git` exists directly at the root of `/tmp/work/repo`,
  `/tmp/work/repo/scripts/build.sh` retains executable permissions (`0o755`),
  the repository is on a detached `HEAD` commit, and `/tmp/work/repo` contains no
  untracked staging files from `/tmp/work/inputs`.

#### Scenario: Missing or Corrupt Bundle Fails With Exit Code 2

- **GIVEN** `shared/repo.bundle` does not exist in `ArtifactCache` or is corrupted
- **WHEN** `Worker` executes Step 2
- **THEN** `Worker` records an `ExecutionReceipt` with `status="FAILURE"`, `exit_code=2`,
  and returns exit code `2`.

______________________________________________________________________

### REQ-0005: Step 3 — `codemender` In-Process Execution & Stream Isolation {#req-0005}

In Step 3, `Worker` MUST execute the requested `codemender` command in process
against the staged repository and output directories:

1. **In-Process Command Execution:**
   - Resolve a working `cm` CLI (via the injected adapter or `$PATH` lookup with
     `cm --version` verification, failing the task with exit code `3` and a
     non-empty `receipt.error` if `cm` is unavailable or fails verification).
   - Dispatch `manifest.command` (`init`, `find-diff`, `fix`, or `verify`) in
     process targeting `work_dir / "repo"` and `work_dir / "out"`:
     - For repository commands (`find-diff`, `fix`, `verify`), `Worker` MUST run
       automatic `init` pre-flight validation first unless `"--no-init"` is
       present in `manifest.extra_args`, aborting early before the main command
       if `init` exits non-zero.
     - `init`: writes (overwriting any existing) global
       `~/.codemender/config.yaml` and validates
       environment readiness against `work_dir / "repo"` per
       [Security and Trust Zones REQ-0008](../../systems/security-and-trust-zones/spec.md#req-0008).
     - `find-diff`: runs differential scanning against `work_dir / "repo"` using
       `manifest.base_ref` and `manifest.diff_workers` (applying the default
       worker count when `manifest.diff_workers` is `None`) and writes outputs to
       `work_dir / "out"`.
     - `fix` and `verify`: run patch synthesis or verification against
       `work_dir / "repo"` using the staged single-finding SARIF file in
       `work_dir / "inputs"` and write outputs to `work_dir / "out"`.
2. **Environment Pass-Through Contract
   ([ADR-0003](../../../../../adr/ADR-0003.md),
   [GitHub](../github/spec.md),
   [GitLab](../gitlab/spec.md)):**
   - Child `cm` invocations MUST inherit the container process environment
     unmodified without denylist scrubbing or `<repo_dir>/.codemender_cache`
     redirection (so mounted credentials such as `GOOGLE_APPLICATION_CREDENTIALS`
     and `CODEMENDER_SANDBOX_*` settings flow through to `cm`).
3. **Stream Isolation & Live Log Capture
   ([ADR-0002](../../../../../adr/ADR-0002.md),
   [Find-Diff](../find-diff/spec.md), [Fix](../fix/spec.md),
   [Verify](../verify/spec.md)):**
   - `cm-worker` itself MUST emit zero bytes to its own `sys.stdout`.
   - `Worker` MUST capture all `codemender` diagnostic log records during command
     execution (temporarily applying `manifest.log_level` when specified and
     restoring the prior logger level afterward) into both `sys.stderr` and
     `work_dir / "out" / "runner.log"`.
   - For artifact-producing repository commands (`find-diff`, `fix`, `verify`),
     canonical output artifacts (`report.sarif`, `report.md`, `<finding>.diff`,
     `<finding>.sarif`) MUST be written strictly to `work_dir / "out"`, while
     command `stdout` artifact payloads are suppressed so duplicate SARIF JSON or
     raw binary diff bytes are never written to `runner.log` or `sys.stdout`.
   - For `init`, pre-flight check outcomes MUST be recorded in
     `work_dir / "out" / "runner.log"` and `sys.stderr` while emitting zero bytes
     to `cm-worker`'s `sys.stdout`.

#### Scenario: Running `find-diff` Isolates `runner.log` Diagnostics From Duplicate SARIF Stream Output

- **GIVEN** a `RunManifest` with `command="find-diff"`,
  `base_ref="origin/main"`, and `diff_workers=4`
- **WHEN** `Worker` executes Step 3
- **THEN** `Worker` runs automatic `init` followed by `find-diff` against
  `/tmp/work/repo` with `base="origin/main"` and `diff_workers=4`, writes
  `report.sarif` and `report.md` strictly to `/tmp/work/out`, captures
  diagnostic logs in `sys.stderr` and `/tmp/work/out/runner.log` without inline
  SARIF payloads, and emits zero bytes to `sys.stdout`.

#### Scenario: Running `init` Captures Check Outcomes Into `runner.log`

- **GIVEN** a `RunManifest` with `command="init"`
- **WHEN** `Worker` executes Step 3
- **THEN** `Worker` executes `init` against `/tmp/work/repo`, records check
  outcomes in `/tmp/work/out/runner.log` and `sys.stderr`, and emits zero bytes
  to `cm-worker`'s `sys.stdout`.

______________________________________________________________________

### REQ-0006: Step 4 — `ExecutionReceipt` & Artifact Publication {#req-0006}

In Step 4, after the `codemender` command finishes (or upon an earlier
validation/execution error), `Worker` MUST generate an `ExecutionReceipt` and
publish all task outputs to `tasks/<task_id>/output/` in `ArtifactCache`:

1. **Raw-Byte Output Artifact Upload & Role Mapping:**
   - Upload every regular non-symlink file produced in `work_dir / "out"` excluding `receipt.json` (such as `report.sarif`,
     `report.md`, `<finding>.diff`, `<finding>.sarif`, and `runner.log`) to
     `tasks/<task_id>/output/<filename>` as raw bytes (without text re-encoding
     or line-ending normalization, preserving `\r\n` and binary diff hunks per
     [Launcher REQ-0004](../launcher/spec.md#req-0004)).
   - Record uploaded files in `receipt.artifacts` using the deterministic role
     mapping: `runner.log` -> `"log"`, `models.json` -> `"models"`, `*.sarif`
     -> `"sarif"`, `*.md` -> `"report"`, and `*.diff` -> `"patch"`.
   - For `find-diff`, `fix`, and `verify` tasks, `Worker` SHOULD collect the
     distinct LLM model(s) `cm` actually used (via local `cm` run/stats state)
     and write a bounded JSON record to `work_dir / "out" / "models.json"` on
     a strictly best-effort basis; model-usage collection errors MUST NOT fail
     the task or alter its exit code.
2. **Active Finding Count Extraction:**
   - When a SARIF artifact (`report.sarif` or `<finding>.sarif`) is present in
     `work_dir / "out"`, parse `runs[0].results` and set `receipt.finding_count`
     to the count of results that are not dismissed (`properties.status != "DISMISSED"`
     and no suppression entry, per [Verify](../verify/spec.md) `REQ-0005`),
     defaulting to `0` if no SARIF file exists or if parsing fails.
3. **Receipt Serialization & Error Disambiguation (`no_fix` vs. Infrastructure Failure):**
   - Write `ExecutionReceipt` to `tasks/<task_id>/output/receipt.json`
     containing `status` (`"SUCCESS"` when `exit_code == 0`, `"FAILURE"`
     otherwise), `exit_code`, `command`, `task_id`, `started_at`,
     `completed_at`, `duration_seconds`, `finding_count`, `artifacts`, and
     `error`:
     - When `exit_code == 0`, `error` MUST be `None` (`null`).
     - When the `codemender` command runs to completion and returns non-zero
       exit code `3` (for example, `fix` returning `3` when no valid patch
       could be synthesized per [Fix](../fix/spec.md) `REQ-0007`), `Worker`
       MUST still complete Step 4 and publish `runner.log` and `receipt.json`
       with `status="FAILURE"`, `exit_code=3`, and `error=None` (`null`),
       allowing downstream [Launcher REQ-0004](../launcher/spec.md#req-0004)
       and [RepoHost REQ-0003](../repohost/spec.md#req-0003) to
       distinguish a normal `no_fix` outcome (`error is None`, diagnostics in
       `runner.log`) from a worker/infrastructure failure.
     - When `Worker` itself encounters a manifest/archive validation error
       (`exit_code == 2`), `codemender` usage error (`exit_code == 2`), missing
       `cm` binary (`FileNotFoundError`), `ArtifactCacheError` / storage I/O
       exception, or preemption signal (`130` / `143`), `error` MUST be a
       non-empty human-readable string describing the failure.
4. **Exit Code Propagation:**
   - If the `codemender` command returns `0`, `Worker` MUST return `0`
     regardless of `finding_count`.
   - If the `codemender` command returns `2` (usage error), `Worker` MUST return
     `2`.
   - If the `codemender` command returns any other non-zero code (or `cm` is
     missing), or if `ArtifactCache` raises `CacheConfigurationError`,
     `CachePermissionError`, `CacheTransientError`, or any `ArtifactCacheError`
     during Step 4 publication, `Worker` MUST map the return code to `3`
     (execution failure, unless preserving an earlier exit code `2`, `130`, or
     `143`) while recording the failure details in `receipt.json`.
5. **Fallback Log Spill on Cache Upload Failure:**
   - If `exit_code != 0` and uploading `runner.log` or `receipt.json` to
     `ArtifactCache` raises `CacheConfigurationError`, `CachePermissionError`,
     `CacheTransientError`, or any `ArtifactCacheError` / `OSError`, `Worker`
     MUST spill the contents of `work_dir / "out" / "runner.log"` directly to
     `sys.stderr` framed by `=== [FALLBACK LOG SPILL: ...] ===` and
     `=== [END FALLBACK LOG SPILL] ===` so failure diagnostics are preserved in
     container stderr logs.

#### Scenario: Successful `fix` Task Publishes Diff, Log, and Receipt

- **GIVEN** `fix` succeeds (`exit_code == 0`) and writes
  `/tmp/work/out/finding-001.diff`
- **WHEN** `Worker` executes Step 4 for task `fix-finding-001`
- **THEN** `tasks/fix-finding-001/output/finding-001.diff`,
  `tasks/fix-finding-001/output/runner.log`, and
  `tasks/fix-finding-001/output/receipt.json` exist in `ArtifactCache`,
  `receipt.json` has `status="SUCCESS"`, `exit_code=0`, `error=None`, and
  `artifacts["patch"] == "tasks/fix-finding-001/output/finding-001.diff"`, and
  `Worker` returns `0`.

#### Scenario: `fix` Returning Exit Code 3 ("No Fix") Still Publishes Receipt With `error=None`

- **GIVEN** `fix` finishes with exit code `3` without producing a `.diff`
  file in `/tmp/work/out`
- **WHEN** `Worker` executes Step 4 for task `fix-finding-001`
- **THEN** `Worker` uploads `tasks/fix-finding-001/output/runner.log` and
  `tasks/fix-finding-001/output/receipt.json` with `status="FAILURE"`,
  `exit_code=3`, `error=None`, and `artifacts == {"log": "tasks/fix-finding-001/output/runner.log"}`,
  and returns `3`.

#### Scenario: `verify` Dismissing a Finding Sets `finding_count` to 0

- **GIVEN** `verify` succeeds (`exit_code == 0`) and writes
  `/tmp/work/out/finding-001.sarif` whose single result has
  `properties.status == "DISMISSED"`
- **WHEN** `Worker` executes Step 4 for task `verify-finding-001`
- **THEN** `Worker` uploads `tasks/verify-finding-001/output/finding-001.sarif`,
  sets `receipt.finding_count == 0` and
  `receipt.artifacts["sarif"] == "tasks/verify-finding-001/output/finding-001.sarif"`,
  and returns `0`.

#### Scenario: Cache Upload Failure on Non-Zero Exit Triggers Fallback Log Spill

- **GIVEN** the `codemender` command fails with exit code `3` and
  `ArtifactCache` raises `CacheTransientError` (or `OSError`) during output
  synchronization
- **WHEN** `Worker` finalizes the failed task
- **THEN** `Worker` writes the framed `FALLBACK LOG SPILL` block containing
  `runner.log` to `sys.stderr` and returns exit code `3`.

______________________________________________________________________

### REQ-0007: Preemption Signal Handling (`SIGTERM` & `SIGINT`) {#req-0007}

When `Worker` runs a task on the main thread, it MUST install signal handlers for
`SIGTERM` and `SIGINT` to handle container preemption and CI cancellation
gracefully
([Distributed Execution & Transit REQ-0005](../../systems/distributed-execution-and-transit/spec.md#req-0005)) (restoring prior signal handlers when the task returns):

1. **Preemption Interruption & Child `cm` Cleanup:** Upon receiving `SIGTERM` or
   `SIGINT`, `Worker` MUST immediately interrupt the active in-process
   `codemender` execution and ensure any active child `cm` process is terminated
   and reaped before finalizing the task.
2. **Preemption Receipt & Log Flush:** Before terminating, `Worker` MUST write
   and upload a failure `ExecutionReceipt` (`status="FAILURE"`,
   `exit_code=143` for `SIGTERM` or `exit_code=130` for `SIGINT`, with a
   non-empty `error` string indicating signal preemption) and `runner.log` to
   `tasks/<task_id>/output/` in `ArtifactCache` (falling back to `stderr` log
   spill if cache upload fails).
3. **Standard Exit Codes:** `cm-worker` MUST exit with code `143` on `SIGTERM`
   and code `130` on `SIGINT`.

#### Scenario: `SIGTERM` Interrupts Execution and Flushes Failure Receipt

- **GIVEN** `Worker` is executing a long-running `codemender` task
- **WHEN** the container receives `SIGTERM`
- **THEN** `Worker` interrupts the active task, uploads
  `tasks/<task_id>/output/runner.log` and `tasks/<task_id>/output/receipt.json`
  with `status="FAILURE"`, `exit_code=143`, and a non-empty `error` string,
  cleans `work_dir`, and exits with code `143`.

#### Scenario: Interactive Abort via `SIGINT` Returns Exit Code 130

- **GIVEN** `Worker` is executing a task when `SIGINT` is delivered
- **WHEN** the signal handler runs
- **THEN** `Worker` interrupts the active task, flushes `receipt.json` with
  `status="FAILURE"`, `exit_code=130`, and a non-empty `error` string, and exits
  with code `130`.
