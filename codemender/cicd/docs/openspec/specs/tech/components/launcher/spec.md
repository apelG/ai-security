<!--
sdd_spec_id: docs/openspec/specs/tech/components/launcher/spec.md
sdd_level: COMPONENT
sdd_implements:
  - docs/openspec/specs/tech/systems/codemender-runner/spec.md
  - docs/openspec/specs/tech/systems/distributed-execution-and-transit/spec.md
  - docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md
sdd_extends: NONE
-->

# Launcher Component Specification: Host-Side Client & Container Orchestrator

**Implements Spec:** [CodeMender Runner System Specification](../../systems/codemender-runner/spec.md), [Distributed Execution and Transit System Specification](../../systems/distributed-execution-and-transit/spec.md), [Security and Trust Zones System Specification](../../systems/security-and-trust-zones/spec.md)

**Extends Spec:** NONE

**Governing Journeys:**
- **Change Author (`pr-author`)**: As a developer submitting changes or waiting on automated patch suggestions (`docs/openspec/specs/journeys/pr-automated-remediation/spec.md`, see [User Journeys](../../../index.md#user-journeys)), I want the host-side
  `Launcher` client to orchestrate scan (`find`), repair (`fix`), and verification
  (`verify`) tasks reliably across local Docker/gVisor and Google Cloud Run Jobs,
  streaming repair diffs progressively to my PR as each task finishes, without
  corrupting repository files or leaking sensitive credentials.
- **Change Reviewer (`pr-reviewer`)**: As a reviewer running on-demand verification (`docs/openspec/specs/journeys/pr-on-demand-verify/spec.md`), I want reliable verification statuses, dismissal reasons, and prompt cancellation on timeout or abort.
- **Platform & Security Operator (`ci-operator`)**: As an operator governing untrusted code execution in [Runner Container Packaging](../runner-container-packaging/spec.md), [CodeMender Runner](../../systems/codemender-runner/spec.md), and [Security and Trust Zones](../../systems/security-and-trust-zones/spec.md),
  I need the `Launcher` orchestrator to remain 100% decoupled from repository
  hosting APIs, strictly prevent repository host tokens from
  reaching sandbox containers, enforce bounded worker concurrency, guarantee
  signal-safe container termination on cancellation, and ensure every task
  invocation deterministically returns a valid `ExecutionReceipt`.

---

## Overview

This specification defines the normative interfaces, dependency injection
boundaries, workflow orchestration lifecycle, bounded concurrency engine,
dual selection modes, context management, and concrete backend contracts for
the host-side `Launcher` client and its concrete implementations (`LocalDockerLauncher`
and `CloudRunLauncher`).

As established in
the [CodeMender Runner System Design](../../systems/codemender-runner/design.md)
(Decisions 1, 2, 3, and 4),
the [Security and Trust Zones System Design](../../systems/security-and-trust-zones/design.md)
(Decisions 2 and 4), and
[Worker](../worker/spec.md), `Launcher` (on the trusted outer CI host) and
`Worker` (`cm-worker`, inside the untrusted sandbox container) form the client
and server halves of a unified container execution protocol. Communicating
exclusively through an injected `ArtifactCache` ([ArtifactCache](../artifact-cache/spec.md)), `Launcher` implements
the high-level domain workflows:
1. `find`: Packages the repository snapshot with strict credential and symlink
   sanitization, writes the scan manifest, runs the worker, parses the raw
   SARIF output, splits individual findings
   into `findings/finding-NNN.sarif`, and records `ScanMetadata`.
2. `fix`: Fans out parallel repair tasks over assigned findings, orchestrates
   bounded worker concurrency (`run_parallel`), and yields `FixOutcome` records
   in completion order via Python generator streaming.
3. `verify`: Fans out on-demand verification tasks over assigned findings, parses
   updated verification SARIF documents, and yields `VerifyOutcome` records via
   generator streaming.

`Launcher` is completely independent of repository hosting platforms,
allowing the exact same orchestrator to power interactive
GitHub Actions and GitLab CI PR workflows as well as headless branch audits,
quarterly security campaigns, and local developer CLI executions.

Detailed component architecture, class diagrams, sequence flows, data models,
and fallback receipt synthesis are specified in [design.md](design.md).

This specification is governed by and references:
- [CodeMender Runner System Design](../../systems/codemender-runner/design.md) ([Specification](../../systems/codemender-runner/spec.md)):
  Abstraction layers, dependency injection seams, asynchronous workflows, and
  phased CI execution model.
- [Security and Trust Zones System Design](../../systems/security-and-trust-zones/design.md) ([Specification](../../systems/security-and-trust-zones/spec.md)):
  Three-zone permission isolation, local WIF `/creds` read-only mount, and
  Zone 1 repository snapshot and environment sanitization gates.
- [ADR-0005](../../../../../adr/ADR-0005.md):
  Three-package workspace layout (`packages/{codemender,launcher,repohost}`) and
  package dependency rules.
- [Distributed Execution and Transit System Specification](../../systems/distributed-execution-and-transit/spec.md) ([Design](../../systems/distributed-execution-and-transit/design.md)):
  Snapshot transit, scratch hydration, typed dispatch, receipt/log recovery, and cancellation.
- [ADR-0003](../../../../../adr/ADR-0003.md):
  Environment scrubbing and container configuration allowlist.
- [ADR-0002](../../../../../adr/ADR-0002.md):
  Machine-readable exit codes (`0`, `2`, `3`) and cross-boundary artifacts.
- [Worker](../worker/spec.md):
  Unified sandbox container worker (`cm-worker`) server protocol.
- [ArtifactCache](../artifact-cache/spec.md):
  `ArtifactCache` storage primitives, typed client-worker models (`RunManifest`,
  `ExecutionReceipt`), and Two-Way Door lazy-import isolation.
- [Find-Diff](../find-diff/spec.md), [Fix](../fix/spec.md), and
  [Verify](../verify/spec.md):
  Underlying `cm-runner` subcommand execution semantics.
- [Timeouts](../timeouts/spec.md):
  Layer 2 per-command container ceilings and Layer 3 sandbox job ceiling.

---

## Requirements

### REQ-0001: Abstract Base Class & Dependency Injection Seam (`Launcher(cache: ArtifactCache)`) {#req-0001}

`Launcher` MUST be an abstract base class whose constructor accepts an `ArtifactCache` instance ([ArtifactCache](../artifact-cache/spec.md))
via constructor dependency injection (`Launcher(cache: ArtifactCache)`).

The `Launcher` component and all launcher backends MUST NOT
import repository-hosting modules (`repohost`), and `Launcher` MUST NOT accept a `RepoHost` instance
in its constructor or any of its methods.

Both `Launcher` (client) and `Worker` (server) MUST depend downward on
the shared `ArtifactCache` contract in an acyclic hub-and-spoke hierarchy:
`Launcher --> ArtifactCache <-- Worker`. `Launcher` MUST NOT import the worker runtime.

#### Scenario: Hermetic Launcher Instantiation with Local Cache
- **GIVEN** a temporary local cache initialized via `LocalArtifactCache(tmp_path)`
- **WHEN** a concrete `Launcher` subclass is instantiated with the cache
- **THEN** the launcher instance operates against the injected `ArtifactCache`
- **AND** zero imports of repository-hosting or worker runtime modules are executed.

---

### REQ-0002: Repository Snapshot Bundling & Transit (`Launcher.ensure_repo_snapshot`) {#req-0002}

`Launcher.ensure_repo_snapshot(repo_dir: Path, base_ref: str | None = "main", force: bool = False) -> str`
MUST package the target Git repository into `shared/repo.bundle` within the
injected `ArtifactCache` and return the cache key string `"shared/repo.bundle"`.

Per [Security and Trust Zones Decision 4](../../systems/security-and-trust-zones/design.md#decision-4-boundary-enforced-workspace-gitconfig-and-environment-sanitization-in-launcher),
the created bundle MUST satisfy the following packaging, security, and history gates before upload:
1. **Native Git Bundle Isolation**: The bundle MUST be produced by executing `git bundle create <bundle_file> HEAD <effective_base_ref>` when `base_ref` is provided, or `git bundle create <bundle_file> HEAD` when `base_ref` is `None` (HEAD-only mode for verification),
   transporting strictly Git commit objects, trees, blobs, tags, and ref tips. The bundle MUST NOT transport host `.git/config`,
   executable repository hooks, credential helpers, or filesystem-level transient cache files.
2. **Commit Availability**: When `base_ref` is provided, the bundle MUST explicitly contain the commit history and ref tips for BOTH `HEAD`
   and the resolved `base_ref` commit to ensure CodeMender's differential scanning engine (`cm find ... --diff=<base>`) has the
   required commit graph inside the sandbox container. When `base_ref` is `None`, the bundle MUST contain `HEAD` and succeed on shallow `--depth 1` checkouts.
3. **Commit Ancestry & Scrubbed VCS Env**: When `base_ref` is set, `ensure_repo_snapshot` MUST verify `git merge-base`
   ancestry to `HEAD` (`ValidationError` on shallow clones missing history) and run host VCS subprocesses under a minimal
   allowlisted env excluding VCS/OIDC/cloud credentials, user/system Git config, and ambient `GIT_DIR`, `GIT_WORK_TREE`,
   and `GIT_INDEX_FILE` environment variables.
4. **Submodule & Promisor / Partial Clone Guard**: If Git submodules or partial clone configurations are detected
   (including `extensions.partialclone`, `core.promisor`, or `remote.<name>.promisor`), `ensure_repo_snapshot` MUST fail closed
   with `ValidationError`.
5. **Snapshot Caching & Base Ref Re-validation**: If `"shared/repo.bundle"` already exists in the injected `ArtifactCache` and `force=False`:
   - When `base_ref` is provided, `ensure_repo_snapshot` MUST reuse the cached bundle only if `HEAD` commit SHA, `base_ref`, and the resolved `base_ref` commit SHA all match the cached snapshot metadata. If any of those change (including when the prior cached snapshot was created in HEAD-only mode) or `force=True`, `ensure_repo_snapshot` MUST invalidate the cached snapshot and regenerate `"shared/repo.bundle"`.
   - When `base_ref` is `None`, `ensure_repo_snapshot` MUST reuse the cached bundle whenever the repository `HEAD` commit SHA matches the cached snapshot metadata without overwriting an existing differential bundle. On a cache miss, it MUST record empty base-ref metadata so a subsequent differential `find` still regenerates a full bundle.
6. **Worktree Directory Validation**: `repo_dir` MUST be a valid Git repository directory. Git worktrees linked via pointer files
   (`.git` as a file) or containing escaping filesystem symlinks or device files MUST fail closed with `ValidationError`.

#### Scenario: Repository Snapshot Caching
- **GIVEN** a valid local Git repository directory at `/repo`
- **WHEN** `launcher.ensure_repo_snapshot(Path("/repo"), base_ref="origin/main")` is called
- **THEN** `"shared/repo.bundle"` is stored in the injected cache
- **AND** calling `ensure_repo_snapshot` a second time with `force=False` reuses the
  existing cache key without creating a new bundle.

#### Scenario: HEAD-Only Snapshot Reuses Warm Scan Bundle
- **GIVEN** `"shared/repo.bundle"` was previously cached by `find` for `HEAD` commit `H` and `base_ref="origin/main"`
- **WHEN** `launcher.ensure_repo_snapshot(Path("/shallow-repo"), base_ref=None)` is called on a shallow `--depth 1` checkout at `HEAD` commit `H`
- **THEN** `ensure_repo_snapshot` MUST reuse `"shared/repo.bundle"` without rebundling or overwriting the cached differential snapshot metadata.

#### Scenario: Shallow Clone Missing Base History Fails Closed
- **GIVEN** a shallow `--depth 1` Git checkout missing `base_ref` or merge-base history
- **WHEN** `launcher.ensure_repo_snapshot(Path("/repo"), base_ref="origin/main")` is called
- **THEN** `ensure_repo_snapshot` MUST raise `ValidationError` without writing `"shared/repo.bundle"`.

---

### REQ-0003: Differential Scan Orchestration (`Launcher.find`) {#req-0003}

`Launcher.find` MUST orchestrate differential vulnerability scanning and return a
structured `FindOutcome`.
It accepts `(repo_dir: Path, base_ref: str, *, diff_workers: int | None = None, timeout_seconds: int | None = None)`.

`find` MUST require a non-empty `base_ref`. If `base_ref` is empty or invalid, `find`
MUST raise `ValidationError`. If `diff_workers` is supplied, it MUST be validated
per `RunManifest` bounds, raising `ValidationError` if out of bounds.

When resolving execution parameters (`diff_workers`, `timeout_seconds`), explicit method
arguments MUST take precedence over `LauncherConfig` properties, which MUST take precedence
over default configuration values ([Timeouts REQ-0002](../timeouts/spec.md#req-0002)).

`find` MUST execute the following sequential stages:
1. **Snapshot Repository**: Stage `"shared/repo.bundle"` via `ensure_repo_snapshot(repo_dir, base_ref=base_ref)`.
2. **Stage RunManifest**: Write `tasks/find/input/manifest.json` in the injected cache where `manifest` specifies
   `command="find-diff"`, `task_id="find"`, `base_ref=base_ref`, and
   `diff_workers=diff_workers`.
3. **Dispatch Worker**: Run task `"find"` via `run_worker("find", timeout_seconds=timeout_seconds)` to obtain `receipt`.
4. **Evaluate Receipt**: Check `receipt.status` and `receipt.exit_code`.
   - If `receipt.exit_code != 0` or `receipt.status != "SUCCESS"`, `find` MUST raise
     `LauncherError` containing failure details and captured worker diagnostics.
5. **Process Scan Outputs**:
   - Read `tasks/find/output/report.sarif` from the injected cache.
   - If `report.sarif` exceeds the maximum allowed artifact size (10 MB), `find` MUST raise
     `LauncherError` without parsing the report.
   - Parse the SARIF 2.1.0 JSON report and split
     individual findings into normalized 1-finding SARIF documents.
   - Store individual finding SARIF files deterministically under `findings/{finding_id}.sarif`
     in the injected cache.
   - Construct `ScanMetadata(base_ref=base_ref, head_sha=head_sha, finding_ids=finding_ids, fingerprints=fingerprints)`
     and store it at `shared/scan-meta.json` in the injected cache.
6. **Return Outcome**: Return `FindOutcome(scan_meta=scan_meta, finding_ids=finding_ids, sarif_report=sarif_dict, receipt=receipt)`.

#### Scenario: Successful `find` Execution Splits SARIF Findings
- **GIVEN** a repository with 2 vulnerable code paths
- **WHEN** `launcher.find(repo_dir, base_ref="origin/main")` is invoked
- **AND** the sandbox worker exits with code `0` and emits `report.sarif`
- **THEN** `launcher.find()` returns a `FindOutcome` with `len(finding_ids) == 2`
- **AND** `findings/finding-001.sarif` and `findings/finding-002.sarif` are staged in the cache
- **AND** `shared/scan-meta.json` is stored in the cache.

---

### REQ-0004: Patch Generation Generator (`Launcher.fix`) {#req-0004}

`Launcher.fix` MUST be implemented as a Python generator yielding `FixOutcome`
instances in completion order.
It accepts `(finding_ids: Sequence[str] | None = None, shard: tuple[int, int] | None = None, max_workers: int = 4, timeout_seconds: int | None = None)`.

When resolving execution parameters (`max_workers`, `timeout_seconds`), explicit method
arguments MUST take precedence over `LauncherConfig` properties, which MUST take precedence
over default configuration values ([Timeouts REQ-0002](../timeouts/spec.md#req-0002)).

`fix` MUST enforce the dual selection modes and validate inputs:
1. **Mode Conflict Validation**: If both `finding_ids is not None` and `shard is not None`,
   `fix` MUST raise `ValidationError`.
2. **Mode A (Explicit IDs / Default All)**:
   - If `finding_ids` is provided, `fix` processes only the specified finding IDs.
   - If both `finding_ids` and `shard` are `None`, `fix` reads `shared/scan-meta.json`
     from the injected cache and selects all discovered finding IDs.
3. **Mode B (Deterministic Shard Slicing)**:
   - If `shard=(K, N)` is provided, `K` and `N` MUST be integers where `1 <= K <= N`.
     If `K < 1` or `K > N`, `fix` MUST raise `ValidationError`.
   - `fix` reads `shared/scan-meta.json` from the injected cache, deduplicates and sorts `finding_ids`
     deterministically, and selects the slice `finding_ids[K - 1 :: N]`.
   - If the resulting slice is empty (i.e. `K <= N` but `K - 1 >= len(finding_ids)`),
     `fix` MUST immediately terminate iteration without error (yielding zero items).
4. **Untrusted `finding_id` Sanitization & Deduplication**:
   - Finding IDs supplied via `finding_ids` or extracted from `shared/scan-meta.json` MUST be
     deduplicated while preserving initial encounter order.
   - Every selected `finding_id` MUST be validated as a single-segment alphanumeric string
     matching `^[a-zA-Z0-9_-]+\Z` (using `\Z` to strictly reject trailing newlines).
     If invalid, `fix` MUST raise `ValidationError`.

For each selected finding ID (`finding_id`):
1. Construct task identifier `task_id = f"fix-{finding_id}"`.
2. Stage `tasks/{task_id}/input/manifest.json` with `command="fix"`, `task_id=task_id`,
   and `finding_key=f"findings/{finding_id}.sarif"`.
3. Dispatch execution concurrently via `run_parallel(...)`.
4. As each worker completes, read `tasks/{task_id}/output/receipt.json`,
   `tasks/{task_id}/output/runner.log`, and `tasks/{task_id}/output/{finding_id}.diff`
   (if present).
5. Yield `FixOutcome(finding_id=finding_id, diff=diff_text, receipt=receipt, log=log_text, error=receipt.error or "")`.

#### Scenario: Deterministic Shard Slicing in GitLab CI
- **GIVEN** a scan with 3 findings: `["finding-001", "finding-002", "finding-003"]`
- **WHEN** `launcher.fix(shard=(2, 2))` is invoked on node 2 of 2
- **THEN** `launcher.fix()` yields exactly 1 outcome for `"finding-002"`
- **AND** `tasks/fix-finding-002/input/manifest.json` is staged in the cache.

#### Scenario: Empty Shard Terminates Cleanly
- **GIVEN** a scan with 1 finding: `["finding-001"]`
- **WHEN** `launcher.fix(shard=(3, 4))` is invoked on node 3 of 4
- **THEN** `launcher.fix()` yields zero items and exits cleanly without error.

---

### REQ-0005: Patch Verification Generator (`Launcher.verify`) {#req-0005}

`Launcher.verify` MUST be implemented as a Python generator yielding `VerifyOutcome`
instances in completion order.
It accepts `(repo_dir: Path, finding_ids: Sequence[str] | None = None, shard: tuple[int, int] | None = None, max_workers: int = 4, timeout_seconds: int | None = None)`.

When resolving execution parameters (`max_workers`, `timeout_seconds`), explicit method
arguments MUST take precedence over `LauncherConfig` properties, which MUST take precedence
over default configuration values ([Timeouts REQ-0002](../timeouts/spec.md#req-0002)).

`verify` MUST enforce the exact same dual selection modes (Mode A, Mode B, conflict
validation, encounter-order deduplication, and `^[a-zA-Z0-9_-]+\Z` sanitization) as `fix`.

Before dispatching any worker task, when at least one finding is selected, `verify`
MUST stage or reuse `"shared/repo.bundle"` via `ensure_repo_snapshot(repo_dir, base_ref=None)`
so standalone verification runs succeed on fresh or expired caches (including shallow
`--depth 1` checkouts) without overwriting warm differential scan bundles. When the
selected slice is empty, `verify` MUST terminate cleanly without staging a snapshot or
dispatching workers.

For each selected finding ID (`finding_id`):
1. Construct task identifier `task_id = f"verify-{finding_id}"`.
2. Stage `tasks/{task_id}/input/manifest.json` with `command="verify"`, `task_id=task_id`,
   and `finding_key=f"findings/{finding_id}.sarif"`.
3. Dispatch execution concurrently via `run_parallel(...)`.
4. As each worker completes:
   - Read `tasks/{task_id}/output/receipt.json` and `tasks/{task_id}/output/runner.log`.
   - If `receipt.status != "SUCCESS"`, `verify` MUST NOT attempt to parse SARIF output,
     yielding `VerifyOutcome` with `status="ERROR"` and `ok=False`.
   - If `receipt.status == "SUCCESS"`, `verify` MUST resolve SARIF via `receipt.artifacts.get("sarif")`
     falling back to `tasks/{task_id}/output/{finding_id}.sarif`, parse `properties.status`
     (`"DISMISSED"`, `"VERIFIED"`, `"OPEN"`, normalizing `"FALSE_POSITIVE"` to `"DISMISSED"`,
     or `"ERROR"` on missing/invalid SARIF per [Verify](../verify/spec.md)), and expose `dismiss_reason`.
5. Yield `VerifyOutcome(finding_id=finding_id, status=status, verified_sarif=sarif_dict, receipt=receipt, dismiss_reason=dismiss_reason, log=log_text, error=receipt.error or "")`.

#### Scenario: On-Demand Verify Yields Dismissed Verification Outcome
- **GIVEN** a local Git repository at `repo_dir` and an existing candidate finding `"finding-001"`
- **WHEN** `launcher.verify(repo_dir, finding_ids=["finding-001"])` is invoked
- **AND** the sandbox worker exits code `0` and emits `tasks/verify-finding-001/output/finding-001.sarif` (`receipt.artifacts["sarif"]`) with `properties.status == "DISMISSED"` (or `"FALSE_POSITIVE"`) and `dismiss_reason`
- **THEN** `"shared/repo.bundle"` is staged (or reused if `HEAD` matches) before worker dispatch
- **AND** `launcher.verify()` yields a `VerifyOutcome` where `outcome.status == "DISMISSED"`
- **AND** `outcome.dismiss_reason` is populated and `outcome.ok` is `True`.

---

### REQ-0006: Bounded Concurrency Engine (`Launcher.run_parallel`) {#req-0006}

`Launcher.run_parallel` MUST execute a collection of worker tasks concurrently
under a bounded concurrency limit and yield completed results in completion order,
accepting `(tasks: Sequence[ParallelTask], max_workers: int = 4) -> Iterator[ParallelResult]`.

`run_parallel` MUST enforce:
1. `max_workers >= 1`. If `max_workers < 1`, `run_parallel` MUST raise `ValidationError`.
2. At most `min(len(tasks), max_workers)` tasks MUST execute concurrently.
3. Completion-order streaming: Results MUST be yielded as soon as individual workers
   finish, rather than waiting for the slowest task in the batch.
4. Guaranteed resource teardown: If generator iteration is interrupted early
   (e.g., `GeneratorExit`, `KeyboardInterrupt`, `SIGTERM`, unhandled exception),
   `run_parallel` MUST invoke `stop()` unconditionally before
   shutting down worker execution resources.

#### Scenario: Bounded Parallel Execution Yields in Completion Order
- **GIVEN** 3 tasks submitted to `run_parallel(tasks, max_workers=2)`
- **WHEN** Task B finishes before Task A
- **THEN** Task B is yielded first
- **AND** never exceeds 2 active workers concurrently.

---

### REQ-0007: Subclass Dispatch Contract & Guaranteed `ExecutionReceipt` Return (`run_worker`) {#req-0007}

`Launcher.run_worker(task_id: str, timeout_seconds: int | None = None) -> ExecutionReceipt`
MUST dispatch execution via the concrete backend while keeping outer `stdout` clean (`stderr`-only diagnostics, [ADR-0002](../../../../../adr/ADR-0002.md)). When `timeout_seconds` is omitted (`None`), concrete backends MUST fall back to the Layer 3 sandbox job ceiling ([Timeouts REQ-0002](../timeouts/spec.md#req-0002)) rather than allowing unbounded execution, while `find`, `fix`, and `verify` supply their derived Layer 2 per-command defaults when unset.

`run_worker` MUST **always return an `ExecutionReceipt`** across all execution paths:
1. **Clean Container Completion & Preemption Equivalence**:
   - Checks for `tasks/{task_id}/output/receipt.json` in the injected cache.
   - If present and valid, returns the receipt as written by `cm-worker`.
     Valid non-zero receipts (`2`, `3` `NO_FIX`, `130` `SIGINT`, `143` `SIGTERM`) MUST be kept intact with `receipt.artifacts` preserved.
   - If host execution times out (host exit code `124`) and `cm-worker` writes a valid preemption receipt with `exit_code == 143` and `status == "FAILURE"`, `run_worker` MUST accept the worker's flushed receipt as valid rather than discarding it as an exit code mismatch.
2. **Fail-Closed Fallback Synthesis (Crash, OOM, Missing Receipt)**:
   - If `tasks/{task_id}/output/receipt.json` is missing (regardless of container exit code)
     or fails schema/integrity validation after exit (timeout `124` without receipt, OOM `137`, ungraceful `143`/`130`, crash `1`, exit `0` without receipt),
     `run_worker` MUST synthesize an `ExecutionReceipt` with:
     - `status="FAILURE"`.
     - `exit_code`: `124` on timeout, else container process exit code (or `1` if process exited `0` without writing a receipt).
     - `command`: read from `tasks/{task_id}/input/manifest.json` (or `"unknown"` if manifest cannot be read).
     - `task_id=task_id`.
     - `started_at`: UTC ISO timestamp recorded prior to worker dispatch.
     - `completed_at`: current UTC ISO timestamp.
     - `duration_seconds`: elapsed seconds.
     - `finding_count=0`.
     - `artifacts`: `{"log": f"tasks/{task_id}/output/runner.log"}` if present in cache, else `{}`.
     - `error`: non-empty diagnostic message explaining termination.
       Recovered crash diagnostics MUST be surfaced ([Distributed Execution and Transit REQ-0004](../../systems/distributed-execution-and-transit/spec.md#req-0004)).
   - `run_worker` MUST write the synthesized receipt back to
     `tasks/{task_id}/output/receipt.json` in the injected cache so
     downstream CI steps find a valid receipt.
3. **Failure-Spill `runner.log`**: On unexpected failures or abnormal termination (including missing outputs or non-zero exits other than expected `fix` exit `3` `NO_FIX`), bounded `tasks/{task_id}/output/runner.log` tails MUST spill strictly to `stderr`.

#### Scenario: Synthesized Fail-Closed Receipt on Container OOM Kill
- **GIVEN** a worker container running task `"fix-finding-001"` that gets OOM-killed (exit `137`)
- **WHEN** `run_worker("fix-finding-001")` completes
- **THEN** it returns an `ExecutionReceipt` with `exit_code == 137` and `status == "FAILURE"`
- **AND** `tasks/fix-finding-001/output/receipt.json` is stored in the cache.

---

### REQ-0008: Concrete Local Backend (`LocalDockerLauncher`) & Host Isolation {#req-0008}

`LocalDockerLauncher` MUST execute `cm-worker` inside a Docker container:
1. **Entrypoint & Arguments**: Container MUST use default entrypoint `cm-worker` and
   receive arguments `["--cache-uri", "file:///cache", "--task-id", task_id]`.
2. **Bind-Mount Isolation**:
   - Container mounts MUST be limited to `-v <host_cache_dir>:/cache` (read-write) and
     optional `-v <host_creds_file>:/creds/adc.json:ro` (read-only) for `LocalWifSa`
     (or `/creds/{oidc.jwt,adc.json}`, mounted **read-only and non-executable** outside the workspace per [Security and Trust Zones REQ-0002](../../systems/security-and-trust-zones/spec.md#req-0002); temporary host credential files MUST be deleted on termination).
   - Zero repository workspace bind mounts (`-v /repo:/workspace`) MUST be passed.
   - Zero host-side repository directory copies MUST be performed.
   - Host mount paths MUST NOT resolve symlinks escaping designated host root directories.
3. **Container Sandboxing & Capability Gating**:
   - Defaults to gVisor `runsc` runtime (`--runtime=runsc`).
   - `--cap-add SYS_ADMIN` MUST NOT be added when `runtime != "runsc"`. Under `runc`,
     zero additional Linux capabilities are granted.
4. **Forbidden Container Flags**:
   - MUST NOT use `--privileged`.
   - MUST NOT use `--security-opt label=disable` or `--security-opt ...=unconfined`.
   - MUST NOT use `--net=host`.
   - MUST NOT use bare `-e VAR` host environment inheritance.
5. **Environment Isolation**:
   - Repository host tokens (`GITHUB_TOKEN`, `CI_JOB_TOKEN`, `ACTIONS_*`) MUST NOT be passed.
   - OIDC tokens and unallowlisted `CODEMENDER_*` secrets MUST NOT be passed.
   - Pass only explicit `KEY=VALUE` environment variables matching the [ADR-0003](../../../../../adr/ADR-0003.md)
     allowlist (`GOOGLE_APPLICATION_CREDENTIALS` e.g. `/creds/adc.json`, `GOOGLE_CLOUD_PROJECT`, Vertex region/location, explicit non-secret `CODEMENDER_*` flags, optional validated `CM_TEAM_ID` override or empty-string opt-out per [Runner Attribution REQ-0002](../runner-attribution/spec.md#req-0002), and optional validated per-task `CM_MODEL` override).
6. **Non-Blocking Container Tracking & Termination**:
   - Active Docker container IDs MUST be tracked safely across concurrent workers.
   - `stop()` MUST attempt graceful termination of each tracked container and force-kill any that fails to exit within a bounded grace period, without blocking concurrent worker threads while termination commands execute.

#### Scenario: Local Docker Execution with Single Cache Mount
- **GIVEN** a `LocalArtifactCache` rooted at `/tmp/cache`
- **WHEN** `local_docker_launcher.run_worker("find")` is invoked
- **THEN** `docker run` is spawned with `-v /tmp/cache:/cache`
- **AND** zero repository bind mounts are passed.

---

### REQ-0009: Concrete Cloud Backend (`CloudRunLauncher`) & Two-Way Door Lazy Imports {#req-0009}

`CloudRunLauncher` MUST execute tasks via the Google Cloud Run Jobs API:
1. **Job Invocation**: Overrides container arguments with
   `args=["--cache-uri", cache.uri, "--task-id", task_id]`.
   Host env vars, `CODEMENDER_SANDBOX_*` overrides, VCS/OIDC tokens, and presigned URLs MUST NOT be passed.
   The only caller-configured env var exceptions MAY be set on the execution when explicitly configured and validated: `CM_TEAM_ID` (override or empty-string opt-out per [Runner Attribution REQ-0002](../runner-attribution/spec.md#req-0002)) and `CM_MODEL` (resolved per task mode from explicit model configuration); neither MUST be taken from the launcher's ambient environment.
2. **Active Execution Tracking & Cancellation**: Active Cloud Run Job execution names
   MUST be tracked safely across concurrent workers, calling `jobs.executions.cancel` without blocking concurrent dispatch or completion handling on **both** per-task timeout (`exit_code=124`) **and** host `stop()` (`SIGTERM`/`SIGINT`).
3. **Stderr Heartbeats & Crash Logging**: Status polling MUST emit heartbeats only to `stderr`, querying Cloud Logging strictly on missing-receipt crash fallback.
4. **Least-Privilege IAM**: MUST operate strictly within `roles/run.jobsExecutorWithOverrides` and `roles/run.viewer` ([Security and Trust Zones REQ-0004](../../systems/security-and-trust-zones/spec.md#req-0004)), never requiring `roles/run.developer` or `roles/iam.serviceAccountUser`.
5. **Two-Way Door Lazy Imports**: Core `Launcher` abstractions and `LocalDockerLauncher` MUST NOT import Google Cloud client libraries;
   `CloudRunLauncher` MUST isolate Cloud Run SDK imports so local runs never fail
   due to missing cloud dependencies.

#### Scenario: Lazy Import Protection in Local Environments
- **GIVEN** an environment where Google Cloud SDK libraries are unavailable
- **WHEN** the core `Launcher` interface and `LocalDockerLauncher` are imported
- **THEN** the imports succeed without raising `ImportError`.

---

### REQ-0010: Context Management, Signal Safety & Lifecycle Management (`Launcher.stop`) {#req-0010}

`Launcher` MUST implement Python's `with`-statement context manager protocol, returning the launcher instance on entry and invoking `stop()` unconditionally on exit.

`Launcher.stop()` MUST:
1. Be thread-safe and signal-safe.
2. Terminate or cancel all in-flight worker containers or cloud executions.
   Cloud Run executions MUST be cancelled via `jobs.executions.cancel` on `SIGTERM`/`SIGINT` or exit.
3. Be idempotent: multiple successive calls to `stop()` MUST NOT raise errors.
4. Not deadlock or block indefinitely during shutdown.

#### Scenario: Context Manager Auto-Teardown on Exception
- **GIVEN** a `Launcher` instance used in a `with` block
- **WHEN** an unhandled exception is raised during workflow execution
- **THEN** exiting the `with` block automatically calls `stop()`
- **AND** all active containers are stopped before the exception propagates.

---

## Traceability Matrix

| Requirement | Description | Governing ADR / Spec | Realized Component |
| :--- | :--- | :--- | :--- |
| **REQ-0001** | ABC & Dependency Injection Seam (`ArtifactCache`) | [CodeMender Runner REQ-0001](../../systems/codemender-runner/spec.md#req-0001), [REQ-0003](../../systems/codemender-runner/spec.md#req-0003), ADR-0005 | `Launcher` |
| **REQ-0002** | Repository Snapshot Bundling & Transit (`ensure_repo_snapshot`) | [Security & Trust Zones REQ-0003](../../systems/security-and-trust-zones/spec.md#req-0003), [Dec 4](../../systems/security-and-trust-zones/design.md#decision-4-boundary-enforced-workspace-gitconfig-and-environment-sanitization-in-launcher), [CodeMender Runner REQ-0005](../../systems/codemender-runner/spec.md#req-0005), [Distributed Execution & Transit REQ-0001](../../systems/distributed-execution-and-transit/spec.md#req-0001) | `Launcher.ensure_repo_snapshot` |
| **REQ-0003** | Differential Scan Orchestration (`find`) | [CodeMender Runner REQ-0003](../../systems/codemender-runner/spec.md#req-0003), [Find-Diff](../find-diff/spec.md) | `Launcher.find` |
| **REQ-0004** | Patch Generation Generator (`fix`) | [CodeMender Runner REQ-0003](../../systems/codemender-runner/spec.md#req-0003), [REQ-0004](../../systems/codemender-runner/spec.md#req-0004), [Fix](../fix/spec.md) | `Launcher.fix` |
| **REQ-0005** | Patch Verification Generator (`verify`) | [CodeMender Runner REQ-0003](../../systems/codemender-runner/spec.md#req-0003), [REQ-0004](../../systems/codemender-runner/spec.md#req-0004), [Verify](../verify/spec.md) | `Launcher.verify` |
| **REQ-0006** | Bounded Concurrency Engine (`run_parallel`) | [CodeMender Runner REQ-0004](../../systems/codemender-runner/spec.md#req-0004) | `Launcher.run_parallel` |
| **REQ-0007** | Template Dispatch & Guaranteed `ExecutionReceipt` (`run_worker`) | [CodeMender Runner REQ-0006](../../systems/codemender-runner/spec.md#req-0006), [Distributed Execution & Transit REQ-0004](../../systems/distributed-execution-and-transit/spec.md#req-0004), ADR-0002 | `Launcher.run_worker` |
| **REQ-0008** | Concrete Local Backend (`LocalDockerLauncher`) | [Security & Trust Zones Dec 3](../../systems/security-and-trust-zones/design.md#decision-3-mode-switched-least-privilege-gcp-wif-local-single-sa-vs-cloud_run-coordinatorworker-dual-sa-split), [CodeMender Runner REQ-0006](../../systems/codemender-runner/spec.md#req-0006), ADR-0003, [Worker](../worker/spec.md) | `LocalDockerLauncher` |
| **REQ-0009** | Concrete Cloud Backend (`CloudRunLauncher`) | [Security & Trust Zones REQ-0004](../../systems/security-and-trust-zones/spec.md#req-0004), [Dec 3](../../systems/security-and-trust-zones/design.md#decision-3-mode-switched-least-privilege-gcp-wif-local-single-sa-vs-cloud_run-coordinatorworker-dual-sa-split), [CodeMender Runner REQ-0002](../../systems/codemender-runner/spec.md#req-0002), [REQ-0006](../../systems/codemender-runner/spec.md#req-0006), [ArtifactCache](../artifact-cache/spec.md) | `CloudRunLauncher` |
| **REQ-0010** | Context Management & Lifecycle (`stop`) | [Distributed Execution & Transit REQ-0005](../../systems/distributed-execution-and-transit/spec.md#req-0005), [CodeMender Runner Design](../../systems/codemender-runner/design.md), ADR-0002 | `Launcher.__enter__`, `__exit__`, `stop` |
