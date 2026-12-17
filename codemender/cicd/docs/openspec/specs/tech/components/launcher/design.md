<!--
sdd_spec_id: docs/openspec/specs/tech/components/launcher/spec.md
sdd_level: COMPONENT
sdd_implements:
  - docs/openspec/specs/tech/systems/codemender-runner/spec.md
  - docs/openspec/specs/tech/systems/distributed-execution-and-transit/spec.md
  - docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md
sdd_extends: NONE
-->

# Launcher Component Design: Host-Side Client & Container Orchestrator

## Context

Governed by the [Launcher Component Specification](spec.md),
[CodeMender Runner System Design](../../systems/codemender-runner/design.md),
[Security and Trust Zones System Design](../../systems/security-and-trust-zones/design.md),
[ADR-0005](../../../../../adr/ADR-0005.md),
the [Distributed Execution and Transit System Design](../../systems/distributed-execution-and-transit/design.md),
[Worker](../worker/spec.md),
[ArtifactCache](../artifact-cache/spec.md), and [Timeouts](../timeouts/spec.md), this design defines the technical
architecture, concrete data models, failure-recovery mechanics, and lifecycle
management for `packages/launcher/src/launcher/`.

High-level architectural decisions, including the three dependency injection seams,
phased CI execution model ($M \times K$ concurrency), container image packaging,
and transit storage layout, are established in the [CodeMender Runner System Design](../../systems/codemender-runner/design.md)
and the [Security and Trust Zones System Design](../../systems/security-and-trust-zones/design.md).
This document specifies the concrete implementation details and edge-case contracts
governing the `Launcher` component.

---

## Goals / Non-Goals

### Goals

- **Strongly Typed Domain Outcomes**: Define concrete wire and outcome models
  (`FindOutcome`, `FixOutcome`, `VerifyOutcome`, `ScanMetadata`) using `@attrs.define(frozen=True)`
  for clean consumption by CLI entrypoints (`cm-github`, `cm-gitlab`).
- **Template Method Dispatch & Fail-Closed Receipt Synthesis**: Specify `run_worker()`
  as a template method with automated fail-closed receipt synthesis whenever a
  sandbox container terminates abruptly (OOM, eviction, crash, missing receipt).
- **Deterministic Lifecycle & Lock-Free Teardown**: Implement Python's context manager
  protocol (`__enter__` / `__exit__`) and lock-free container termination in `stop()`.
- **Generator Streaming Mechanics**: Specify `run_parallel()` completion-order
  yielding (`concurrent.futures.as_completed`) for progressive PR suggestions.
- **Backend Dispatch Protocols**: Define concrete execution mechanics for
  `LocalDockerLauncher` (single `/cache` mount, optional read-only `/creds`, gated
  `runsc` capabilities) and `CloudRunLauncher` (scrubbed SDK job overrides, ~10s `stderr` status polling, timeout/`stop()` execution cancellation, least-privilege IAM, lazy imports).

### Non-Goals

- Re-evaluating overarching architectural trade-offs established in the [CodeMender Runner System Design](../../systems/codemender-runner/design.md).
- Implementing container-internal worker execution (governed by [Worker](../worker/spec.md)).
- Implementing underlying storage drivers (governed by [ArtifactCache](../artifact-cache/spec.md)).
- Long-term findings database persistence (deferred to future `packages/store`).

---

## Component Architecture & Class Design

`Launcher` serves as the host-side client in the acyclic dependency structure
governed by [CodeMender Runner System Design](../../systems/codemender-runner/design.md) Decision 1 (`Launcher --> ArtifactCache <-- Worker`):

```mermaid
classDiagram
  direction TB

  namespace launcher_cache {
    class ArtifactCache {
      <<protocol>>
      +get_bytes(key) bytes
      +put_bytes(key, data) void
      +get_json(key) dict
      +put_json(key, data) void
      +get_file(key, dest) Path
      +put_file(key, src) void
      +get_repo_archive(dest) Path
      +put_repo_archive(src) void
      +get_task_output(task_id, filename, dest) Path
    }

    class RunManifest {
      +str command
      +str task_id
      +str base_ref
      +str finding_key
      +int diff_workers
    }

    class ExecutionReceipt {
      +str status
      +int exit_code
      +str command
      +str task_id
      +str started_at
      +str completed_at
      +float duration_seconds
      +int finding_count
      +dict artifacts
      +str error
    }

    class ScanMetadata {
      +str base_ref
      +str head_sha
      +tuple~str~ finding_ids
      +dict fingerprints
    }
  }

  namespace launcher {
    class LauncherConfig {
      +int max_parallel
      +int find_timeout_seconds
      +int fix_timeout_seconds
      +int verify_timeout_seconds
    }

    class ParallelTask {
      +str task_id
      +RunManifest manifest
    }

    class ParallelResult {
      +str task_id
      +ExecutionReceipt receipt
      +str error
    }

    class Launcher {
      <<abstract>>
      #ArtifactCache cache
      #LauncherConfig config
      +ensure_repo_snapshot(repo_dir, base_ref, force) str
      +find(repo_dir, base_ref, diff_workers, timeout_seconds) FindOutcome
      +fix(finding_ids, shard, max_workers, timeout_seconds) Iterator~FixOutcome~
      +verify(repo_dir, finding_ids, shard, max_workers, timeout_seconds) Iterator~VerifyOutcome~
      +run_parallel(tasks, max_workers) Iterator~ParallelResult~
      +run_worker(task_id, timeout_seconds) ExecutionReceipt
      #_dispatch_worker(task_id, timeout_seconds)* int
      +stop() void
      +__enter__() Self
      +__exit__(exc_type, exc_val, exc_tb) void
    }

    class LocalDockerLauncher {
      -str docker_image
      -str runtime
      -set~str~ active_containers
      #_dispatch_worker(task_id, timeout_seconds) int
      +stop() void
    }

    class CloudRunLauncher {
      -CloudRunClient client
      -set~str~ active_executions
      #_dispatch_worker(task_id, timeout_seconds) int
      +stop() void
    }

    class FindOutcome {
      +ScanMetadata scan_meta
      +tuple~str~ finding_ids
      +dict sarif_report
      +ExecutionReceipt receipt
      +str log
    }

    class FixOutcome {
      +str finding_id
      +str diff
      +ExecutionReceipt receipt
      +str log
      +str error
      +bool ok
    }

    class VerifyOutcome {
      +str finding_id
      +str status
      +dict verified_sarif
      +ExecutionReceipt receipt
      +str dismiss_reason
      +str log
      +str error
      +bool ok
    }
  }

  Launcher <|-- LocalDockerLauncher
  Launcher <|-- CloudRunLauncher
  Launcher --> ArtifactCache : injected with
  Launcher --> LauncherConfig : configured by
  Launcher --> ParallelTask : schedules
```

---

## Decisions

### Decision 1: Domain Outcome, Snapshot Archiving & Configuration Data Models

**Implements:** [REQ-0001](spec.md#req-0001), [REQ-0002](spec.md#req-0002), [REQ-0003](spec.md#req-0003), [REQ-0004](spec.md#req-0004), [REQ-0005](spec.md#req-0005), [REQ-0006](spec.md#req-0006)

To eliminate ad-hoc dictionary parsing and raw byte handling in outer callers
(`packages/repohost`), `packages/launcher/src/launcher/base.py` defines frozen
`attrs` models encapsulating outcomes and configuration defaults:

```python
from typing import Any, Self
import attrs
from launcher.cache.models import ExecutionReceipt, RunManifest

DEFAULT_MAX_PARALLEL = 4
DEFAULT_FIND_TIMEOUT_SECONDS = FIND_DIFF_CONTAINER_TIMEOUT_SECONDS    # launcher.timeouts
DEFAULT_FIX_TIMEOUT_SECONDS = FIX_CONTAINER_TIMEOUT_SECONDS           # launcher.timeouts
DEFAULT_VERIFY_TIMEOUT_SECONDS = VERIFY_CONTAINER_TIMEOUT_SECONDS     # launcher.timeouts


@attrs.define(frozen=True)
class ScanMetadata:  # launcher.base (or launcher.cache.models), stored at shared/scan-meta.json
  base_ref: str
  head_sha: str
  finding_ids: tuple[str, ...]
  fingerprints: dict[str, str] = attrs.Factory(dict)


@attrs.define(frozen=True)
class LauncherConfig:
  """Centralized execution limits and timeout defaults for Launcher."""
  max_parallel: int = DEFAULT_MAX_PARALLEL
  find_timeout_seconds: int = DEFAULT_FIND_TIMEOUT_SECONDS
  fix_timeout_seconds: int = DEFAULT_FIX_TIMEOUT_SECONDS
  verify_timeout_seconds: int = DEFAULT_VERIFY_TIMEOUT_SECONDS


@attrs.define(frozen=True)
class ParallelTask:
  """Unit of parallel worker execution managed by run_parallel()."""
  task_id: str
  manifest: RunManifest


@attrs.define(frozen=True)
class ParallelResult:
  task_id: str
  receipt: ExecutionReceipt
  error: str = ""


@attrs.define(frozen=True)
class FindOutcome:
  """Outcome of a Launcher.find() execution."""
  scan_meta: ScanMetadata
  finding_ids: tuple[str, ...]
  sarif_report: dict[str, Any]
  receipt: ExecutionReceipt
  log: str = ""


@attrs.define(frozen=True)
class FixOutcome:
  """Outcome of one repair task yielded by Launcher.fix()."""
  finding_id: str
  diff: str
  receipt: ExecutionReceipt
  log: str = ""
  error: str = ""

  @property
  def ok(self) -> bool:
    return (
        self.receipt.status == "SUCCESS"
        and not self.error
        and bool(self.diff.strip())
    )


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

  @property
  def ok(self) -> bool:
    return (
        self.receipt.status == "SUCCESS"
        and not self.error
        and self.status in ("DISMISSED", "VERIFIED", "OPEN")
    )
```

- **Configuration Parameter Precedence**: When resolving execution parameters (`max_workers`, `diff_workers`, `timeout_seconds`), explicit method arguments take highest precedence, followed by explicit launcher-level configuration overrides (`LauncherConfig` or backend constructor `timeout_seconds`), and finally module-level defaults (`DEFAULT_MAX_PARALLEL = 4` and per-command Layer 2 container ceilings derived from `launcher.timeouts` per [Timeouts](../timeouts/spec.md#req-0002)). Concrete backends (`LocalDockerLauncher`, `CloudRunLauncher`, and `CloudRunClient`) likewise use the Layer 3 sandbox job ceiling from `launcher.timeouts` when no per-task timeout is supplied.
- **Snapshot Bundling, Ancestry & Clean Worktree Invariant**: `ensure_repo_snapshot()` bundles `shared/repo.bundle` via `git bundle create`. To satisfy worker clean-tree prerequisites (`cm fix` and `cm verify` require an unmodified git index and working copy) without complex filesystem staging or manual `.git/config` allowlisting, `ensure_repo_snapshot` packages `HEAD` and `<base_ref>` (or `HEAD` alone when `base_ref=None` for `verify`) directly into a Git bundle. Git bundles inherently transport only Git object packs and ref tips, excluding host `.git/config`, executable hooks, credential helpers, and ambient files. When cloned by the worker, Git automatically instantiates a pristine repository with a clean index and default hooks. Subprocesses scrub ambient `GIT_DIR`, `GIT_WORK_TREE`, and `GIT_INDEX_FILE`. Differential snapshots (`base_ref` set) reuse a cached bundle only if `HEAD` SHA, `base_ref`, and resolved `base_commit_sha` all match; HEAD-only snapshots (`base_ref=None`, invoked eagerly by `verify(repo_dir, ...)`) reuse any cached bundle matching `HEAD` SHA without overwriting a warm differential bundle.
- **SARIF Splitting, Verification Resolution & Bounds Enforcement**: `find()` verifies `report.sarif` does not exceed 10 MB (`_MAX_ARTIFACT_BYTES`) before parsing, splitting multi-finding reports via `codemender.sarif.SarifDocument.from_json()` / `to_findings()`. `fix()` and `verify()` deduplicate `finding_ids` preserving encounter order and sanitize with `^[a-zA-Z0-9_-]+\Z`. `verify()` guards against failed runs: if `receipt.status != "SUCCESS"`, SARIF parsing is skipped (yielding `status="ERROR"` and `ok=False`); on success, it resolves `receipt.artifacts.get("sarif")` falling back to `tasks/{task_id}/output/{finding_id}.sarif`, parses `properties.status` (`"DISMISSED"`, `"VERIFIED"`, `"OPEN"`, normalizing `"FALSE_POSITIVE"` to `"DISMISSED"`, or `"ERROR"` on missing/invalid SARIF per [Verify](../verify/spec.md)), and exposes `dismiss_reason`.

---

### Decision 2: Template Method Dispatch, Fail-Closed Receipt Synthesis & Stderr Spill

**Implements:** [REQ-0007](spec.md#req-0007)

In normal operation (including non-zero exits `2`, `3`, `130`, `143`), the container worker (`cm-worker`, [Worker](../worker/spec.md))
writes `receipt.json` to `ArtifactCache` before exiting. However, when a container
terminates abruptly (killed by Linux/gVisor OOM killer with exit `137`, SIGKILL,
deadline timeout `124` without a flushed receipt,
or Cloud Run execution eviction), `receipt.json` will not exist in the cache.

To guarantee that `run_worker(task_id)` **always returns a valid `ExecutionReceipt`**
([REQ-0007](spec.md#req-0007)), `Launcher` provides a concrete
Template Method that coordinates dispatch, receipt retrieval via `self.cache.get_receipt(task_id)`, and fail-closed fallback
synthesis strictly on `ArtifactNotFoundError` or `ArtifactIntegrityError` via `self.cache.put_receipt(task_id, fallback)` (preserving valid `0`/`2`/`3`/`130`/`143` receipts and `receipt.artifacts`, and attaching recovered crash diagnostics per [Distributed Execution and Transit REQ-0004](../../systems/distributed-execution-and-transit/spec.md#req-0004)):

- **Preemption Equivalence**: When host container execution times out with exit code `124`, the worker inside the container may be preempted with `SIGTERM` and successfully write an `ExecutionReceipt` with `exit_code == 143` and `status == "FAILURE"` before shutting down. `run_worker()` accepts this preemption receipt as valid, mapping the outcome to timeout preemption rather than discarding it as an exit code mismatch.
- **Fail-Closed Fallback Synthesis**: If `receipt.json` is missing or corrupted, `run_worker()` synthesizes a fallback receipt with `status="FAILURE"`, assigning exit code `124` on timeout or the process exit code, and populating `artifacts["log"] = f"tasks/{task_id}/output/runner.log"` if `runner.log` exists in the cache.
- **Stderr-Only `runner.log` Failure Spill**: Outer `stdout` stays clean ([ADR-0002](../../../../../adr/ADR-0002.md)); on unexpected failures or abnormal termination (including missing outputs or non-zero exits other than expected `fix` exit `3` `NO_FIX`), `Launcher` spills a bounded tail of `tasks/{task_id}/output/runner.log` strictly to `sys.stderr`.

```python
def run_worker(
    self,
    task_id: str,
    timeout_seconds: int | None = None,
) -> ExecutionReceipt:
  """Executes worker task and guarantees an ExecutionReceipt return."""
  start_iso = datetime.now(timezone.utc).isoformat()
  command = "unknown"
  try:
    command = self.cache.get_manifest(task_id).command
  except Exception:
    pass

  exit_code = self._dispatch_worker(task_id, timeout_seconds=timeout_seconds)

  # Check for receipt written by cm-worker (preserves valid 0/2/3/130/143 receipts & artifacts)
  try:
    receipt = self.cache.get_receipt(task_id)
    # Preemption equivalence: host timeout (124) accepts worker SIGTERM preemption (143)
    if exit_code == 124 and receipt.exit_code == 143:
      pass
    if receipt.status != "SUCCESS":
      self._spill_runner_log(task_id)
    return receipt
  except (ArtifactNotFoundError, ArtifactIntegrityError) as exc:
    now_iso = datetime.now(timezone.utc).isoformat()
    log_key = f"tasks/{task_id}/output/runner.log"
    artifacts: dict[str, str] = {}
    try:
      self.cache.get_bytes(log_key)
      artifacts["log"] = log_key
    except ArtifactCacheError:
      pass
    fallback = ExecutionReceipt(
        status="FAILURE",
        exit_code=exit_code if exit_code != 0 else 1,
        command=command,
        task_id=task_id,
        started_at=start_iso,
        completed_at=now_iso,
        duration_seconds=0.0,
        finding_count=0,
        artifacts=artifacts,
        error=f"Worker terminated without valid receipt (exit code {exit_code}): {exc}",
    )
    try:
      self.cache.put_receipt(task_id, fallback)
    except Exception:
      pass
    self._spill_runner_log(task_id)
    return fallback
```

---

### Decision 3: Lifecycle Management, Context Protocol & Teardown

**Implements:** [REQ-0010](spec.md#req-0010)

`Launcher` implements Python's context manager protocol (`__enter__` / `__exit__`)
to guarantee signal safety and deterministic cleanup:

```python
class Launcher(abc.ABC):
  def __enter__(self) -> Self:
    return self

  def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
    self.stop()
```

#### Signal-Safe Container Termination (`LocalDockerLauncher.stop()`)

```mermaid
sequenceDiagram
  autonumber
  actor Caller as Host Process / Signal Handler / __exit__
  participant L as Launcher Client
  participant LD as LocalDockerLauncher
  participant D as Docker Daemon

  Caller->>L: stop()
  L->>LD: stop()
  Note over LD: Copy active_containers under lock, then release lock
  loop For each container_id in copied snapshot
    LD->>D: docker stop -t 5 <container_id>
    alt Container stops within 5s
      D-->>LD: Exit OK
    else Container ignores SIGTERM / hangs
      LD->>D: docker kill <container_id>
      D-->>LD: Killed
    end
  end
  Note over LD: Clear tracked set under lock
```

- **Lock-Free Termination**: Active container IDs (`LocalDockerLauncher`) and execution names
  (`CloudRunLauncher`) are tracked in thread-safe sets (`threading.Lock`). During `stop()` (`SIGTERM`/`SIGINT` or `__exit__`), a snapshot copy of
  the set is taken under lock and the lock is released immediately before issuing external
  `docker stop` / `docker kill` commands or `ExecutionsClient.cancel_execution` (`jobs.executions.cancel`) RPCs, preventing deadlocks if external
  processes block.
- **Two-Stage Docker Escalation**: To handle gVisor sandboxes that may hang during
  abnormal process aborts, `LocalDockerLauncher.stop()` issues `docker stop -t 5`
  (graceful SIGTERM with a 5-second timeout) followed immediately by `docker kill` if
  the container has not exited.
- **Idempotence**: Successive invocations of `stop()` are safe no-ops.

---

### Decision 4: Generator Streaming & Concurrency Engine (`run_parallel`)

**Implements:** [REQ-0004](spec.md#req-0004), [REQ-0005](spec.md#req-0005), [REQ-0006](spec.md#req-0006)

`Launcher.fix()` and `Launcher.verify()` delegate worker concurrency to `run_parallel()`:

1. **Bounded Pool**: Uses `concurrent.futures.ThreadPoolExecutor(max_workers=min(len(tasks), max_workers))`.
   Threads are lightweight and suitable because worker tasks are I/O-bound (waiting on
   external Docker subprocesses or Cloud Run API polling).
2. **Completion-Order Streaming**: Yields completed results immediately via
   `concurrent.futures.as_completed(futures)` so callers (`cm-github`, `cm-gitlab`)
   can publish inline PR/MR suggestions progressively without waiting for the slowest
   task in the run.
3. **Guaranteed Interruption Teardown**: Wraps generator iteration in `try...finally`
   to ensure `self.stop()` is called if iteration stops early (e.g. `GeneratorExit`,
   cancellation, or exception).

---

### Decision 5: Concrete Backend Execution Mechanics

**Implements:** [REQ-0008](spec.md#req-0008), [REQ-0009](spec.md#req-0009), [REQ-0010](spec.md#req-0010)

#### 1. `LocalDockerLauncher` (`launcher.local.local_docker`)

- **Bind Mounts**:
  - `-v <host_cache_dir>:/cache` (read-write).
  - Optional `-v <host_creds_file>:/creds/adc.json:ro` (or `/creds/{oidc.jwt,adc.json}`, read-only and non-executable outside the unpacked workspace; temporary staged host credential files unlinked on termination) for `LocalWifSa`
    per [Security and Trust Zones REQ-0002](../../systems/security-and-trust-zones/spec.md#req-0002) and [Decision 3](../../systems/security-and-trust-zones/design.md#decision-3-mode-switched-least-privilege-gcp-wif-local-single-sa-vs-cloud_run-coordinatorworker-dual-sa-split).
  - Zero repository workspace bind-mounts (`-v /repo:/workspace`) are passed, and zero host workspace copies occur.
- **Capability Gating**:
  - When `runtime == "runsc"`, `--runtime=runsc --cap-add SYS_ADMIN` is passed.
  - When `runtime != "runsc"`, `--cap-add SYS_ADMIN` is never added. Under `runc`,
    no extra capabilities are passed.
- **Forbidden Flags**:
  - Never adds `--privileged`, `--security-opt ...=unconfined`, `--net=host`, or bare `-e VAR`.
- **Environment Scrubbing**: Only explicit `KEY=VALUE` variables from the [ADR-0003](../../../../../adr/ADR-0003.md)
  allowlist are passed (`GOOGLE_APPLICATION_CREDENTIALS` e.g. `/creds/adc.json` when mounted, `GOOGLE_CLOUD_PROJECT`, configured Vertex region/location, explicit non-secret `CODEMENDER_*` flags, an explicitly configured, validated `CM_TEAM_ID` per [Runner Attribution](../runner-attribution/design.md#decision-2), and an explicitly configured, validated per-task `CM_MODEL` — never arbitrary `CODEMENDER_*` secrets). Repository host
  tokens (`GITHUB_TOKEN`, `CI_JOB_TOKEN`, `ACTIONS_*`) and OIDC tokens are strictly stripped.
- **Execution Command**:
  ```bash
  docker run --rm \
    --runtime=runsc --cap-add SYS_ADMIN \
    -v <host_cache_dir>:/cache \
    -v <host_creds_file>:/creds/adc.json:ro \
    -e GOOGLE_APPLICATION_CREDENTIALS=/creds/adc.json \
    -e GOOGLE_CLOUD_PROJECT=<project> \
    codemender-runner:local \
    --cache-uri file:///cache \
    --task-id <task_id>
  ```

#### 2. `CloudRunLauncher` (`launcher.cloudrun.cloud_run`)

- **Scrubbed Job Overrides**: Dispatches executions via `JobsClient.run_job` overriding container
  arguments solely with `args=["--cache-uri", cache.uri, "--task-id", task_id]`; zero host env vars, `CODEMENDER_SANDBOX_*` overrides, VCS/OIDC secrets, or presigned URLs are passed, except an explicitly configured, validated `CM_TEAM_ID` per [Runner Attribution](../runner-attribution/design.md#decision-2) and an explicitly configured, validated per-task `CM_MODEL`, neither of which is read from the launcher's ambient environment.
- **Timeout & `stop()` Cancellation**: Tracks active execution names thread-safely and invokes `ExecutionsClient.cancel_execution` (`jobs.executions.cancel`) lock-free on **both** timeout (synthesizing `exit_code=124` if no valid receipt was flushed) **and** `stop()` (`SIGTERM`/`SIGINT`).
- **~10s `stderr` Polling & Crash-Only Cloud Logging**: Polls `get_execution` every ~10s emitting heartbeats to `sys.stderr` (within Cloud Logging's 60 read-req/min quota under $M \times K$ tasks), querying Cloud Logging strictly on missing-receipt crashes.
- **Least-Privilege IAM**: Requires only `roles/run.jobsExecutorWithOverrides` and `roles/run.viewer` ([Security and Trust Zones REQ-0004](../../systems/security-and-trust-zones/spec.md#req-0004), [REQ-0005](../../systems/security-and-trust-zones/spec.md#req-0005), [Decision 3](../../systems/security-and-trust-zones/design.md#decision-3-mode-switched-least-privilege-gcp-wif-local-single-sa-vs-cloud_run-coordinatorworker-dual-sa-split)), omitting `roles/run.developer` and `roles/iam.serviceAccountUser`.
- **Two-Way Door Lazy Imports**: `packages/launcher/src/launcher/base.py` and
  `LocalDockerLauncher` contain zero imports of `google.cloud`. `CloudRunLauncher`
  isolates cloud SDK imports so local runs never fail when GCP libraries are absent.

---

## Legacy API Migration & Deprecation Delta

To transition from the legacy direct-execution launcher to the unified
worker-based architecture in the [CodeMender Runner System Design](../../systems/codemender-runner/design.md), the legacy methods and models are replaced as follows:

> [!NOTE]
> `packages/launcher` currently retains a transitional implementation surface (`Launcher.run()`, `run_isolated()`, `local/test_launcher.py`, and `cloudrun/test_gcp_sandboxing_client.py`) pending migration of the concrete backends onto the unified `cm-worker` + `ArtifactCache` execution loop.

| Legacy Member | Status | Replacement in Launcher Spec | Rationale |
| :--- | :--- | :--- | :--- |
| `Launcher.run(command, args)` | Deprecated / Removed | `Launcher.find()`, `fix()`, `verify()` | High-level domain workflows replace ad-hoc command invocations. |
| `Launcher.run_isolated(task)` | Deprecated / Removed | `Launcher.run_worker()` via `_dispatch_worker()` | Isolated folder copying is replaced by single-cache bind-mounts. |
| `Launcher.with_dirs(...)` | Removed | Replaced by `ArtifactCache` root path | Container directories are unified under `/cache`. |
| `RunResult` | Deprecated / Removed | `FindOutcome`, `FixOutcome`, `VerifyOutcome` | Typed domain outcomes replace raw byte/event streams. |
| Legacy `ParallelTask` (`src_workspace`, `/out`) | Replaced | `ParallelTask(task_id, manifest)` | Eliminates host workspace copying in favor of cache-staged manifests. |
| `create_repo_archive_excluding_sensitive_files` (`code.tar.gz` + `.codemender.yaml` AST rewriter) | Removed | `create_repo_bundle` (`shared/repo.bundle` via `ensure_repo_snapshot`) | Native Git bundles exclude `.git/config` and hooks without custom filesystem copying or INI/AST rewriting. |

---

## Verification & Testing Strategy

Compliance with [spec.md](spec.md) is verified via hermetic unit tests in `packages/launcher`,
following 1:1 module-to-test co-location:

1. **`test_base.py` (Base Class & Workflow Tests, co-located with `base.py`)**:
   - Verify `ensure_repo_snapshot()` caching behavior (re-validating on `HEAD` and `base_commit_sha` shifts), Git bundle creation (`shared/repo.bundle`),
     differential ref inclusion (`HEAD` and `base_ref`), `git merge-base` shallow-clone rejection, and scrubbed `git` subprocess allowlist.
   - Verify `find()` orchestration, 10 MB maximum SARIF size limit enforcement, SARIF splitting via `SarifDocument.to_findings()`,
     and `FindOutcome` construction.
   - Verify `fix()` and `verify()` generator streaming, completion-order yielding,
     dual selection modes (Explicit IDs vs. `shard=(K, N)`), encounter-order `finding_ids` deduplication,
     `^[a-zA-Z0-9_-]+\Z` regex validation (rejecting trailing newlines), `verify` SARIF path/normalization
     (`FALSE_POSITIVE` -> `DISMISSED`, `ERROR` on failed runs without parsing or missing/invalid SARIF), and `dismiss_reason`.
   - Verify that empty shard slices (valid `K <= N` where `K - 1 >= len(finding_ids)`)
     yield zero items and exit cleanly.
   - Verify that invalid shard slices (`K > N` or `K < 1`) raise `ValidationError`.
   - Verify context manager protocol (`__enter__` and `__exit__`).
   - Verify fail-closed fallback `ExecutionReceipt` synthesis (`124` on timeout, `137` on OOM, missing receipt),
     preemption equivalence (accepting worker exit `143` preemption receipt on host exit `124` timeout),
     and `stderr`-only `runner.log` failure spill (excluding `fix` exit `3`).
2. **`local/test_local_docker.py` (Local Docker Backend Tests, co-located with `local_docker.py`; transitional `local/test_launcher.py`)**:
   - Verify `docker run` command formulation (`--cache-uri file:///cache --task-id <id>`).
   - Assert single `-v <host_cache_dir>:/cache` bind mount, optional read-only `/creds`,
     and zero repository bind mounts.
   - Assert `--cap-add SYS_ADMIN` is passed only when `runtime == "runsc"`.
   - Verify lock-free, signal-safe `stop()` container termination.
3. **`cloudrun/test_cloud_run.py` (Cloud Run Backend Tests, co-located with `cloud_run.py`; transitional `cloudrun/test_gcp_sandboxing_client.py`)**:
   - Verify Cloud Run Job scrubbed overrides (`--cache-uri`/`--task-id` only), ~10s `stderr` status polling, `cancel_execution` on timeout and `stop()`, and least-privilege IAM assumptions.
   - Verify lazy-import invariant: dynamically block `google.cloud` in `sys.modules`
     (`mock.patch.dict(sys.modules, {"google.cloud": None})`) and assert importing
     `launcher.base` and `launcher.local` succeeds without `ImportError`.
4. **Package Boundary Invariants**:
   - Verify zero imports of `packages/repohost` and zero imports of `launcher.worker`
     from `launcher.base`.
