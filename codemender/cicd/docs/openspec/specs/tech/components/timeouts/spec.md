<!--
sdd_spec_id: docs/openspec/specs/tech/components/timeouts/spec.md
sdd_level: COMPONENT
sdd_implements:
  - docs/openspec/specs/tech/systems/codemender-runner/spec.md
  - docs/openspec/specs/tech/systems/distributed-execution-and-transit/spec.md
  - docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md
sdd_extends: NONE
-->

# Timeouts Component Specification: Layered Execution Timeout Budgets & Cross-Boundary Invariants

**Implements Spec:** [CodeMender Runner](../../systems/codemender-runner/spec.md), [Distributed Execution and Transit](../../systems/distributed-execution-and-transit/spec.md), [Security and Trust Zones](../../systems/security-and-trust-zones/spec.md)

**Extends Spec:** NONE

**Governing Journeys:**
- **Pull Request / Merge Request Contributor (`pr-author`)**: See [PR Automated Remediation](../../../journeys/pr-automated-remediation/spec.md) and [PR On-Demand Verify](../../../journeys/pr-on-demand-verify/spec.md); as a developer waiting on automated vulnerability scanning, patch synthesis, or verification checks, I need inner `cm` timeouts to expire cleanly before outer containers or CI jobs terminate execution so I receive structured status feedback rather than truncated logs or silent container kills.
- **Platform & Security Operator (`ci-operator`)**: As an operator provisioning Cloud Run Jobs via Terraform and running CI workflows, I need inner CLI, container, Cloud Run Job, and workflow timeout defaults to preserve explicit overhead buffers whenever any base timeout is adjusted.

## Overview

This specification defines the three-layer execution timeout model, default
time budgets, strict monotonic buffer invariants (`Layer 1 < Layer 2 < Layer 3`),
and Cloud Run Job / CI workflow ceiling alignment across `codemender-runner`
(consumed across [Find-Diff](../find-diff/spec.md), [Fix](../fix/spec.md),
[Verify](../verify/spec.md), [Launcher](../launcher/spec.md),
[RepoHost](../repohost/spec.md), [GitHub](../github/spec.md),
[GitLab](../gitlab/spec.md), and [Terraform](../terraform/spec.md)).

Governed by and references:

- [design.md — Layered Execution Timeout Budgets & Package-Scoped Derivation](design.md)
- [Proposal: Package-Scoped Timeout Budgets & Layered Execution Buffer Invariants](../../../../proposals/layered-timeout-invariants/proposal.md)
- [ADR-0001: Foundational Technical Stack, Build Tooling, and Engineering Conventions](../../../../../adr/ADR-0001.md)
- [ADR-0002: Split-Stream Machine-Readable CLI Output and Exit Code Contract](../../../../../adr/ADR-0002.md)
- [ADR-0005: Single Multi-Platform Repository with Independently Installable Packages](../../../../../adr/ADR-0005.md)
- [CodeMender Runner System Design](../../systems/codemender-runner/design.md) ([Specification](../../systems/codemender-runner/spec.md))
- [Distributed Execution and Transit](../../systems/distributed-execution-and-transit/spec.md) and [Security and Trust Zones](../../systems/security-and-trust-zones/spec.md)

## Requirements

### REQ-0001: Layer 1 Inner `cm` CLI Subcommand Budgets {#req-0001}

Every `cm` subprocess spawned by `cm-runner` (`--version`, `init` /
`init --verify`, `report` / `report import`, `find --diff`, `fix`, and `verify`)
MUST enforce a finite positive Layer 1 timeout budget, with `find --diff`'s
budget sized above `cm`'s per-file diff-job timeout so multi-file scans are not
cut short prematurely.

When a `cm` subprocess exceeds its Layer 1 budget, `cm-runner` MUST terminate
the hung `cm` process and follow the output contract of
[ADR-0002](../../../../../adr/ADR-0002.md) for the invoked command:

1. **Artifact-Producing Commands (`find-diff`, `fix`, `verify`, including
   automatic pre-command `init`) & Pre-Dispatch `cm --version` Checks:** MUST
   log a timeout diagnostic to `stderr`, emit zero bytes to `stdout`, reset any
   agent-modified working tree state (`verify`), and exit with code `3`.
2. **Explicit `cm-runner init` (NDJSON Event Stream):** MUST emit a failing
   `check` NDJSON event (`"status": "fail"`) on `stdout` describing the timed-out
   step and exit with code `3`.
3. **`cm-runner version` Inspection:** When `cm --version` times out during
   `cm-runner version`, MUST emit `"version": null` in the `version` NDJSON
   event on `stdout` and exit with code `0`.

#### Scenario: Inner `cm` Subprocess Timeout Exits Cleanly Before Container Ceiling

- **GIVEN** `cm fix` hangs past its Layer 1 timeout inside a task container
  bounded by a strictly larger Layer 2 container timeout
- **WHEN** the Layer 1 timeout expires
- **THEN** `cm-runner fix` terminates the `cm` subprocess, logs the timeout to
  `stderr`, emits zero bytes on `stdout`, and exits with code `3` within the
  remaining container overhead buffer.

#### Scenario: Explicit `cm-runner init` Timeout Emits Failing NDJSON Check Event

- **GIVEN** `cm-runner init` has emitted a passing `cm_binary` check event on
  `stdout` and `cm init --verify` hangs past its Layer 1 timeout
- **WHEN** the Layer 1 timeout expires
- **THEN** `cm-runner init` terminates `cm init --verify`, writes a `check`
  NDJSON line with `"status": "fail"` to `stdout`, and exits with code `3`.

---

### REQ-0002: Monotonic Layer 1 < Layer 2 < Layer 3 Overhead Buffers {#req-0002}

Sandbox container and job execution timeouts MUST satisfy strict monotonic
ordering (`0 < Layer 1 < Layer 2 < Layer 3`) with positive overhead buffers at
each boundary whenever the caller has not supplied an explicit override:

1. **Layer 2 > Layer 1 (Per-Task Container Overhead Buffer):** For each
   sandboxed command (`find-diff`, `fix`, `verify`), the default per-task
   container timeout MUST strictly exceed that command's Layer 1 `cm` budget by
   a positive overhead buffer sufficient for repository staging, finding import,
   report/diff extraction, working-tree cleanup, and artifact upload.
2. **Layer 3 > Layer 2 (Sandbox Job Overhead Buffer):** Every sandbox execution
   backend MUST enforce a default job ceiling strictly exceeding the maximum
   default Layer 2 task container timeout by a positive overhead buffer rather
   than allowing unbounded execution.
3. **Programmatic Derivation & Override Precedence:** Downstream Layer 2 and
   Layer 3 defaults MUST derive programmatically from upstream budgets so tuning
   any base timeout or buffer automatically updates downstream ceilings without
   violating `Layer 1 < Layer 2 < Layer 3`. Explicit per-call timeouts MUST take
   precedence over launcher-level configured overrides, which MUST take
   precedence over derived per-command defaults. When a caller overrides the
   Layer 1 `find-diff` timeout (`1..86400` seconds) without supplying an
   explicit per-call or constructor container ceiling, `Launcher.find()` MUST
   automatically derive the Layer 2 container timeout as
   `find_diff_timeout_seconds + CONTAINER_OVERHEAD_BUFFER_SEC` so the container
   ceiling does not terminate the scan before the overridden Layer 1 timeout.

#### Scenario: Wedged Task Container Terminates Before Sandbox Job Ceiling

- **GIVEN** a task container deadlocks outside its `cm` subprocess beyond its
  Layer 2 container timeout inside a strictly larger Layer 3 sandbox job ceiling
- **WHEN** the Layer 2 container timeout elapses
- **THEN** the sandbox launcher forcefully terminates the hung task container
  and records a task timeout failure before the Layer 3 job ceiling expires.

---

### REQ-0003: Terraform Cloud Run Job & GitHub Actions Workflow Ceiling Parity {#req-0003}

Static Cloud Run Job infrastructure defaults and reference GitHub Actions
workflow ceilings MUST remain synchronized with the derived Layer 3 ceiling:

1. **Cloud Run Job Default Timeout (`terraform/`):** The default Cloud Run Job
   task timeout across root and child GCP Terraform modules and example variable
   files MUST equal the derived Layer 3 sandbox job ceiling.
2. **Reference GitHub Actions Workflow Ceilings (`.github/`):** Reference
   GitHub Actions workflow jobs (across `.github/workflows/` and setup
   templates) MUST set `timeout-minutes` to match the derived Layer 3 workflow
   ceiling without exceeding the GCP Workload Identity Federation credential
   lifetime; in-flight containers when a workflow reaches its ceiling MUST
   terminate cleanly on `SIGTERM` ([RepoHost REQ-0006](../repohost/spec.md#req-0006),
   [GitHub REQ-0007](../github/spec.md#req-0007)).

#### Scenario: Drift Between Derived Layer 3 Ceiling and Static Manifests Is Rejected

- **GIVEN** a default timeout or overhead buffer is changed in Python such that
  the derived Layer 3 ceiling changes without updating Terraform Cloud Run Job
  defaults or GitHub Actions workflow `timeout-minutes`
- **WHEN** the test suite runs
- **THEN** cross-language parity verification fails and identifies the
  out-of-sync static manifest.
