<!--
sdd_spec_id: docs/openspec/specs/tech/components/repohost/spec.md
sdd_level: COMPONENT
sdd_implements:
  - docs/openspec/specs/tech/systems/codemender-runner/spec.md
  - docs/openspec/specs/tech/systems/distributed-execution-and-transit/spec.md
  - docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md
sdd_extends: NONE
-->

# RepoHost Component Specification: Generic CI Workflow Orchestrator & Host Adapter Contract

**Implements Spec:** [CodeMender Runner](../../systems/codemender-runner/spec.md), [Distributed Execution and Transit](../../systems/distributed-execution-and-transit/spec.md), [Security and Trust Zones](../../systems/security-and-trust-zones/spec.md)

**Extends Spec:** NONE

**Governing Journeys:**
- **Pull Request / Merge Request Contributor (`pr-author`)**: As a developer submitting code changes on GitHub or GitLab (`docs/openspec/specs/journeys/pr-automated-remediation/spec.md`, [User Journeys](../../../index.md#user-journeys)), I want fast, automated, and deterministic security scanning, inline remediation suggestions, and on-demand verification directly on my review threads without platform-specific inconsistencies.
- **Change Reviewer (`pr-reviewer`)**: As a reviewer triggering verification (`docs/openspec/specs/journeys/pr-on-demand-verify/spec.md`), I want trusted bot-thread reactions, lock safety, and resilient SARIF hydration.
- **Security & Platform Operator (`ci-operator`)**: As a security operator, I mandate that vulnerability scans, parallel remediations, and verification runs execute under strict isolation, enforce decoupled fail-closed security gates, and maintain consistent orchestration guarantees across GitHub Actions and GitLab CI.

## Overview

This specification defines the functional requirements, lifecycle state machine, error handling, cancellation semantics, and dependency injection boundaries for the CodeMender Generic CI Workflow Engine, the `RepoHost` adapter contract, and delayed `verify` SARIF hydration via `ArtifactStore`.

Historically, outer CI workflow orchestration was implemented in a single-provider runner module, tightly coupling differential vulnerability scanning, parallel fix execution, and verification to GitHub Actions runtime APIs, environment variables, and comment formatting. This specification decouples the core CI workflow into a host-agnostic orchestration engine parameterized by two core dependency injection seams:
1. **`RepoHost`**: Abstracts platform-specific PR/MR metadata discovery, comment posting, review suggestion placement, commit status updates, and CI step output writing.
2. **`Launcher`**: Abstracts container and compute execution backends (`LocalDockerLauncher`, `CloudRunLauncher`), managing workspace isolation, diff workers, and bounded parallel task dispatch.

This specification is governed by:
- [Find-Diff Component Specification: Differential Vulnerability Scanning](../find-diff/spec.md)
- [GitHub Component Specification: Repository Distribution, Actions Workflows & `GitHubRepoHost`](../github/spec.md)
- [GitLab Component Specification: Cloud Run MR Scanning, Remediation, Verification & `GitLabRepoHost`](../gitlab/spec.md)
- [Verify Component Specification: Verify One Finding (`cm-runner verify`)](../verify/spec.md)
- [Launcher Component Specification: Host-Side Client & Container Orchestrator](../launcher/spec.md)
- [ADR-0002: Machine-Readable Output Contract](../../../../../adr/ADR-0002.md)
- [ADR-0003: Environment Variable Scrubbing When Running `cm`](../../../../../adr/ADR-0003.md)
- [Distributed Execution and Transit System Specification](../../systems/distributed-execution-and-transit/spec.md)
- [ADR-0004: Pull Request Remediation Routing and Security Quality Gate](../../../../../adr/ADR-0004.md)
- [ADR-0005: Single Multi-Platform Repository with Independently Installable Packages](../../../../../adr/ADR-0005.md)
- [CodeMender Runner System Design](../../systems/codemender-runner/design.md) ([Specification](../../systems/codemender-runner/spec.md))
- [Security and Trust Zones System Specification](../../systems/security-and-trust-zones/spec.md) ([Design](../../systems/security-and-trust-zones/design.md))

---

## Requirements

### REQ-0001: Host and Launcher Independence via Dependency Injection {#req-0001}

The generic `Workflow` engine MUST accept an injected `RepoHost` instance, an injected `Launcher` instance, and a validated `WorkflowConfig` upon initialization.

The `Workflow` implementation:
1. MUST NOT import platform-specific host adapter packages or SDKs.
2. MUST NOT read platform-specific environment variables directly (such as `GITHUB_*` or `CI_*`).
3. MUST interact with the repository hosting platform exclusively through the methods declared on `RepoHost`.
4. MUST interact with sandbox containers and runner processes exclusively through `Launcher` (`find`, `fix`, `verify`, `stop`).
5. MUST enforce [Security and Trust Zones](../../systems/security-and-trust-zones/spec.md#req-0001) trust zone boundaries: Zone 1 host tokens (`$GITHUB_TOKEN`, `$CI_JOB_TOKEN`, GitLab API tokens) MUST NOT be passed into `Launcher` methods or placed inside the staged repository workspace. Archive sanitization and Zone 2 WIF credentials are governed exclusively by [Launcher REQ-0002](../launcher/spec.md#req-0002) and [REQ-0008](../launcher/spec.md#req-0008).

#### Scenario: Workflow initialization with mock adapters
- **WHEN** the `Workflow` engine is instantiated with a test implementation of `RepoHost` and `Launcher`
- **THEN** it MUST execute all workflow lifecycle stages without network access or host-specific environment variables.

---

### REQ-0002: Differential Vulnerability Find Lifecycle (`run_find`) {#req-0002}

The workflow MUST provide a `run_find()` entrypoint that orchestrates differential vulnerability discovery and remediation on a proposed code change and returns a typed `WorkflowFindOutcome`:
1. It MUST resolve the change context (`base_sha`, `head_sha`, `change_id`) by invoking `RepoHost.get_change_context()`.
2. It MUST validate that `base_sha` and `head_sha` are valid hex commit hashes matching `^[0-9a-fA-F]{40,64}$`, rejecting empty strings or leading-dash values to prevent Git argument injection.
3. It MUST verify that the local repository checkout matches `head_sha`; if mismatched, inline review suggestions MUST be downgraded to non-committable file comments.
4. If `config.fail_on_findings` is enabled in commit-status gating mode, it MUST immediately publish `SecurityGateState.PENDING` via `RepoHost.set_security_gate()` before container dispatch so untrappable runner crashes or OOM events fail closed.
5. It MUST dispatch differential analysis to `Launcher.find(repo_dir=config.workspace_dir, base_ref=base_sha, diff_workers=config.diff_workers)` and consume the returned `FindOutcome` (including `finding_ids`, `sarif_report`, and `scan_meta`).
6. It MUST post or update the initial summary comment on the change via `RepoHost.upsert_summary()`.
7. If the find command fails or times out (e.g. `LauncherError` or non-zero worker exit), the workflow MUST update the security gate to `ERROR` and return a `WorkflowFindOutcome` indicating failure.

#### Scenario: Clean differential find detects no findings
- **WHEN** `Launcher.find()` completes with exit code 0 and reports an empty `finding_ids` list
- **THEN** `Workflow.run_find()` MUST publish `SecurityGateState.SUCCESS`, upsert the clean summary comment, and return `WorkflowFindOutcome(status=FindStatus.CLEAN)`.

#### Scenario: Differential find command fails or times out
- **WHEN** `Launcher.find()` raises `LauncherError` or the underlying worker exits with non-zero status
- **THEN** `Workflow.run_find()` MUST record the error, set `SecurityGateState.ERROR` via `RepoHost.set_security_gate()`, and return `WorkflowFindOutcome(status=FindStatus.ERROR)`.

---

### REQ-0003: Deduplication and Parallel Remediation Lifecycle {#req-0003}

When differential scanning detects findings and remediation is enabled (`config.fix_enabled == True`):
1. **Scope:** Implements the Phase 1 Single-Job "Find-Then-Fix" lifecycle, with task outputs structured for Phase 2 multi-job fan-out compatibility.
2. **Bot-Only Deduplication & Reconciliation:** The workflow MUST trust exclusively comments authored by the CodeMender bot identity embedding `<!-- codemender-finding:<id> -->` (supporting both host push-rescan pruning of stale bot review comments before fresh generation and reusing active current-diff bot comments via `RepoHost.list_existing_comments()`). Unauthenticated or third-party comments containing fingerprint tokens MUST be ignored to prevent fix suppression spoofing.
3. **Intra-Run Slicing & Identifier Validation:** Raw findings MUST be deduplicated deterministically by SARIF fingerprint within a run and split into single-finding SARIF slices preserving run `rules` (`finding_id` allowing single hyphens such as `finding-001` per [Launcher REQ-0004](../launcher/spec.md#req-0004) as well as `.` and `:` fingerprint delimiters while rejecting `..`, `--`, whitespace, and HTML/path delimiters).
4. **Protected Configuration & Host Fallback Downgrade:** If a remediation patch touches protected CI or CodeMender configuration files (`.github/`, `.gitlab/`, `.gitlab-ci.yml`, `.gitlab-ci.yaml`, `.codemender/`, `.codemender.yaml`, `.codemender.yml`, `codemender.yaml`, `codemender.yml`), spans multiple files or hunks, or contains Markdown code fence markers, it MUST NOT be posted as a committable review suggestion; it MUST be posted as a plain non-committable patch comment. Otherwise, the workflow MUST attempt Tier 1 inline suggestion delivery via `RepoHost.post_suggestion()`, which MUST fall back to Tier 2 patch or run-artifact delivery when the host API rejects inline placement.
5. **Bounded Concurrency Dispatch:** For all novel actionable findings, the workflow MUST call `Launcher.fix(finding_ids=novel_ids, max_workers=config.max_parallel)` and iterate over yielded `FixOutcome` instances, isolating individual `no_fix` or task failures so sibling fixes continue without failing the scan.
6. **Progressive Comment Updates:** As each `FixOutcome` is yielded by `Launcher.fix()`, the workflow MUST post the remediation via `RepoHost.post_suggestion()` and progressively update the sticky summary comment.
7. **Clean Exit When Already Commented:** If all detected findings have active bot comments from prior runs, the workflow MUST exit cleanly without dispatching fix tasks to `Launcher`.

#### Scenario: Deduplicating against trusted bot comments
- **WHEN** 3 findings are detected during differential scan, but 2 have identical active bot comments from a prior run
- **THEN** the workflow MUST invoke `Launcher.fix(finding_ids=[novel_id])` with exactly 1 novel finding ID, leaving the other 2 cells marked with their existing status.

#### Scenario: Ignoring spoofed third-party fingerprint comments
- **WHEN** an untrusted user posts a PR comment containing a CodeMender finding fingerprint tag
- **THEN** the workflow MUST disregard the third-party comment and dispatch the fix task for that finding.

---

### REQ-0004: On-Demand Verification Lifecycle (`run_verify`) {#req-0004}

The workflow MUST provide a `run_verify(comment_id: str, finding_id: str)` entrypoint that executes on-demand verification and returns a typed `WorkflowVerifyOutcome`:
1. **Two-Phase Trigger, Auth & Lock TTL:** Interactive triggers (`@codemender verify` matched case-insensitively outside code fences/spans, or host manual triggers) on trusted bot finding threads MUST require collaborator authorization, non-empty `comment_id`, validated `finding_id` ([Launcher REQ-0004](../launcher/spec.md#req-0004)), and bounded per-change concurrency with stale `in-progress` lock TTL recovery (`<!-- codemender-verify:(in-progress|done|failed) finding:<id>[ status:<status>] -->`).
2. **Reaction & In-Progress Acknowledgment:** It MUST add a best-effort `eyes` reaction via `RepoHost.add_reaction()`, post an immediate `⏳ Verifying...` reply via `RepoHost.reply_to_comment(comment_id, ...)`, and update it in place on completion (or post a follow-up thread reply) after hydrating SARIF ([REQ-0010](#req-0010)).
3. **Execution Delegation:** It MUST invoke `Launcher.verify(repo_dir=config.workspace_dir, finding_ids=[finding_id], max_workers=1)` and consume the yielded `VerifyOutcome`.
4. **Verify Semantic Alignment:** Verification outcomes MUST adhere to [Verify](../verify/spec.md), [Launcher REQ-0005](../launcher/spec.md#req-0005), and [PR On-Demand Verify REQ-0003](../../../journeys/pr-on-demand-verify/spec.md#req-0003):
   - **Dismissed (`DISMISSED`)**: Finding is demonstrated not exploitable on the head commit. The workflow MUST notify the reviewer that the finding was dismissed, reflect dismissal in the sticky summary when supported by the host, and emit `dismissed=true`.
   - **Confirmed Exploitable (`VERIFIED`)**: Finding is confirmed exploitable. The workflow MUST notify the reviewer that the finding remains exploitable and emit `dismissed=false`.
   - **Inconclusive (`OPEN`)**: Verification could neither confirm nor refute exploitability. The workflow MUST notify the reviewer that the result is inconclusive and emit `dismissed=false` (remaining unresolved for merge gating; failures/timeouts MUST record a retryable `failed` lock state).
5. **Thread-Scoped Lock Release:** Verification execution MUST NOT mutate the commit-level `SecurityGate` status. In the event of cancellation or error, the workflow MUST reply to `comment_id` with retry guidance to release the thread's active verification state.

#### Scenario: Verification refutes finding as not exploitable (DISMISSED)
- **WHEN** `Launcher.verify()` yields a `VerifyOutcome` with status `DISMISSED`
- **THEN** the workflow MUST post a `DISMISSED` reply to `comment_id`, emit `dismissed=true` via `RepoHost.emit_ci_outputs()`, and return `WorkflowVerifyOutcome(status=VerifyStatus.DISMISSED, dismissed=True)`.

#### Scenario: Verification confirms finding is exploitable (VERIFIED)
- **WHEN** `Launcher.verify()` yields a `VerifyOutcome` with status `VERIFIED`
- **THEN** the workflow MUST post a `VERIFIED` reply to `comment_id`, emit `dismissed=false`, and return `WorkflowVerifyOutcome(status=VerifyStatus.VERIFIED, dismissed=False)`.

---

### REQ-0005: Deterministic Security Gate Evaluation & Exit-Code Mapping {#req-0005}

When `config.fail_on_findings` is enabled in commit-status gating mode, the workflow MUST publish a `SecurityGate` status on the change context via `RepoHost.set_security_gate()`. The relationship between scan outcomes, security gate states, and CLI exit codes MUST adhere to the following contract:

| Scan Outcome | Findings State | Security Gate State | Security Gate Description | CLI Exit Code |
| :--- | :--- | :--- | :--- | :--- |
| **Clean Scan** | 0 actionable findings | `SUCCESS` | `CodeMender: No security findings detected` | `0` |
| **Remediated Scan** | $\ge 1$ findings, all fixes posted | `FAILURE` | `CodeMender: N security finding(s) detected (remediations suggested)` | `0` (status gate) / `1` (exit gate) |
| **Unremediated Scan**| $\ge 1$ findings, fixes disabled/failed | `FAILURE` | `CodeMender: N security finding(s) detected` | `0` (status gate) / `1` (exit gate) |
| **Execution Error** | Scan command failed or crashed | `ERROR` | `CodeMender: Scan execution failed: <error>` | `1` (or `3`) |
| **Interrupted / Cancel**| Cancelled by signal or timeout | `ERROR` | `CodeMender: Scan interrupted or cancelled` | `1` |

`set_security_gate()` MUST NOT be called when `config.fail_on_findings` is `False` or in exit-code mode ([ADR-0004](../../../../../adr/ADR-0004.md)). Completed scans MUST publish artifacts and comments before exiting, and MUST exit `0` whenever `config.fail_on_findings` is `False`.

#### Scenario: Actionable findings present with suggested fixes posted
- **GIVEN** commit-status gating is enabled with `config.fail_on_findings == True`
- **WHEN** differential scan detects 2 vulnerabilities and fixes are successfully posted to review comments
- **THEN** `RepoHost.set_security_gate()` MUST be set to `FAILURE` (retaining branch protection requirements) while the CLI exits `0` to allow the CI pipeline to complete review presentation.

---

### REQ-0006: Signal Trapping, Cancellation & Resource Cleanup {#req-0006}

1. **Process Boundary:** Process signal traps (`SIGINT`, `SIGTERM`) MUST be registered at the CLI composition root (`main()`) rather than inside library classes, ensuring thread safety and non-invasive embedding.
2. **Cancellation Hook:** `Workflow` MUST provide a `cancel()` method that invokes `Launcher.stop()` to terminate active containers, marks pending tasks as `FAILED` in the summary table, and updates `SecurityGate` to `ERROR`.
3. **Guaranteed Cleanup:** Ephemeral directories and container mounts MUST be cleaned up via `finally` blocks in `main()`, ensuring no dangling resources even during unhandled exceptions.

#### Scenario: Graceful cancellation during parallel fixes
- **WHEN** the CLI process receives `SIGTERM` while parallel fix tasks are running
- **THEN** the composition root MUST call `workflow.cancel()`, update the summary table marking in-flight tasks failed, set `SecurityGateState.ERROR`, and clean up scratch storage.

---

### REQ-0007: Standardized Review Presentation & Content Sanitization {#req-0007}

All review summaries, comments, and replies posted to `RepoHost` MUST adhere to a portable, injection-safe Markdown presentation contract:
1. **Markup Sanitization:** Unescaped pipe characters (`|`) inside finding titles, rules, or paths MUST be escaped (`\|`) without double-escaping already-escaped `\|` sequences so Markdown table column structure cannot be broken.
2. **Command & Tag Injection Defense:** Leading slashes (`/`) and at-signs (`@`) outside code spans and code fences MUST be neutralized idempotently (for example via HTML character entities `&#47;` and `&#64;`) so untrusted text cannot trigger VCS quick actions or unintended user/group mentions and repeated sanitization never re-arms mentions.
3. **Dynamic Code Fence Lengths:** Diffs embedded in Markdown MUST use dynamic code fence delimiters with a backtick count greater than any backtick sequence in the diff content (at least 3 backticks), truncating oversized comments on clean line boundaries closing open fences.
4. **Length Bounds:** Finding titles MUST be truncated to 120 characters and descriptions/details bounded (e.g. 1,000–2,000 characters) before escaping and table rendering so HTML entities are never split.
5. **HTML & Markdown Image Exfiltration Defense:** Multi-line untrusted prose (such as finding analysis details, verification dismissal reasons, and optional PR summary comment headers) rendered outside code spans MUST escape raw HTML angle brackets (`<`, `>`) and strip or neutralize all Markdown image syntax (inline `![alt](url)`, reference `![alt][id]`, shortcut `![id]`, and consecutive-`!` prefixes `!![`) in linear time so VCS image proxies cannot be triggered for 0-click data exfiltration. Optional PR summary comment headers MUST also neutralize code fences and pipes, be bounded to `2,000` characters before escaping, and render after `<!-- codemender-summary -->` and the summary heading immediately before vulnerability findings without breaking sticky marker detection or table row parsing.

#### Scenario: Escaping table injection characters
- **WHEN** a SARIF finding message contains `foo | bar`, `foo \| baz`, `@admin`, and begins with `/close`
- **THEN** the rendered Markdown table cell MUST escape unescaped pipes without double-escaping `\|`, and MUST neutralize `/close` and `@admin` idempotently so table structure is preserved and neither quick actions nor mentions trigger.

#### Scenario: Neutralizing Markdown and HTML image exfiltration payloads in finding details
- **WHEN** a finding analysis or dismissal reason contains `![exfil](https://attacker.example/leak)`, `!![exfil]` paired with `[exfil]: https://attacker.example/leak`, or `<img src="https://attacker.example/leak">`
- **THEN** the sanitized comment body MUST strip or neutralize the `![` image tokens and escape `<img` as `&lt;img` so no external image request is rendered.

---

### REQ-0008: Preflight Trigger Evaluation (`run_preflight`) {#req-0008}

The workflow MUST provide a lightweight `run_preflight(event: TriggerEvent) -> PreflightOutcome` entrypoint for review comment webhooks:
1. **Actor Authorization:** The actor MUST be verified as an authorized collaborator (`OWNER`, `MEMBER`, `COLLABORATOR` on GitHub; `Reporter`, `Developer`, `Maintainer` on GitLab) invoking `@codemender verify` outside code fences/spans on a trusted bot finding thread. Requests from untrusted actors or without the `@codemender verify` command MUST be rejected.
2. **Fork Guard:** Requests originating from untrusted forks MUST be rejected unless fork evaluation is explicitly configured.
3. **Bot Guard:** Comments authored by bot identities MUST be rejected to prevent recursive trigger loops.
4. **Concurrency & Lock Guard:** The workflow MUST skip already-completed thread verifications, enforce the per-change active verify concurrency cap (recovering stale `in-progress` locks after TTL expiry), react with `eyes`, post/reuse the `⏳` `in-progress` reply, and emit `should_run` (plus `verify_reply_id` when supported).
5. **Output Injection Defense:** Output key names emitted via `RepoHost.emit_ci_outputs()` MUST match `^[a-zA-Z0-9_.-]+$` (rejecting whitespace, `=`, newlines, and delimiters) and multiline values MUST use collision-safe randomized delimiters or structured encoding.

#### Scenario: Unauthorized user attempts to trigger verify
- **WHEN** an external contributor with author association `NONE` comments `@codemender verify`
- **THEN** `run_preflight` MUST return `PreflightOutcome(should_run=False, reason="Unauthorized actor")` and emit `should_run=false`.

---

### REQ-0009: `RepoHost` Adapter Contract, Sticky Summary & Two-Tier Suggestion/Patch Sanitization {#req-0009}

`repohost` MUST expose the `RepoHost` interface (`get_change_context`, `list_existing_comments`, `post_suggestion`, `reply_to_comment`, `upsert_summary`, `set_security_gate`, `emit_ci_outputs`, `add_reaction`), typed models (`ChangeContext`, `SuggestedEdit`, `Comment`, `SecurityGate`, `SecurityGateState`), exception hierarchy (`RepoHostError`, `RepoHostAuthError`, `RepoHostRateLimitError`), and hermetic `InMemoryRepoHost`:
1. **Sticky Summary:** `upsert_summary()` MUST upsert comments matching `<!-- codemender-summary -->` in place and render `Fix` states (`⏳ Working`, `✅ Suggested`, `📎 Patch`, `❌ No fix`, `⚠️ Failed`, `🚫 Dismissed`).
2. **Two-Tier Delivery ([ADR-0004](../../../../../adr/ADR-0004.md)):** Committable Tier 1 inline diff suggestions MUST require valid single-file, single-hunk edits matching `head_sha` outside protected CI/CodeMender configuration paths without fence breakouts; `RepoHost.post_suggestion()` MUST attempt inline placement first and downgrade to Tier 2 collapsible `<details>` patches with `git apply` instructions (or run-artifact fallback) when the host rejects inline placement or when a patch is structurally ineligible, appending sibling overlapping-line and independent-fix warnings when line ranges collide.

#### Scenario: Sticky summary upsert and Tier 2 fallback
- **WHEN** `InMemoryRepoHost.upsert_summary()` runs repeatedly with `<!-- codemender-summary -->` and a fix touches lines outside the diff or overlaps a sibling patch
- **THEN** the single summary MUST update in place and remediation MUST downgrade to a collapsible Tier 2 patch carrying an overlapping-line notice.

---

### REQ-0010: Two-Tier Delayed `verify` SARIF Hydration via `ArtifactStore` {#req-0010}

Delayed `verify` jobs MUST consume `ArtifactStore.get_finding_sarif(finding_id, *, change_id=None)` (re-exported from standalone `artifactstore` alongside `ArtifactStoreError`, `ArtifactStoreAuthError`, `ArtifactStoreRateLimitError`, and `InMemoryArtifactStore` without `repohost` owning `artifactstore`), attempting primary artifact lookup first and degrading cleanly on `None` or `ArtifactStoreError` (with a `stderr`/log warning) to deterministic 1-result SARIF 2.1.0 reconstruction from the trusted bot finding comment (`<!-- codemender-finding:<id> -->`) and sticky summary (`<!-- codemender-summary -->`).

#### Scenario: Comment fallback on missing or errored artifact store lookup
- **WHEN** `ArtifactStore.get_finding_sarif()` returns `None` or raises `ArtifactStoreError` in an `InMemoryArtifactStore` test or live `verify` run
- **THEN** orchestration MUST emit a warning, synthesize a valid 1-result SARIF 2.1.0 slice from trusted bot comments, and proceed with verification.

---

### REQ-0011: Finding Severity Labels {#req-0011}

The sticky summary MUST display each finding's severity as a human-readable label decoded from the SARIF result's own `properties.security-severity` score, never from the SARIF `level`:
1. **Result-Only Source:** Severity MUST be read only from the result's `properties.security-severity`. The SARIF `level` and the rule-level `properties.security-severity` MUST NOT be used, because `level` collapses Critical and High into `error` and a rule's score MAY reflect a different result sharing that rule.
2. **CodeMender Severity Bands:** A valid score MUST map to the same severity label that CodeMender assigns to that score, so the Severity cell always matches CodeMender's own classification. When CodeMender changes how it maps severities to `security-severity` scores, these bands MUST change to match. The current bands, which decode CodeMender's current scores (Critical 9.0, High 7.5, Medium 5.0, Low 2.0), are `Critical` (≥ 9.0), `High` (≥ 7.0), `Medium` (≥ 4.0), and `Low` (> 0.0). A valid score is a number, or a string parsing to a number, greater than 0.0 and at most 10.0.
3. **Not Reported:** When the result has no valid score (missing, non-numeric, non-finite, boolean, ≤ 0.0, or > 10.0), the Severity cell MUST read `Not reported` rather than substituting another value.

#### Scenario: Labels decoded from result-level scores at band boundaries
- **WHEN** the current CodeMender bands apply and SARIF results carry `properties.security-severity` values `"10.0"`, `"9.0"`, `"8.9"`, `"7.0"`, `"6.9"`, `"4.0"`, `"3.9"`, and `"0.1"`, each with `level: "error"`
- **THEN** the summary Severity cells MUST read `Critical`, `Critical`, `High`, `High`, `Medium`, `Medium`, `Low`, and `Low`, and MUST NOT contain `error`.

#### Scenario: Missing, invalid, or rule-only scores
- **WHEN** a SARIF result has no `properties.security-severity`, has a value of `"high"`, `"0.0"`, `"11"`, or `true`, or carries a score only on its rule descriptor
- **THEN** the summary Severity cell MUST read `Not reported`.
