<!--
sdd_spec_id: docs/openspec/specs/tech/components/gitlab/spec.md
sdd_level: COMPONENT
sdd_implements:
  - docs/openspec/specs/tech/systems/codemender-runner/spec.md
  - docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md
sdd_extends: docs/openspec/specs/tech/components/repohost/spec.md
-->

# GitLab Component Specification: Cloud Run MR Scanning, Remediation, Verification & `GitLabRepoHost`

**Implements Spec:** [CodeMender Runner](../../systems/codemender-runner/spec.md), [Security and Trust Zones](../../systems/security-and-trust-zones/spec.md)

**Extends Spec:** [RepoHost Component Specification](../repohost/spec.md)

**Governing Journeys:**

- **Merge Request Author & Reviewer (`pr-author`, `pr-reviewer`)**: As a GitLab developer ([User Journeys](../../../index.md#user-journeys)), I want each merge request scanned automatically, with findings and suggestions in one sticky MR comment and in GitLab's Security tab, without managing Google Cloud keys.
- **Enterprise Security & Platform Lead (`ci-operator`)**: As a security architect, I mandate that untrusted repository code runs only in Cloud Run microVMs, never on the GitLab Runner, and that GitLab tokens never reach those microVMs.

## Overview

`templates/codemender.yml` adds `codemender-scan` (`cm-gitlab find`) and manual `codemender-verify` (`cm-gitlab verify`) to merge request pipelines; shared Cloud Run and GCS transit resources follow [Terraform REQ-0004–REQ-0005](../terraform/spec.md#req-0004).

### Reused vs. New

- **Reused Unchanged:**
  - Differential scanning, fix, and verify contracts ([Find-Diff](../find-diff/spec.md), [Fix](../fix/spec.md), [Verify](../verify/spec.md)).
  - Sanitized `shared/repo.bundle` git-bundle packaging, Cloud Run `cm-worker` argument-only overrides, and transit cache layout ([Launcher](../launcher/spec.md), [Distributed Execution & Transit](../../systems/distributed-execution-and-transit/design.md), [CodeMender Runner System Design](../../systems/codemender-runner/design.md)).
  - Host-token isolation, SARIF splitting/fingerprinting, two-tier remediation delivery, and sticky summary fencing ([RepoHost](../repohost/spec.md), [ADR-0003](../../../../../adr/ADR-0003.md), [ADR-0004](../../../../../adr/ADR-0004.md), [ADR-0005](../../../../../adr/ADR-0005.md)).
  - Shared Cloud Run Job, GCS transit bucket, and Cloud Run caller IAM roles ([Terraform REQ-0004](../terraform/spec.md#req-0004)).
- **Brand New for GitLab CI:**
  - Cloud Run-only execution (`local` backend removed) and hardened task overrides: `--cache-uri` and `--task-id` arguments plus a task-bounded timeout only, zero ambient host env vars (except an explicitly configured, validated per-task `CM_MODEL` override), no `CODEMENDER_SANDBOX_*` override, and timeout/`SIGTERM` cancellation (`REQ-0001`–`REQ-0004`).
  - `cm-gitlab` CLI (`find`, `verify`), `docker/gitlab.Dockerfile`, and `templates/codemender.yml` (`REQ-0001`, `REQ-0004`, `REQ-0008.2`).
  - In-process WIF exchange of `GCP_OIDC_TOKEN` (`id_tokens:`) to impersonate `GCP_SERVICE_ACCOUNT` (`REQ-0005`).
  - Merged-results source-branch checkout (`CI_MERGE_REQUEST_SOURCE_BRANCH_SHA`), base-ancestry check, and `CI_SERVER_TLS_CA_FILE` trust (`REQ-0006.1`).
  - Configurable `CODEMENDER_FAIL_ON_FINDINGS` exit-code merge gating (default `'true'`, or `'false'` for GitLab Ultimate `reports: sarif:` ingestion) (`REQ-0001`, `REQ-0007.1`).
  - Sticky MR note `CODEMENDER_GITLAB_TOKEN` authorship check, `/` and `@` neutralization, and 1,000,000-char limit (`REQ-0007.2`).
  - Manual `codemender-verify`, `suggestion:-N+0` MR diff discussions, and `🚫 Dismissed` sticky edits (`REQ-0008.3`, `REQ-0009`).

## Requirements

### REQ-0001: Pipeline Configuration & Platform Mapping {#req-0001}

GitLab has no `local` backend (`backend`, `runner_image`, and `registry_token` are omitted) and no ambient Cloud Run defaults. `cm-gitlab` MUST validate the variables below and exit `1` naming any missing or invalid variable before starting Cloud Run:

| GitLab CI Variable | GitHub Actions Equivalent | Required / Default | Notes |
| :--- | :--- | :--- | :--- |
| `GCP_PROJECT_ID`, `GCP_WIF_PROVIDER`, `GCP_SERVICE_ACCOUNT`, `CODEMENDER_GCS_TRANSIT_BUCKET`, `CODEMENDER_CLOUD_RUN_JOB_NAME`, `CODEMENDER_GCP_REGION` | `gcp_project_id`, `gcp_workload_identity_provider`, `gcp_service_account`, `gcs_transit_bucket`, `cloud_run_job_name`, `cloud_run_region` | Yes (no defaults) | Cloud Run caller IAM and transit bucket match [Terraform REQ-0004](../terraform/spec.md#req-0004); `'global'` is invalid for region. |
| `GCP_OIDC_TOKEN` | Ambient `ACTIONS_ID_TOKEN_REQUEST_*` | Required (`id_tokens:`) | Injected by `templates/codemender.yml` (REQ-0005, REQ-0008.2). |
| `CODEMENDER_GITLAB_TOKEN` | `GITHUB_TOKEN` | Optional (`''`) | Reporter-role `api`-scoped token ([design Decision 4](design.md#decision-4)); scan and SARIF run without it, while MR notes are skipped and `verify` exits `1` if unset. |
| `CODEMENDER_LOG_LEVEL` | `log_level` | `'info'` | Passed to `cm-runner` via `manifest.json`. |
| `CODEMENDER_FAIL_ON_FINDINGS` | `fail_on_findings` | `'true'` | `'true'` exits `1` when un-dismissed findings remain; `'false'` exits `0` for SARIF ingestion (`REQ-0007.1`). |
| `CODEMENDER_FIX_ENABLED`, `CODEMENDER_MAX_WORKERS`, `CODEMENDER_VERIFY_FINDING` | `fix`, `max_parallel_fixes`, `@codemender verify` | `'true'`, `'4'`, `''` | Controls parallel fixes, `verify` workers, and optional explicit `verify` override (else MR `@codemender verify` threads; `REQ-0008`-`REQ-0009`). |
| `CODEMENDER_INPUT_*MODEL`, `CODEMENDER_*MODEL`, `CM_*MODEL` (`MODEL`, `FIND_MODEL`, `FIX_MODEL`, `VERIFY_MODEL`) | `model`, `find_model`, `fix_model`, `verify_model` / `CM_*MODEL` | Optional (unset) | Validated against `^[A-Za-z][A-Za-z0-9._-]{0,127}\Z`, resolved per task mode, and forwarded as `CM_MODEL` (omitted when unset). |
| `CODEMENDER_SCAN_ON_MR`, `GIT_DEPTH`, `HTTPS_PROXY` / `NO_PROXY` | Workflow `if:`, `fetch-depth`, runner proxy | `'true'`, `'0'`, unset | `'false'` skips jobs; `'0'` clones full history, exiting `1` if shallow history omits the head, base, or common ancestor (REQ-0006). |

### REQ-0002: Cloud Run-Only Sandbox Execution {#req-0002}

GitLab CI MUST run `cm` only on Cloud Run Jobs ([design Decision 1](design.md#decision-1)) via [Launcher](../launcher/spec.md).

### REQ-0003: Cloud Run Execution & Override Hardening {#req-0003}

Implementing [Launcher REQ-0009](../launcher/spec.md#req-0009) and [CodeMender Runner System Design](../../systems/codemender-runner/design.md) Decision 2: `cm-gitlab` MUST dispatch every task as a Cloud Run Job execution whose override passes only `--cache-uri` and `--task-id` arguments and a task-bounded timeout, with zero ambient environment variables from the GitLab job except an explicitly configured, validated per-task `CM_MODEL` override (`log_level` travels in `manifest.json`, `CODEMENDER_SANDBOX_*` MUST NOT be set or overridden, and GitLab/OIDC/WIF credentials MUST NOT be sent to Cloud Run). All task I/O MUST stay under the scan's GCS prefix (REQ-0008.1), and `cm-gitlab` MUST cancel running executions on task timeout or `SIGTERM`/`SIGINT`.

#### Scenario: Dispatching tasks with argument-only overrides

- **GIVEN** valid Cloud Run settings and host GitLab/OIDC tokens (with no model override configured)
- **WHEN** `cm-gitlab` starts a Cloud Run task and later receives `SIGTERM`
- **THEN** the execution override MUST carry only `--cache-uri`, `--task-id`, and a task-bounded timeout with no host environment variables, and `cm-gitlab` MUST cancel the execution.

### REQ-0004: `cm-gitlab` Subcommands {#req-0004}

`cm-gitlab` accepts no `CODEMENDER_BACKEND` variable, always dispatches to Cloud Run Jobs, and MUST provide `find` (with inline parallel fixes when `CODEMENDER_FIX_ENABLED` is true) and `verify` (`REQ-0008`–`REQ-0009`).

### REQ-0005: In-Process WIF Impersonation {#req-0005}

Implementing [Security and Trust Zones REQ-0004](../../systems/security-and-trust-zones/spec.md#req-0004): `cm-gitlab` MUST exchange `GCP_OIDC_TOKEN` via WIF in-process to impersonate the configured `GCP_SERVICE_ACCOUNT` ([Terraform REQ-0004](../terraform/spec.md#req-0004)), writing `0600` credential files outside `$CI_PROJECT_DIR` and deleting them on exit. It MUST ignore any pre-existing `GOOGLE_APPLICATION_CREDENTIALS` (logging that it did), never fall back to the runner VM's identity, never log `GCP_OIDC_TOKEN`, and exit `1` before starting Cloud Run if `GCP_OIDC_TOKEN` is missing.

#### Scenario: Failing without an ID token

- **GIVEN** no `GCP_OIDC_TOKEN` and `GOOGLE_APPLICATION_CREDENTIALS` pointing to a service account key
- **WHEN** `cm-gitlab find` runs
- **THEN** it MUST exit `1` without using the key or starting Cloud Run.

### REQ-0006: Merged-Results Checkout, Bundle Hygiene & Custom CA {#req-0006}

1. **Merged-results checkout, diff range & custom CA:** The source head MUST be `CI_MERGE_REQUEST_SOURCE_BRANCH_SHA` when set (else `CI_COMMIT_SHA`), and the base MUST be `CI_MERGE_REQUEST_DIFF_BASE_SHA` (falling back to the MR API `diff_refs.base_sha` when `CODEMENDER_GITLAB_TOKEN` or `CI_JOB_TOKEN` is set and exiting `1` if still unresolved, never `HEAD~1`). `cm-gitlab find` MUST reject fork MRs, verify common-ancestor commit history between `head` and `base` in the local clone (exiting `1` saying to raise `GIT_DEPTH` or set `0` if local history omits `head`, `base`, or a common ancestor), check out `head` with hooks disabled when GitLab Runner checked out a merged-results commit (`CI_COMMIT_SHA != head`) before building `shared/repo.bundle`, and honor `HTTPS_PROXY`/`NO_PROXY` and `CI_SERVER_TLS_CA_FILE` on GitLab API calls.
1. **Inherited snapshot & `git` hygiene:** Inheriting [Launcher REQ-0002](../launcher/spec.md#req-0002) and [RepoHost REQ-0001](../repohost/spec.md#req-0001) `shared/repo.bundle`, symlink, submodule, partial-clone, and scrubbed host `git` allowlist rules (never passing GitLab or OIDC tokens in any subprocess environment), `cm-gitlab` MUST exit `1` before uploading on symlinked or unparseable `.git` metadata, submodules, or partial clones.

#### Scenario: Scanning a merged-results pipeline with git-bundle isolation

- **GIVEN** `CI_MERGE_REQUEST_SOURCE_BRANCH_SHA="f00baa1"`, `CI_COMMIT_SHA="merged99"`, `CI_MERGE_REQUEST_DIFF_BASE_SHA="a1b2c3d"`, `CI_SERVER_TLS_CA_FILE` set, `CI_JOB_TOKEN` embedded in `.git/config`, and an executable `.git/hooks/post-checkout`
- **WHEN** `cm-gitlab find` checks out `f00baa1` and builds `shared/repo.bundle`
- **THEN** it MUST trust `CI_SERVER_TLS_CA_FILE` on GitLab API calls, detach `HEAD` at `f00baa1` without running hooks, scan `f00baa1` against `a1b2c3d`, and omit `.git/config` and hooks from `shared/repo.bundle`.

### REQ-0007: Scan Exit Code, Merge Gating & Sticky MR Note {#req-0007}

1. **Exit code & merge gating:** The scan job MUST stage the scan reports (SARIF and Markdown), optional best-effort model-usage report (`models.json`), per-finding reports, and non-empty fix patches as pipeline artifacts on a best-effort basis. Staging failures MUST be logged as warnings without changing the exit code. The scan job MUST exit `1` if scanning fails or produces no valid SARIF report (non-empty `runs`). When scanning succeeds, it MUST carry forward prior `DISMISSED` findings for the scanned commit before running fixes. Individual fix or merge request comment failures MUST NOT change the exit code. After fixing and commenting, the scan job MUST exit `1` when `CODEMENDER_FAIL_ON_FINDINGS` is `'true'` (default) and at least one un-dismissed finding remains. It MUST exit `0` when zero un-dismissed findings remain or when `CODEMENDER_FAIL_ON_FINDINGS` is `'false'`. Unlike GitHub Actions, a failed scan MUST NOT post or update the merge request note, and the GitLab integration MUST NOT set a commit status.
1. **Sticky MR note:** When `CODEMENDER_GITLAB_TOKEN` is set, `cm-gitlab find` MUST post or update `<!-- codemender-summary -->`, updating only a note authored by the token's own user, neutralizing `/` quick actions and `@` mentions outside code fences, and truncating at GitLab's 1,000,000-character limit on a line boundary with open fences or `<details>` closed. Note post failures MUST be logged without changing the exit code.

#### Scenario: Failing on un-dismissed findings by default, passing after `verify` dismissal, and ignoring spoofed notes

- **GIVEN** a human posted a note with `<!-- codemender-summary -->` and `CODEMENDER_FAIL_ON_FINDINGS` is `'true'`
- **WHEN** `find` exits non-zero after writing `report.sarif`, and on a later run succeeds with 1 finding containing `/label ~x` and `@all` in `report.md`
- **THEN** the failed run MUST stage artifacts, post no MR note, and exit `1`; the succeeding run MUST post a new bot note with `/` and `@all` neutralized outside fences and exit `1` (or `0` when `CODEMENDER_FAIL_ON_FINDINGS="false"` or after `cm-gitlab verify` marks that finding `DISMISSED` on `<head_sha>`).

### REQ-0008: Scan Prefix, Job Image & Template {#req-0008}

1. **Deterministic scan prefix:** Each merge request and commit MUST map to one deterministic transit cache prefix scoped by project, merge request, and head commit ([design Decision 6](design.md#decision-6)), so retries and `verify` share the same cache location.
1. **Job image & scan template:** The job image MUST provide the GitLab runner CLI and `git` without bundling the scanner binary. The GitLab CI template MUST define a digest-pinned scan job isolated from host-project defaults and prior job artifacts. The scan job MUST perform a fresh full-history clone with submodules disabled, enforce a 60-minute timeout, and request a GCP OIDC identity token for WIF authentication. It MUST export scan reports (including GitLab SARIF report ingestion), `models.json` when present, per-finding reports, and fix patches as developer-scoped artifacts on every run with a 7-day retention limit. It MUST run only in non-fork, non-merge-train merge request pipelines when `CODEMENDER_SCAN_ON_MR` is not `"false"`.
1. **Manual verification job:** The GitLab CI template MUST also define a manual, non-blocking verification job with the same image, OIDC authentication, isolation, full-history clone, timeout, and pipeline rules. It MUST remain independent of the scan job's exit status so reviewers can run it even when findings fail the pipeline. It MUST export verification outputs (including `models.json` when present) as developer-scoped artifacts on every run with a 7-day retention limit. It MUST accept an optional `CODEMENDER_VERIFY_FINDING` variable (comma-separated finding IDs, ordinals, or `all`) and otherwise scan merge request threads for authorized `@codemender verify` replies.

#### Scenario: Reusing the repository bundle on retry

- **GIVEN** a prior scan for a merge request and commit already staged a repository bundle in its transit cache prefix
- **WHEN** `cm-gitlab find` runs again on the same merge request and commit
- **THEN** it MUST reuse the cached repository bundle at that prefix instead of rebundling the repository.

### REQ-0009: `GitLabRepoHost` MR Diff Suggestions, Fallbacks & `verify` {#req-0009}

Extending [RepoHost REQ-0003–REQ-0004, REQ-0009](../repohost/spec.md#req-0009):
1. **Authorship, `suggestion:-N+0` & Fallbacks:** Only MR notes carrying `<!-- codemender-finding:<id> -->` authored by `CODEMENDER_GITLAB_TOKEN`'s user count as current (`position.head_sha == head_sha` or top-level MR note). Tier 1 suggestions MUST use ` ```suggestion:-N+0 ` on the last replaced line (`N = replaced_lines - 1`), falling back to an anchored patch discussion when `N > 100`. If GitLab rejects the diff position (`400`/`422`) or the line is outside the MR diff, the patch MUST be posted as a top-level MR discussion. Bodies MUST stay within 1,000,000 characters with `/` and `@` neutralized outside code fences.
1. **Overlaps & `verify`:** `cm-gitlab find` MUST post overlapping-line replies on affected MR discussions. If `CODEMENDER_GITLAB_TOKEN` is unset, `cm-gitlab verify` MUST exit `1` and name the missing variable before starting Cloud Run. Unless `--findings` is passed, `verify` MUST scan merge request threads for authorized `@codemender verify` replies (per [RepoHost REQ-0008](../repohost/spec.md#req-0008)) without a completed verdict or active lock, exiting `0` right away if none match. For selected findings, `verify` MUST read prior scan outputs directly from the merge request's deterministic cache prefix (`REQ-0008.1`), stage verified SARIF outputs under `verified/`, reply on each finding's note, and update only `DISMISSED` sticky `Fix` cells to `🚫 Dismissed`.

#### Scenario: Falling back from a rejected suggestion and marking `🚫 Dismissed`

- **GIVEN** GitLab rejects a `suggestion:-N+0` discussion with `422`, and `cm-gitlab verify` later yields `DISMISSED`
- **WHEN** `cm-gitlab` publishes the fix and runs `verify`
- **THEN** it MUST post the patch once as a top-level MR discussion and set the `DISMISSED` finding's sticky `Fix` cell to `🚫 Dismissed`.
