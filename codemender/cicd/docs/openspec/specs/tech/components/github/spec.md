<!--
sdd_spec_id: docs/openspec/specs/tech/components/github/spec.md
sdd_level: COMPONENT
sdd_implements:
  - docs/openspec/specs/tech/systems/codemender-runner/spec.md
  - docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md
sdd_extends: docs/openspec/specs/tech/components/repohost/spec.md
-->

# GitHub Component Specification: Distribution, Composite Actions, `GitHubRepoHost` & `GitHubActionsArtifactStore`

**Implements Spec:** [CodeMender Runner System Specification](../../systems/codemender-runner/spec.md), [Security and Trust Zones System Specification](../../systems/security-and-trust-zones/spec.md)

**Extends Spec:** [RepoHost Component Specification](../repohost/spec.md)

**Governing Journeys:**
- **Pull Request Author & Reviewer (`pr-author`, `pr-reviewer`)**: See [User Journeys](../../../index.md#user-journeys) (`pr-automated-remediation`, `pr-on-demand-verify`) for automated PR diff scanning, two-tier inline suggestions, and `@codemender verify` threads.
- **Platform / Security Administrator (`ci-operator`)**: As an organization administrator, I want to fork `GoogleCloudPlatform/ai-security` once into my GitHub Organization and enforce customer-facing workflows in `.github/workflows/*` across repositories via GitHub Organization Repository Rulesets (*"Require workflows to pass before merging"*), or reuse a public organization's composite actions in `codemender/cicd/.github/actions/*` without copying files into downstream repositories.
- **Individual Repository Owner (`ci-operator`)**: As a personal account user or single-repository owner without Organization Rulesets, I want to copy `.github/workflows/codemender-cicd-scan.yml` into my repository, call workflows in `.github/workflows/*` as reusable workflows (`workflow_call`), or invoke composite actions in `codemender/cicd/.github/actions/*` directly in a workflow step.
- **CodeMender Maintainer (`ci-operator`)**: As a maintainer developing on `GoogleCloudPlatform/ai-security`, I want pull requests opened on `GoogleCloudPlatform/ai-security` to self-test the PR branch's own `packages/{artifactstore,codemender,launcher,repohost}` changes live while using the same `.github/workflows/*` and `codemender/cicd/.github/actions/*` entrypoints that customers use.

## Overview

This specification defines the customer repository distribution requirements, GitHub deployment models, workspace-vs-action package resolution behavior, cross-repository composite action and container image resolution, private fork ownership configuration (`scripts/set-fork-owner.sh` / `make init-fork`), pure-YAML split composite action security, pull request and `@codemender verify` workflow triggers, `GitHubRepoHost` REST realization, and `GitHubActionsArtifactStore` artifact lookup for `codemender-runner`.

With the independently installable Python workspace packages (`packages/{artifactstore,codemender,launcher,repohost}`) and root `.github/` entrypoints ([ADR-0005](../../../../../adr/ADR-0005.md)), `codemender-runner` is distributed and consumed directly through **native GitHub repository forking, Organization Repository Rulesets, `workflow_call` reusable workflows, and cross-repository composite action invocations** across `.github/workflows/*` and `codemender/cicd/.github/actions/*`.

### Supported GitHub Deployment Models

1. **Model 1 — Self-Testing (`pull_request` on `GoogleCloudPlatform/ai-security`):**
   - Pull requests on `GoogleCloudPlatform/ai-security` trigger `.github/workflows/*` directly.
   - Because `packages/` is present in the checked-out repository workspace on `GoogleCloudPlatform/ai-security`, composite actions in `codemender/cicd/.github/actions/*` install `packages/{artifactstore,codemender,launcher,repohost}` from the checked-out workspace so pull requests test their own code changes live.
2. **Model 2 — Organization-Wide Policy Enforcement (Fork + Org Repository Rulesets & Public Cross-Org Reuse):**
   - **Same-Org Ruleset Enforcement & Event Scope (`pull_request` Scanning & Fixes vs. PR-Comment `@codemender verify`):** Organizations fork `GoogleCloudPlatform/ai-security` into `<org>/ai-security` and configure a GitHub Organization Repository Ruleset (*"Require workflows to pass before merging"*) targeting customer-facing workflows in `.github/workflows/*` across selected repositories in `<org>`. Because GitHub Organization Repository Rulesets trigger required workflows on branch/merge-gate events (`pull_request`, `push`, `merge_group`), both **`find-diff` PR scanning** and **automatic `fix` generation (posting inline PR review suggestions/comments and sticky summary comments)** work with **zero workflow files** in target repositories. By contrast, on-demand verification triggered by replying to a PR comment (**`@codemender verify`** on `pull_request_review_comment` / `issue_comment`) is ignored by GitHub Organization Repository Rulesets and requires a thin caller workflow in the target repository (Model 3) or an organization-level GitHub App / webhook dispatcher.
   - **Model 2a — Public Cross-Org Consumption (`Org A -> Org B`) & Live `@main` Trade-Off:** Because customer-facing workflows in `.github/workflows/*` invoke composite actions via full `<owner>/ai-security/codemender/cicd/.github/actions/*` coordinates rather than workspace-relative paths, when `<org-A>/ai-security` is **Public**, `<org-B>` can fork the repository for Organization Rulesets and reference `<org-A>`'s public composite actions with **zero edits** (local-mode callers still supply their own built and pushed `runner_image` per `REQ-0003`). However, leaving the action reference as `<org-A>/ai-security/codemender/cicd/.github/actions/*@main` resolves `<org-A>`'s `main` branch live on every run (so breaking changes merged to upstream `main` immediately affect `<org-B>`). Organizations requiring version isolation should either pin `@<ref>` to a release tag/commit SHA or use Model 2b (`scripts/set-fork-owner.sh` / `make init-fork`).
   - **Model 2b — Fork-Isolated & Private/Internal Fork Ownership (`scripts/set-fork-owner.sh`):** When `<org-B>` wants to isolate its workflows from live upstream `@main` changes (updating only when `<org-B>` explicitly syncs its fork), customizes `codemender/cicd/.github/actions/*`, or operates a Private/Internal fork (with GitHub Actions *"Accessible from repositories in the organization/user"* enabled), operators run the fork ownership helper (`scripts/set-fork-owner.sh` / `make init-fork`) to point the `<owner>/ai-security` action references in `.github/workflows/*` at `<org-B>/ai-security`.
3. **Model 3 — Personal Account, Single-Repo & Comment-Triggered Adoption (`workflow_call` & Direct Action `uses:`):**
   - Customer-facing workflows in `.github/workflows/*` support both `pull_request` and `workflow_call`, allowing personal repositories (where GitHub Organization Rulesets are unavailable), individual repositories, or repositories requiring PR-comment-triggered workflows (such as **`@codemender verify`** on `pull_request_review_comment` / `issue_comment`) to include a thin caller workflow in `.github/workflows/` that calls `.github/workflows/*` via `workflow_call` or invokes `codemender/cicd/.github/actions/*` directly while keeping `codemender/cicd/.github/actions/*` and `packages/` centralized in `GoogleCloudPlatform/ai-security`.
   - Alternatively, a repository can copy `.github/workflows/codemender-cicd-scan.yml` into its own `.github/workflows/`; the copy references `GoogleCloudPlatform/ai-security/codemender/cicd/.github/actions/*@main` remotely, so the composite actions and `packages/` likewise stay centralized.

This specification is governed by and references:
- [RepoHost Component Specification](../repohost/spec.md) — Host-neutral `RepoHost`, `ArtifactStore` hydration, and generic CI workflow contract.
- [Launcher Component Specification](../launcher/spec.md) — `LocalDockerLauncher` and `CloudRunLauncher` container orchestration.
- [Timeouts Component Specification](../timeouts/spec.md) — Layer 2 container ceilings and Layer 3 workflow ceiling parity.
- [Terraform](../terraform/spec.md) — Unified Terraform Root & Composable WIF, GitHub & GCP Modules (`terraform/` & `terraform/modules/{wif,github,gcp}`).
- [ADR-0002: Split-Stream Machine-Readable CLI Output and Exit Code Contract](../../../../../adr/ADR-0002.md)
- [ADR-0003: Environment Variable Scrubbing When Running `cm`](../../../../../adr/ADR-0003.md)
- [ADR-0004: Pull Request Remediation Routing and Security Quality Gate](../../../../../adr/ADR-0004.md)
- [ADR-0005: Single Multi-Platform Repository with Independently Installable Packages](../../../../../adr/ADR-0005.md)
- [CodeMender Runner System Design](../../systems/codemender-runner/design.md) ([Security and Trust Zones](../../systems/security-and-trust-zones/spec.md))

---

## Requirements

### REQ-0001: Action-Tree-Isolated Python Package Resolution in `codemender/cicd/.github/actions/*` {#req-0001}

Composite actions in `codemender/cicd/.github/actions/*` MUST resolve and install the monorepo Python packages (`artifactstore`, `codemender`, `launcher`, and `repohost`) exclusively from the action's own repository tree and MUST isolate Python module resolution from the checked-out target workspace:

1. **Exclusive Action-Tree Package Resolution:**
   - Composite actions MUST install `artifactstore`, `codemender`, `launcher`, and `repohost` exclusively from `${ACTION_PATH}/../../../packages` and MUST NOT fall back to or prefer `GITHUB_WORKSPACE` package directories.
   - During self-testing runs on `GoogleCloudPlatform/ai-security` that invoke the action via a workspace-relative path (`./codemender/cicd/.github/actions/*`), `ACTION_PATH` points into the checked-out PR tree, so PR changes are still exercised directly without ever trusting untrusted target-repository directories on external runs.
2. **Working-Directory Import Isolation (`PYTHONSAFEPATH=1`):**
   - All composite action steps that invoke Python (`pip` or `cm-github`) MUST set `PYTHONSAFEPATH=1` so the current working directory (`GITHUB_WORKSPACE`) is never prepended to `sys.path`.

#### Scenario: External target repository containing a spoofed `packages/` directory still installs from the action's repository tree
- **GIVEN** a workflow runs on an external application repository (`org/app-repo`) whose checked-out workspace contains a spoofed `packages/` or `codemender/cicd/packages/` directory
- **WHEN** a composite action in `codemender/cicd/.github/actions/*` installs Python dependencies
- **THEN** the action MUST install `artifactstore`, `codemender`, `launcher`, and `repohost` exclusively from `${ACTION_PATH}/../../../packages`
- **AND** MUST NOT install from `GITHUB_WORKSPACE`.

#### Scenario: Python steps in composite actions set `PYTHONSAFEPATH=1`
- **GIVEN** a composite action in `codemender/cicd/.github/actions/*` executes Python (`pip` or `cm-github`)
- **WHEN** the step environment is configured
- **THEN** `PYTHONSAFEPATH` MUST be set to `'1'` so untrusted files in the target repository working directory cannot shadow standard or installed Python modules.

---

### REQ-0002: Reusable Workflow Triggers & Cross-Repository Action Resolution in `.github/workflows/*` {#req-0002}

Customer-facing workflows in `.github/workflows/*` MUST support all three GitHub deployment models without requiring target repositories to copy `codemender/cicd/.github/actions/*`:

1. **Dual Event Triggers (`pull_request` & `workflow_call`) and Organization Ruleset Event Scope:**
   - Customer-facing workflows in `.github/workflows/*` MUST support both direct `pull_request` events (for self-testing on `GoogleCloudPlatform/ai-security` and Organization Repository Ruleset enforcement of **`find-diff` scanning** and **automatic `fix` review comments** across an organization with zero workflow files in target repositories) and `workflow_call` events (for personal account, single-repository, and caller-workflow adoption).
   - Because GitHub Organization Repository Rulesets only trigger required workflows on branch/merge-gate events (`pull_request`, `push`, `merge_group`) and ignore PR comment events (`pull_request_review_comment`, `issue_comment`), target repositories that require PR-comment-triggered verification (**`@codemender verify`**) MUST use a thin caller workflow in the target repository (Model 3) or an organization-level GitHub App / webhook dispatcher while still resolving `codemender/cicd/.github/actions/*` and `packages/` from the central `GoogleCloudPlatform/ai-security` repository.
2. **Cross-Repository Action References & Version Isolation:**
   - Workflow steps in `.github/workflows/*` that invoke composite actions in `codemender/cicd/.github/actions/*` MUST reference them using full repository coordinates (`<owner>/<repo>/codemender/cicd/.github/actions/<action>@<ref>`) rather than workspace-relative paths (`./codemender/cicd/.github/actions/<action>`).
   - This ensures that when an Organization Repository Ruleset or `workflow_call` runs a workflow against a downstream target repository that does not contain `codemender/cicd/.github/actions/*` in its workspace, the composite action still resolves from `<owner>/<repo>`.
   - Because GitHub resolves `@<ref>` against `<owner>/<repo>` live on every workflow run, operators who want to isolate their organization from unreviewed upstream `@main` changes SHOULD either pin `@<ref>` to a release tag/commit SHA or re-point `<owner>/<repo>` to their own fork via `scripts/set-fork-owner.sh` (`make init-fork`, `REQ-0004`).
3. **Graceful Skip for Unconfigured Repositories:**
   - When required cloud authentication configuration (project ID, Workload Identity Provider, or Service Account) is absent in a target repository, customer-facing workflows in `.github/workflows/*` MUST emit an informational notice, skip checkout and scan execution steps, and exit with status `0` so unconfigured repositories in an organization are not blocked from merging.
4. **Copy-able Consumer Example (`.github/workflows/codemender-cicd-scan.yml`):**
   - `.github/workflows/codemender-cicd-scan.yml` MUST work when copied as-is into a consumer repository's `.github/workflows/` directory, referencing composite actions through full upstream coordinates (`GoogleCloudPlatform/ai-security/codemender/cicd/.github/actions/<action>@<ref>`, defaulting to `@main`).
   - It is exempt from item 1's `workflow_call` trigger, and it MUST omit monorepo-only self-testing steps (`Set up Python` and workspace package pre-installation) and internal `# Governing:` spec path annotations.
   - It MUST mark consumer-editable fields (the action ref to pin, target `branches`, and required repository variables and secrets) with `TODO` comments, and MAY default the commented local-mode `runner_image` to `${{ vars.CODEMENDER_RUNNER_IMAGE || format('ghcr.io/{0}/codemender-runner:latest', github.repository) }}`.

#### Scenario: Organization Ruleset runs a workflow on a target repository that lacks `codemender/cicd/.github/actions/*`
- **GIVEN** an Organization Repository Ruleset enforces a workflow from `<owner>/ai-security/.github/workflows/*` on `target-org/service-a`
- **AND** `target-org/service-a` does not contain `codemender/cicd/.github/actions/*` in its repository tree
- **WHEN** a pull request is opened on `target-org/service-a`
- **THEN** the workflow MUST check out `target-org/service-a`
- **AND** MUST resolve the composite action from `<owner>/ai-security/codemender/cicd/.github/actions/*` without path-not-found errors.

#### Scenario: Consumer repository copies the example scan workflow as-is
- **GIVEN** an external application repository (`org/app-repo`) copies `.github/workflows/codemender-cicd-scan.yml` into its own `.github/workflows/`
- **AND** `org/app-repo` does not contain the composite actions or `packages/` in its repository tree
- **WHEN** a pull request is opened on `org/app-repo`
- **THEN** the workflow MUST check out `org/app-repo`
- **AND** MUST resolve the composite action remotely from `GoogleCloudPlatform/ai-security/codemender/cicd/.github/actions/*@<ref>` without path-not-found errors.

#### Scenario: Personal or single repository invokes a workflow via `workflow_call`
- **GIVEN** a caller workflow in `user/my-app` invokes a workflow in `<owner>/ai-security/.github/workflows/*` via `workflow_call`
- **WHEN** a pull request is opened on `user/my-app`
- **THEN** the called workflow MUST execute using the caller repository's configured variables and secrets.

#### Scenario: Unconfigured repository in an organization skips execution cleanly
- **GIVEN** an Organization Repository Ruleset triggers a workflow in `.github/workflows/*` on a repository that has not configured CodeMender cloud credentials
- **WHEN** the workflow runs
- **THEN** the workflow MUST emit a notice indicating CodeMender is not configured, skip the scan steps, and succeed with exit status `0`.

---

### REQ-0003: Explicit `runner_image` Requirement & Build Guidance in Local Mode {#req-0003}

Because this repository distributes source files only and does not publish prebuilt container images to GHCR, when `codemender/cicd/.github/actions/codemender-local` runs in local container mode:

1. The action MUST require an explicit, non-empty `runner_image` input and MUST NOT fall back to an upstream `ghcr.io/<repo>:latest` default image.
2. When `runner_image` is omitted or contains only whitespace, the action MUST fail fast before WIF authentication and gVisor installation, exiting non-zero with clear step-by-step instructions to build `docker/runner.Dockerfile`, push it to the operator's own container registry, and pass `runner_image` (or set `CODEMENDER_RUNNER_IMAGE`).
3. When `runner_image` targets `ghcr.io/*`, the action MUST normalize the repository portion to lowercase, log in to `ghcr.io` with `registry_token` (or the workflow token), and log out on exit. For non-GHCR images, the action MUST pull without running `docker login ghcr.io`.
4. When `docker pull` fails for the supplied `runner_image`, the action MUST exit non-zero and emit actionable build, push, and registry authentication instructions referencing `codemender/cicd/docker/README.md`.

#### Scenario: Missing `runner_image` fails fast with build and push instructions
- **GIVEN** a workflow invokes `codemender/cicd/.github/actions/codemender-local` with an empty or whitespace-only `runner_image`
- **WHEN** the action validates `runner_image` after pre-flight
- **THEN** it MUST exit non-zero before WIF authentication and gVisor setup
- **AND** it MUST emit step-by-step instructions to build `docker/runner.Dockerfile`, push to the caller's own registry, and configure `runner_image`.

#### Scenario: Explicit GHCR image lowercases repository name before pulling
- **GIVEN** a workflow invokes `codemender/cicd/.github/actions/codemender-local` with `runner_image: ghcr.io/Custom-Org/My-Runner:SHA123`
- **WHEN** the action pulls the container image
- **THEN** it MUST normalize the repository path to `ghcr.io/custom-org/my-runner:SHA123`, authenticate to `ghcr.io`, and pull that image.

#### Scenario: Failed `docker pull` emits build, push, and registry auth guidance
- **GIVEN** a workflow invokes `codemender/cicd/.github/actions/codemender-local` with a `runner_image` that cannot be pulled
- **WHEN** `docker pull` fails
- **THEN** the action MUST exit non-zero with instructions to build and push `docker/runner.Dockerfile` and verify registry authentication.

---

### REQ-0004: Private Fork Ownership Configuration (`scripts/set-fork-owner.sh` & `make init-fork`) {#req-0004}

To support private or internal organization forks and forks that customize `codemender/cicd/.github/actions/*` while keeping tracked `.github/workflows/*` files free of Terraform state mutations:

1. **Fork Ownership Helper:**
   - The repository MUST provide a fork ownership configuration utility (`scripts/set-fork-owner.sh` and `make init-fork`) that updates `<owner>/<repo>/codemender/cicd/.github/actions/*` references across `.github/workflows/*` to match the fork's owner and repository name.
   - The utility MUST accept an explicit `<owner>` or `<owner>/<repo>` argument, or automatically detect `<owner>/<repo>` from the local Git `origin` remote when requested, and apply updates idempotently.
   - If the supplied owner/repository argument is malformed, the utility MUST report an error and exit with a non-zero status code without modifying any workflow files.
2. **No Terraform Mutation of Tracked Workflow Files:**
   - Infrastructure automation under `terraform/` MUST NOT overwrite or mutate tracked `.github/workflows/*` files in the repository.

#### Scenario: Updating workflow action references for a private organization fork
- **GIVEN** an administrator forks the repository into `acme-corp/codemender-runner`
- **WHEN** the administrator runs the fork ownership helper for `acme-corp`
- **THEN** all `<owner>/<repo>/codemender/cicd/.github/actions/*` references in `.github/workflows/*` MUST be updated to `acme-corp/codemender-runner/codemender/cicd/.github/actions/*`
- **AND** the command MUST succeed with exit status `0`.

#### Scenario: Rejecting a malformed owner argument
- **GIVEN** a caller runs the fork ownership helper with a malformed owner argument containing spaces or invalid path characters
- **WHEN** input validation runs
- **THEN** the utility MUST exit with a non-zero status code and leave `.github/workflows/*` unmodified.

---

### REQ-0005: Host Orchestrator CLI Entrypoint (`cm-github`) {#req-0005}

To allow composite actions in `codemender/cicd/.github/actions/*` to invoke the GitHub orchestrator cleanly from any working directory after installing the workspace packages:

1. `packages/repohost` MUST expose the `cm-github` console script entrypoint upon package installation.
2. Invoking `cm-github` MUST dispatch the GitHub pull request orchestration workflow without requiring callers to reference internal module file paths.

#### Scenario: Installing `packages/repohost` exposes `cm-github` on `PATH`
- **GIVEN** a composite action in `codemender/cicd/.github/actions/*` installs `packages/artifactstore`, `packages/codemender`, `packages/launcher`, and `packages/repohost[github]`
- **WHEN** the action's execution step runs
- **THEN** `cm-github` MUST be available as an executable command on `PATH`.

---

### REQ-0006: Split Pure-YAML Composite Actions, `env:` Hygiene & Backend Routing {#req-0006}

Split pure-YAML (`using: 'composite'`) actions MUST map onto [Launcher](../launcher/spec.md) backends without shell expression injection:
1. **Split Action Footprints:** `codemender/cicd/.github/actions/codemender/action.yml` (`CODEMENDER_BACKEND=cloudrun`) MUST install `artifactstore`, `codemender`, `launcher[cloudrun]`, and `repohost[github]` skipping Docker/GHCR/gVisor; `codemender/cicd/.github/actions/codemender-local/action.yml` (`CODEMENDER_BACKEND=local`) MUST install base `launcher` (no Cloud Run SDK extras), validate `runner_image` before WIF/gVisor setup, validate `gvisor_release` against `^[0-9]{8}(\.[0-9]+)?$`, verify `runsc` against `.sha512` digests before runtime registration, and pull the caller-supplied runner image (lowercasing `ghcr.io/*` repository paths).
2. **Zero Shell Interpolation & Input Defaults:** Bind all `run:`-step `${{ inputs.* }}` strictly via `env:` (never inside `run:`), normalize `CODEMENDER_BACKEND` (`cloudrun` / `cloud_run` default, or `local`), fail fast pre-dispatch when `diff_workers` is outside integer `1..16` (default `8`), when optional model inputs (`model`, `find_model`, `fix_model`, `verify_model`, or `CM_*MODEL` env vars) fail `^[A-Za-z][A-Za-z0-9._-]{0,127}\Z`, when optional `find_diff_timeout_seconds` is outside integer `1..86400` (default empty, using Layer 1 `1800`s and warning when `find_diff_timeout_seconds + 300` approaches or exceeds the default Layer 3 ceiling), or when optional `pr_comment_header` contains NUL bytes (default empty, sanitized and truncated at `2,000` characters strictly on the Zone 1 host without forwarding to sandbox containers), disable `fix` on case-insensitive `false`/`0`/`no` and enable on other/empty values (default `true`), warn and fall back to `4` on invalid/`< 1` `max_parallel_fixes`, default post-run `artifact_retention_days` to `3`, and fall back Cloud Run inputs (`cloud_run_region` `us-central1`, `cloud_run_job_name` `codemender-runner`, `gcs_transit_bucket` `codemender-reports-<project>`).

#### Scenario: Cloud Run composite action skips local Docker setup and isolates inputs in `env:`
- **WHEN** `codemender/cicd/.github/actions/codemender/action.yml` executes with caller-supplied inputs
- **THEN** it MUST bind every `run:`-step input strictly via `env:`, install `launcher[cloudrun]` without invoking Docker or gVisor, and fail fast if `diff_workers` falls outside `1..16`.

---

### REQ-0007: Workflow Permissions, Safe Checkout, Dual Concurrency & Fast `--preflight` Gate {#req-0007}

Both the monorepo's top-level `codemender-cicd-scan.yml` workflow and the copy-able consumer example `.github/workflows/codemender-cicd-scan.yml`, together with `cm-github --preflight`, MUST enforce Zone 1 workflow hygiene before WIF or container startup:
1. **Triggers, Permissions & Safe Checkout:** Trigger on `pull_request` (`opened`, `synchronize`, `reopened`) and `pull_request_review_comment` (`created`) (with the monorepo's top-level workflow also retaining `workflow_call`) under `actions: read`, `contents: read`, `id-token: write`, `packages: read`, `pull-requests: write`, `statuses: write`; check out `comment.commit_id || pull_request.head.sha` (`persist-credentials: false`, `fetch-depth: 0`); and run `git fetch --no-tags --depth=1 origin <base_sha>` in `--preflight` if `base_sha` is missing locally.
2. **Fork Gating, Concurrency, Timeouts & Zero-WIF Preflight:** Scan workflows MUST enforce the derived Layer 3 workflow job ceiling ([Timeouts REQ-0003](../timeouts/spec.md#req-0003), with task container ceilings governed by [Timeouts REQ-0002](../timeouts/spec.md#req-0002)), MUST skip cross-repo fork runs (`head.repo.full_name == repository`) pre-checkout/WIF, `--preflight` MUST block fork review-comment triggers fail-closed, and direct composite-action fork PR scans lacking `pull-requests: write` MUST upload report artifacts (`if: always()`) and exit `1` with a fork write-token diagnostic; concurrency (`codemender-<pr_or_ref>-<in_reply_to_id_or_comment_id_or_scan>`) MUST cancel superseded `pull_request` (and `workflow_call` when present) runs without cancelling per-thread `pull_request_review_comment` runs; and `cm-github --preflight` MUST emit `should_run` and `verify_reply_id` before WIF or Docker/gVisor setup.

#### Scenario: Fast `--preflight` rejects non-verify comment before WIF exchange
- **WHEN** `pull_request_review_comment` fires on an unrelated review comment or while a PR scan is running on another concurrency key
- **THEN** `cm-github --preflight` MUST emit `should_run=false` without invoking WIF or Docker and without cancelling the active PR scan.

---

### REQ-0008: `GitHubRepoHost` REST Realization, Fallback Ladder & Interactive Verify Locking {#req-0008}

Extending [RepoHost REQ-0003–REQ-0009](../repohost/spec.md#req-0003), `GitHubRepoHost` MUST enforce over GitHub REST (`X-GitHub-Api-Version: 2022-11-28`):
1. **Sticky Summary & Active-Comment Deduplication:** Upsert the bot-authored `<!-- codemender-summary -->` comment via Issues comments (`/repos/{owner}/{repo}/issues/{pr}/comments` and `PATCH /issues/comments/{id}`), and list existing bot-authored CodeMender review comments so rescans deduplicate against active current-diff bot comments rather than regenerating identical fixes.
2. **PR Suggestion Fallback Ladder & Truncation:** Post single-file, single-hunk, fence-safe candidate-diff edits outside `.github/`, file creations/deletions, renames, binary/non-UTF-8 files, and mismatched `HEAD` checkouts via `POST /repos/{owner}/{repo}/pulls/{pr}/comments` (`commit_id=head_sha`, `path`, `line`, `side`, optional `start_line`/`start_side`) as a ` ```suggestion ` block; downgrade non-committable patches to a line-anchored collapsible `<details>` patch comment when an in-diff line exists, falling back on HTTP `422` (or omitted line) to a `subject_type: "file"` `<details>` patch comment and on a second HTTP `422` to `{server_url}/{repo}/actions/runs/{run_id}#artifacts`; and cap bodies at `65,536` chars on fence-safe line boundaries.
3. **Verify Guards, Gate & `$GITHUB_OUTPUT`:** Restrict interactive `@codemender verify` (matched outside code fences/spans on bot `<!-- codemender-finding:<id> -->` threads) to non-fork `OWNER`/`MEMBER`/`COLLABORATOR` actors, cap concurrent PR verifications at `4` with a `45`-minute `in-progress` TTL for stale lock recovery, react with `eyes`, emit `verify_reply_id` from preflight so execution skips duplicate in-progress acknowledgments and posts the verdict reply to the review thread, post `POST /repos/{owner}/{repo}/statuses/{head_sha}` (`CodeMender / Security Gate`, `140`-char description cap), and delimit multiline `$GITHUB_OUTPUT` values with randomized `_EOF_<8-byte-hex>_` markers.

#### Scenario: Out-of-hunk patch downgrades cleanly along the REST fallback ladder
- **WHEN** `GitHubRepoHost.post_suggestion()` receives HTTP `422` on a line-anchored suggestion/patch comment or handles a multi-hunk / `.github/` patch
- **THEN** it MUST step cleanly through line-anchored `<details>` (when an in-diff line exists) to `subject_type: "file"` (`<= 65,536` chars) and, if rejected with HTTP `422` again, return the workflow `#artifacts` URL without failing the run.

---

### REQ-0009: `GitHubActionsArtifactStore`, In-Memory Zip Guard & Artifact Retention {#req-0009}

Extending [RepoHost REQ-0010](../repohost/spec.md#req-0010), `GitHubActionsArtifactStore` MUST query `GET /repos/{owner}/{repo}/actions/artifacts?name=codemender-report-pr-{pr_number}&per_page=30`, discard expired entries, inspect non-expired artifact archives (`/actions/artifacts/{id}/zip`) newest-first strictly in memory (`findings/*.sarif` prioritized before `report.sarif`) without extracting files or symlinks to disk, skip any entry whose uncompressed size exceeds `20 MiB` (`20,971,520` bytes), map HTTP auth and rate-limit failures to `ArtifactStoreAuthError` and `ArtifactStoreRateLimitError`, and consume run bundles (`report.sarif` SARIF 2.1.0 compatible with GitHub Code Scanning, `report.md`, optional best-effort `models.json`, `findings/*.sarif`, `fixes/*.diff`, `verified/*.sarif`) uploaded with configurable `artifact_retention_days` (default `3`). Both composite actions SHOULD expose best-effort `models_used` and `models_json` action outputs populated from Zone 1 validated model-usage records without ever failing a run when unavailable.

#### Scenario: In-memory SARIF lookup skips oversized archive entries safely
- **WHEN** `GitHubActionsArtifactStore.get_finding_sarif()` inspects `codemender-report-pr-42` containing an entry larger than `20 MiB` alongside a valid `findings/*.sarif` slice
- **THEN** it MUST skip the oversized entry without writing to disk and return the matching single-finding SARIF document from the newest non-expired artifact.
