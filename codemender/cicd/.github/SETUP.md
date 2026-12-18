# CodeMender GitHub Actions — Setup & Usage Guide

Scans each pull request with CodeMender (`cm-runner find-diff`) and generates
candidate patches (`cm-runner fix`), uploads SARIF and Markdown reports as
workflow artifacts, and posts a summary comment and inline review suggestions on
the pull request.

See the [GitHub Component Specification](../docs/openspec/specs/tech/components/github/spec.md)
and [RepoHost Component Specification](../docs/openspec/specs/tech/components/repohost/spec.md)
for architecture and security model specifications.

Follow the four steps below to set up CodeMender on GitHub Actions:

1. [**Step 1 — Verify Prerequisites**](#step-1--verify-prerequisites)
2. [**Step 2 — Provision Your Execution
   Environment**](#step-2--provision-your-execution-environment)
   ([Google Cloud Run Jobs](../docs/user-guides/cloud-run.md) or
   [Local Docker + gVisor](../docs/user-guides/local-gvisor.md))
3. [**Step 3 — Enable CodeMender on Your Repositories**](#step-3)
   (Organization-Wide Repository Rulesets or Per-Repository Caller Workflows)
4. [**Step 4 — Configure Automated Fixes & On-Demand
   Verification**](#step-4--configure-automated-fixes--on-demand-verification)

<a id="prerequisites"></a>

## Step 1 — Verify Prerequisites

Before provisioning infrastructure for GitHub Actions, confirm that you have:

- [**General CodeMender Prerequisites**](../README.md#prerequisites): Confirm
  your Google Cloud project, Vertex AI API access, Terraform (`>= 1.9`), and
  `gcloud` authentication are set up.
- **GitHub Repository or Organization Permissions:** Admin access to the target
  GitHub repository (or GitHub Organization) with GitHub Actions enabled so you
  can configure Actions secrets/variables and enable caller workflows or
  Organization Repository Rulesets.
- **GitHub Authentication for Automated Terraform Bootstrap *(Optional)*:** If
  you populate `github_repositories` in `terraform.tfvars` so Terraform
  automatically provisions GitHub Actions secrets, variables, and the
  `codemender-scan` label, authenticate to GitHub using one of the supported
  methods in
  [`../terraform/README.md#github-authentication`](../terraform/README.md#github-authentication):
  - An authenticated GitHub CLI session (`gh auth login`) or `GITHUB_TOKEN`
    environment variable, or
  - A Personal Access Token (`github_mgmt_token` with `repo` scope or
    fine-grained repository Secrets/Variables/Issues permissions).

## Step 2 — Provision Your Execution Environment

CodeMender executes candidate patch builds and verification inside an isolated
sandbox container. Choose **one** of the two execution environments below to
provision Workload Identity Federation, build or configure your runner container
image, and set up your GitHub Actions secrets and variables, then return to
[Step 3](#step-3):

| Google Cloud Run Jobs + GCS Cache (Recommended) | Local Docker + gVisor on the Runner VM |
| :--- | :--- |
| [**Open the Cloud Run Setup Guide (`../docs/user-guides/cloud-run.md`) →**](../docs/user-guides/cloud-run.md) | [**Open the Local Docker + gVisor Setup Guide (`../docs/user-guides/local-gvisor.md`) →**](../docs/user-guides/local-gvisor.md) |
| Dispatches isolated serverless Google Cloud Run Jobs (`execution_mode = "cloud_run"`) and stages source archives and reports in a GCS bucket (`gs://`). Default backend for `codemender/cicd/.github/actions/codemender`. | Runs the `cm-runner` container directly on the GitHub Actions runner VM under Docker with gVisor (`runsc`) kernel isolation (`execution_mode = "local"`, `codemender/cicd/.github/actions/codemender-local`). |

- **GitHub Actions Secrets & Variables:** When `github_repositories` is
  populated in `terraform.tfvars`, Terraform automatically creates the required
  repository secrets, variables, and the `codemender-scan` label. For manual
  setup or organization-level configurations (`github_scope_type = "org"` with
  `github_repositories = []`), configure the secrets and variables listed in
  [Bootstrapped GitHub Repository Resources (`../terraform/README.md`)](../terraform/README.md#bootstrapped-github-repository-resources-terraformmodulesgithubgithubtf)
  (and when using `codemender/cicd/.github/actions/codemender-local`, build and
  push [`../docker/runner.Dockerfile`](../docker/runner.Dockerfile) to your own
  registry—or copy
  [`workflows/codemender-cicd-build-image-upstream.yml`](workflows/codemender-cicd-build-image-upstream.yml)
  to `.github/workflows/` on your default branch to build from upstream
  `GoogleCloudPlatform/ai-security` via scheduled polling and publish to
  `ghcr.io/<owner>/<repo>/codemender-runner`, as documented in
  [`../docker/README.md#3-automated-container-build--publishing`](../docker/README.md#3-automated-container-build--publishing)—and
  set the `CODEMENDER_RUNNER_IMAGE` variable).
- **Standalone Infrastructure & Container Reference:** See
  [`../terraform/README.md`](../terraform/README.md) and
  [`../docker/README.md`](../docker/README.md).

<a id="step-3"></a>

## Step 3 — Enable CodeMender on Your Repositories

Once your execution environment, secrets, and variables are configured in Step
2, choose how to roll out CodeMender workflows to your repositories:

| Rollout Approach | Files in Target Repo | Supported Event Triggers | Action & Package Version Isolation |
| :--- | :--- | :--- | :--- |
| **Organization-Wide Rollout (Fork + Repository Rulesets)** | **0 files** | `pull_request` / `push` / `merge_group` (**PR scan `find-diff` + automatic inline `fix` suggestions**) | Isolated to `<your-org>/ai-security` after running `make -C codemender/cicd init-fork` (or pin `@<tag/sha>`) |
| **Per-Repository Caller Workflow (`workflow_call` or Composite Action `uses:`)** | 1 thin `.github/workflows/codemender.yml` file (`codemender/cicd/.github/actions/*` and `packages/` stay centralized) | `pull_request` (**scan + fix**) **and** `pull_request_review_comment` (**on-demand `@codemender verify`**) | Pin `@<tag/sha>` or reference `<your-org>/ai-security@main` |

### Organization-Wide Rollout (Fork + Repository Rulesets)

To enforce CodeMender pull request scanning (`find-diff`) and automatic fix
suggestions (`fix`) across multiple repositories in a GitHub Organization with
**zero workflow files** added to target repositories:

1. **Fork `GoogleCloudPlatform/ai-security` into your organization
   (`<your-org>/ai-security`) and update workflow action references:** Run
   the fork ownership helper in your fork clone so
   `.github/workflows/codemender-cicd-scan.yml` references the actions in
   `<your-org>/ai-security` instead of the upstream repository:
   ```bash
   cd codemender/cicd
   ./scripts/set-fork-owner.sh <your-org>/ai-security
   # or auto-detect <owner>/<repo> from `git remote get-url origin`:
   make init-fork
   ```
   Commit and push the updated `.github/workflows/codemender-cicd-scan.yml` file to
   your fork's default branch.
   - **Why this matters for change isolation:** If you leave
     `uses: GoogleCloudPlatform/ai-security/codemender/cicd/.github/actions/*@main` unedited, GitHub
     resolves `@main` against the upstream repository live on every workflow
     run—so upstream changes immediately affect your runs even if you have not
     synced your fork. Running `make init-fork` (or pinning `@<ref>` to a
     release tag/commit SHA) ensures your workflows only update when you
     explicitly sync your fork.
   - **Private / Internal forks:** If your fork is **Private** or **Internal**,
     navigate in your fork's GitHub settings to **Settings → Actions → General →
     Access** and select **Accessible from repositories in the organization** so
     other repositories in `<your-org>` can invoke your fork's workflows and
     composite actions.
   - **Local Docker + gVisor users:** `.github/workflows/codemender-cicd-scan.yml`
     defaults to Mode 1 (`codemender` on Google Cloud Run Jobs). To run Mode 2
     (`codemender-local` on the GitHub Actions runner VM with gVisor), uncomment
     the `codemender-local` step and comment out the `codemender` step in
     `.github/workflows/codemender-cicd-scan.yml` before committing.
2. **Configure Google Cloud credentials** at the organization or repository
   level as shown in
   [Step 2](#step-2--provision-your-execution-environment). *(Repositories in
   the organization that have not configured these credentials automatically
   emit a `::notice::` and exit `0` so their pull requests are not blocked.)*
3. **Enable the Organization Repository Ruleset:** In your GitHub Organization
   settings, navigate to **Settings → Rules → Rulesets → New branch ruleset**:
   - Target your desired repositories and default branch (`main` / `master`).
   - Enable **Require workflows to pass before merging** and select
     `.github/workflows/codemender-cicd-scan.yml` from `<your-org>/ai-security`.

> [!NOTE]
> **Organization Ruleset event scope vs. PR review comment triggers
> (`@codemender verify`):** GitHub Organization Repository Rulesets only trigger
> required workflows on branch/merge-gate events (`pull_request`, `push`,
> `merge_group`). Both **PR diff scanning (`find-diff`)** and **automatic inline
> fix suggestions (`fix`)** run during `pull_request` events and work with
> **zero workflow files** in target repositories. Because GitHub Organization
> Rulesets ignore `pull_request_review_comment` events, on-demand
> `@codemender verify` replies require adding a thin caller workflow in the
> target repository (see
> [Per-Repository Caller Workflow](#per-repository-caller-workflow)). Even when
> a workflow is added to the target repository,
> `codemender/cicd/.github/actions/*` and `packages/` remain centralized in
> `GoogleCloudPlatform/ai-security` (or your fork) and are never copied.

### Per-Repository Caller Workflow

Add a workflow to the target repository when:

- You are on a **personal GitHub account** (where Organization Rulesets are
  unavailable) or rolling out to a **single repository**, or
- Your repository needs **on-demand `@codemender verify` commands** triggered on
  `pull_request_review_comment` events.

Configure the secrets and variables from
[Step 2](#step-2--provision-your-execution-environment) in your repository, then
choose one of the three options below:

#### Copy the Consumer Scan Workflow *(Recommended)*

Copy [`workflows/codemender-cicd-scan.yml`](workflows/codemender-cicd-scan.yml)
directly into `.github/workflows/codemender.yml` (or
`.github/workflows/codemender-cicd-scan.yml`) in your repository and review its
`TODO` comments:

- Adjust `on.pull_request.branches` to match your default/release branches.
- Pin the `GoogleCloudPlatform/ai-security` action ref (`@main`) on the `uses:`
  line to a release tag or commit SHA if you want version isolation.
- Ensure the required variables and secrets (`CODEMENDER_GCP_PROJECT_ID`,
  `CODEMENDER_WORKLOAD_IDENTITY_PROVIDER`, `CODEMENDER_SERVICE_ACCOUNT`, plus
  any optional Cloud Run overrides or `CODEMENDER_RUNNER_IMAGE` if switching to
  Local Docker mode) are configured in your repository settings.

> [!NOTE]
> Only copy the consumer workflow templates (`workflows/codemender-cicd-scan.yml`
> and, for Local Docker mode,
> [`workflows/codemender-cicd-build-image-upstream.yml`](workflows/codemender-cicd-build-image-upstream.yml),
> which builds the runner image from upstream source and publishes the
> `ghcr.io/<owner>/<repo>/codemender-runner` image that the scan workflow uses
> by default). Do
> **not** copy `codemender/cicd/.github/actions/*` or `packages/`; the workflow
> references them remotely.

#### Call the Reusable Workflow (`workflow_call`)

Because GitHub Actions only permits `secrets: inherit` when calling a reusable
workflow inside the same GitHub organization or personal account, fork
`GoogleCloudPlatform/ai-security` into `<your-org-or-user>/ai-security` (and run
`make init-fork`), then create `.github/workflows/codemender.yml` in your
repository (or, to reference `GoogleCloudPlatform/ai-security` directly without a
fork, use
[Invoke the Composite Action Directly (`uses:`)](#invoke-the-composite-action-directly-uses)
below):

```yaml
name: CodeMender

on:
  pull_request:
    branches: [main, master]
  # Optional: uncomment to enable on-demand `@codemender verify` replies
  # pull_request_review_comment:
  #   types: [created]

permissions:
  actions: read
  contents: read
  id-token: write
  packages: read
  pull-requests: write
  statuses: write

jobs:
  codemender:
    uses: <your-org-or-user>/ai-security/.github/workflows/codemender-cicd-scan.yml@main
    secrets: inherit
```

#### Invoke the Composite Action Directly (`uses:`)

To run the composite action as a step inside your own workflow job (using
`codemender` for Cloud Run mode or `codemender-local` for Local Docker + gVisor
mode):

```yaml
name: CodeMender

on:
  pull_request:
    branches: [main, master]
  pull_request_review_comment:
    types: [created]

permissions:
  actions: read
  contents: read
  id-token: write
  packages: read
  pull-requests: write
  statuses: write

jobs:
  codemender:
    runs-on: ubuntu-latest
    timeout-minutes: 60
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.comment.commit_id || github.event.pull_request.head.sha }}
          fetch-depth: 0
          persist-credentials: false

      # Cloud Run mode (default):
      - uses: GoogleCloudPlatform/ai-security/codemender/cicd/.github/actions/codemender@main
        with:
          gcp_project_id: ${{ vars.CODEMENDER_GCP_PROJECT_ID }}
          gcp_workload_identity_provider: ${{ secrets.CODEMENDER_WORKLOAD_IDENTITY_PROVIDER }}
          gcp_service_account: ${{ secrets.CODEMENDER_SERVICE_ACCOUNT }}
          # Optional: defaults to repo variables or standard names when omitted
          # gcs_transit_bucket: ${{ vars.CODEMENDER_GCS_TRANSIT_BUCKET }}
          # cloud_run_job_name: ${{ vars.CODEMENDER_CLOUD_RUN_JOB_NAME }}
          # cloud_run_region: ${{ vars.CODEMENDER_GCP_REGION }}

      # Or Local Docker + gVisor mode:
      # - uses: GoogleCloudPlatform/ai-security/codemender/cicd/.github/actions/codemender-local@main
      #   with:
      #     gcp_project_id: ${{ vars.CODEMENDER_GCP_PROJECT_ID }}
      #     gcp_workload_identity_provider: ${{ secrets.CODEMENDER_WORKLOAD_IDENTITY_PROVIDER }}
      #     gcp_service_account: ${{ secrets.CODEMENDER_SERVICE_ACCOUNT }}
      #     # Required: image built from docker/runner.Dockerfile and pushed to your registry
      #     runner_image: ${{ vars.CODEMENDER_RUNNER_IMAGE }}
```

## Step 4 — Configure Automated Fixes & On-Demand Verification

After enabling workflows on your repositories, you can customize how CodeMender
scans and verifies candidate patches (`.codemender/config.yaml` and
`.codemender/command_policy.yaml`), trigger on-demand exploitability
verification on pull request review comments (`@codemender verify`), and tune
action inputs and permissions.

### Automatic Fixes (`fix: 'true'`)

- **Enabled by default:** After `find-diff` reports findings, the action runs
  `cm-runner fix` for each finding and updates the PR summary table's `Fix`
  column. Set `fix: 'false'` in the action `with:` block to run only the scan.
- **How fixes are posted on the PR** (see
  [ADR-0004](../docs/adr/ADR-0004.md)):
  - **One-click suggestions (`✅ Suggested`):** When all lines modified by a
    patch fall inside the PR diff's hunks (and do not touch `.github/`), the
    action posts an inline PR review with ```` ```suggestion ```` blocks that
    can be committed directly in GitHub.
  - **Patch comments (`📎 Patch`):** When a patch modifies lines outside the PR
    diff or touches `.github/`, the action posts a collapsible unified `diff`
    comment with `git apply` instructions.
- **`Fix` column status values:**

  | Status | Meaning |
  | :--- | :--- |
  | `⏳ Working` | `cm-runner fix` is currently running for this finding. |
  | `✅ Suggested` | Links to a PR review with one-click ```` ```suggestion ```` block(s). |
  | `📎 Patch` | Links to a review comment with a unified diff (or to the workflow run artifacts). |
  | `❌ No fix` | `cm-runner fix` exited with code `3` (could not produce or verify a patch). Does not fail the job. |
  | `⚠️ Failed` | The fix run failed or timed out. Does not fail the job; see the collapsible `::group::` in the job log. |

### Project-Scoped Repository Configuration (`.codemender/`)

`cm-runner init` writes a clean container baseline to `~/.codemender/config.yaml`
and delegates repository-level customization to `cm` (`0.23.0+`) via
`.codemender/config.yaml` and `.codemender/command_policy.yaml`:

- **`build.command`:** Shell command in `.codemender/config.yaml` used by
  `cm-runner fix` and `cm-runner verify` to compile and test candidate changes
  inside the sandbox.
- **Project settings & command policy:** Supported `.codemender/config.yaml`
  options, `.codemender/command_policy.yaml` rules, and override protections are
  handled natively by `cm` `0.23.0+` (see the
  [CodeMender project configuration docs](https://docs.cloud.google.com/gemini-enterprise-agent-platform/agents/codemender/set-up-environment#project-configuration)).
- **Legacy `.codemender.yaml` deprecation:** Legacy root `.codemender.yaml`,
  `codemender.yaml`, `.codemender.yml`, and `codemender.yml` files are ignored
  with a deprecation warning on `stderr` and are never merged into global
  configuration.

Example `.codemender/config.yaml`:

```yaml
build:
  command: "pytest -q"
scan:
  exclude_dirs:
    - "third_party"
```

### Telemetry

CodeMender Runner does not collect telemetry itself. The `cm` commands it runs
carry an anonymous identifier (`cm-runner`) indicating that the request came
from a CodeMender Runner CI/CD pipeline (see
[Telemetry](../README.md#telemetry)). To use your own `team_id` instead, or to
remove the identifier, set `CM_TEAM_ID` in the `env:` of the workflow or job
that runs the CodeMender action:

- your fork's `.github/workflows/codemender-cicd-scan.yml`, when you use Organization
  Rulesets or call it as a reusable workflow (GitHub does not pass a caller
  workflow's `env` to a reusable workflow); or
- your own `.github/workflows/codemender.yml` (or copied
  `codemender-cicd-scan.yml`), when it invokes the composite action directly.

This applies in both Cloud Run and Local Docker + gVisor modes:

```yaml
jobs:
  codemender:
    runs-on: ubuntu-latest
    env:
      # Set to your own team ID, or to "" to remove the identifier:
      CM_TEAM_ID: ""
```

> [!NOTE]
> Only declare `CM_TEAM_ID` in `env:` when you intend to replace or remove the
> identifier. Binding an unset GitHub Actions variable
> (`CM_TEAM_ID: ${{ vars.CM_TEAM_ID }}`) evaluates to `""`, which removes it.

### On-Demand Verification (`@codemender verify`)

- **Trigger (`pull_request_review_comment` only):** Reply `@codemender verify`
  inside any CodeMender fix review comment thread on a pull request. On-demand
  verification triggers exclusively on `pull_request_review_comment` events on
  PR review threads.
- **Authorization:** Only repository owners, organization members, and
  collaborators (`OWNER`, `MEMBER`, `COLLABORATOR`) can trigger verification.
  Comments from bots, external contributors, or cross-repository fork PRs are
  ignored.
- **Deduplication & concurrency:**
  - Each `@codemender verify` comment runs in its own GitHub Actions workflow run
    (up to `MAX_CONCURRENT_VERIFIES = 4` concurrent verifications per PR).
  - If verification is already `in-progress` for that finding, duplicate
    requests are skipped during pre-flight (`cm-github --preflight`) before WIF
    authentication, gVisor installation, or image pull.
  - If the finding was already verified (`VERIFIED`, `DISMISSED`, or `OPEN`),
    CodeMender replies with a link to the existing verification result without
    re-running the container.
- **Outcomes:** CodeMender reacts with 👀 (`eyes`), posts an in-progress reply,
  runs `cm-runner verify` inside the isolated sandbox, and updates the reply in
  place with:
  - `🚨 Verified (VERIFIED)` — confirmed exploitable true positive.
  - `✅ Dismissed (DISMISSED)` — refuted as not exploitable (with dismissal
    reason).
  - `ℹ️ Inconclusive (OPEN)` — could neither confirm nor refute.
  - `⚠️ Verification failed` — container failure or cancellation (retryable).

### Action Inputs

| Input | Action | Default | Description |
| :--- | :--- | :--- | :--- |
| `gcp_project_id` | Both | — (**required**) | Google Cloud project ID used by CodeMender for Vertex AI API calls. |
| `gcp_workload_identity_provider` | Both | — (**required**) | Full Workload Identity Provider resource name (`projects/<num>/locations/global/workloadIdentityPools/<pool>/providers/<provider>`). |
| `gcp_service_account` | Both | — (**required**) | Service account email impersonated via Workload Identity Federation. |
| `fix` | Both | `'true'` | Run `cm-runner fix` for each finding and post suggestions/patches on the PR (`'false'` to scan only). |
| `max_parallel_fixes` | Both | `'4'` | Maximum number of `cm-runner fix` jobs/containers to run concurrently. |
| `diff_workers` | Both | `'8'` | Number of concurrent workers for `cm-runner find-diff` (`1`..`16`). |
| `find_diff_timeout_seconds` | Both | `''` (`1800`) | Optional override in seconds for the Layer 1 `cm find --diff` timeout (`1`..`86400`; default `1800`s / 30m). Enclosing container timeout auto-scales by `+300s`; values above `3000`s require also raising Terraform `runner_timeout` (Cloud Run), workflow `timeout-minutes`, and GCP WIF token lifetime. |
| `log_level` | Both | `'info'` | `cm-runner` log level (`debug`, `info`, `warning`, `error`). |
| `artifact_retention_days` | Both | `'3'` | Days to retain the uploaded `codemender-report-pr-<N>` artifact (`report.sarif`, `report.md`, `findings/*.sarif`, `fixes/*.diff`, `verified/*.sarif`). |
| `pr_comment_header` | Both | `''` | Optional Markdown header text inserted into the sticky PR summary comment immediately before vulnerability findings (sanitized against raw HTML, images, code fences, and mentions; truncated at `2000` characters; stays host-side). |
| `gcs_transit_bucket` | `codemender` | `''` | GCS bucket used for transit storage and report staging in Cloud Run mode (defaults to `vars.CODEMENDER_GCS_TRANSIT_BUCKET` or `codemender-reports-<project>`). |
| `cloud_run_job_name` | `codemender` | `''` | Cloud Run Job name to execute in Cloud Run mode (defaults to `vars.CODEMENDER_CLOUD_RUN_JOB_NAME` or `'codemender-runner'`). |
| `cloud_run_region` | `codemender` | `''` | GCP region for the Cloud Run Job (defaults to `vars.CODEMENDER_GCP_REGION` or `'us-central1'`). |
| `runner_image` | `codemender-local` | — (**required**) | Container image for Local Docker mode. Build from [`../docker/runner.Dockerfile`](../docker/runner.Dockerfile) and push to your own registry first (see [`../docker/README.md`](../docker/README.md)); omitting this input fails fast with build and push instructions. |
| `registry_token` | `codemender-local` | *(workflow token)* | Optional token used only to pull `runner_image` from your own GHCR namespace when the workflow token cannot read the package. For non-GHCR private registries, authenticate Docker before invoking the action. |
| `container_runtime` | `codemender-local` | `'runsc'` | `'runsc'` installs gVisor (`runsc`) required by `cm`'s inner sandbox; `'runc'` opts out to plain Docker. |
| `gvisor_release` | `codemender-local` | `'20260921.0'` | Pinned gVisor release (`yyyymmdd` or `yyyymmdd.N`) installed when `container_runtime` is `'runsc'`. |

### Permissions & Fork Pull Request Security

<details>
<summary><strong>Required Workflow Permissions</strong></summary>

| Permission | Purpose |
| :--- | :--- |
| `actions: read` | Download prior PR scan artifacts (`findings/*.sarif`) during on-demand verification. |
| `contents: read` | Check out the repository (`fetch-depth: 0` so the PR base commit is present for `find-diff`). |
| `id-token: write` | Request a GitHub OIDC token for Google Cloud Workload Identity Federation. |
| `packages: read` | Pull your custom `cm-runner` image from GHCR with the workflow token (only needed if using `codemender-local` with a private GHCR image). |
| `pull-requests: write` | Post and update the CodeMender summary comment, inline review suggestions, and verification replies. |
| `statuses: write` | Set the commit status for the CodeMender Security Gate. |

</details>

<details>
<summary>
<strong>Fork Pull Requests (Private and Internal Repositories)</strong>
</summary>

By default, GitHub grants fork pull request workflows a read-only token and no
secrets. For **private or internal** repositories where forks come from trusted
organization members, an administrator can enable fork PR scans under **Settings
→ Actions → General → Fork pull request workflows in private repositories**:

- Enable **Run workflows from fork pull requests**
- Enable **Send write tokens to workflows from pull requests**
- Enable **Send secrets and variables to workflows from pull requests**
- *(Optional)* Enable **Require approval for fork pull request workflows**

*(For public repositories, do not enable write tokens or secrets for untrusted
forks, and never use `pull_request_target` with a checkout of untrusted fork
code.)*

</details>

