<!--
sdd_spec_id: docs/openspec/specs/tech/components/gitlab/spec.md
sdd_level: COMPONENT
sdd_implements:
  - docs/openspec/specs/tech/systems/codemender-runner/spec.md
  - docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md
sdd_extends: docs/openspec/specs/tech/components/repohost/spec.md
-->

# Design: GitLab CI Scanning, Remediation & Verification on Cloud Run

## Context

`cm-gitlab` (`packages/repohost/src/repohost/gitlab/`, packaged in `docker/gitlab.Dockerfile` and invoked by `templates/codemender.yml`) is the GitLab composition root from the [CodeMender Runner System Design](../../systems/codemender-runner/design.md). Governed by the [GitLab Component Specification](spec.md), [RepoHost Component Specification](../repohost/spec.md), and [Launcher Component Specification](../launcher/spec.md), this design records only the GitLab-specific decisions driven by two platform constraints:

1. GitLab's `script:` runs inside the job container without a Docker daemon, so an on-runner sandbox requires a privileged runner.
1. GitLab Runner injects `CI_JOB_TOKEN`, CI/CD variables, and `id_tokens:` into the job environment and embeds `CI_JOB_TOKEN` in `.git/config`.

**Non-Goals:** On-runner `cm` execution ([Decision 1](#decision-1)); default-branch or scheduled scans (GitLab marks findings absent from the latest default-branch scan as resolved); merge train pipelines; and fork MRs (their ID tokens come from untrusted projects outside the WIF pool).

### Reused vs. New Components

- **Reused Unchanged:**
  - `packages/codemender` (`cm-runner`, SARIF splitting/fingerprinting) and `docker/runner.Dockerfile` (`cm-worker` Cloud Run Job container).
  - `GcsArtifactCache`, `CloudRunLauncher`, `ensure_repo_snapshot()`, and `Launcher.find()`/`fix()`/`verify()` in `packages/launcher` ([Launcher Component Design](../launcher/design.md), [CodeMender Runner System Design](../../systems/codemender-runner/design.md)).
  - `terraform/modules/gcp` provisioning the shared Cloud Run Job, runtime service account, and GCS transit bucket ([Terraform](../terraform/design.md)).
- **Brand New:**
  - `packages/repohost/src/repohost/gitlab/`: `cm-gitlab` CLI entrypoint, `GitLabRepoHost` REST adapter (MR notes and `suggestion:-N+0` diff discussions, bot authorship verification, `/` and `@` neutralization), in-process WIF `external_account` ADC builder, and merged-results checkout helper.
  - `docker/gitlab.Dockerfile` (slim Python + `git` job image, no `cm`) and `templates/codemender.yml` (`codemender-scan` and manual `codemender-verify` jobs).

## Decisions

### Decision 1: Cloud Run Jobs as the Only Execution Backend {#decision-1}

- **Implements:** [REQ-0001](spec.md#req-0001), [REQ-0002](spec.md#req-0002), [REQ-0004](spec.md#req-0004).
- **Choice:** `cm-gitlab` always dispatches `cm` to Cloud Run Jobs.
- **Alternatives Considered:**
  - *On-runner gVisor (`local` backend):* Requires a privileged runner, custom per-task network namespaces/NAT, and host egress filtering.
  - *Runner-level gVisor (`runtime = "runsc"` / GKE Sandbox):* Isolates the host from the job, not the job's GitLab/OIDC tokens from `cm`'s post-fix build running outside `cm`'s inner sandbox.

### Decision 2: Slim Job Image {#decision-2}

- **Implements:** [REQ-0008](spec.md#req-0008).
- **Choice:** `docker/gitlab.Dockerfile` is a digest-pinned slim Python image containing only `git` and `artifactstore`, `codemender`, `launcher[cloudrun]`, and `repohost[gitlab]` in an isolated virtualenv (no `cm`), avoiding pulling the multi-gigabyte runner image on every MR pipeline. `templates/codemender.yml` exports `report.sarif`, `report.md`, `findings/`, and `fixes/` from `codemender-scan` and `verified/` from `codemender-verify` (`access: developer`, `when: always`, `expire_in: 7 days`).

### Decision 3: Merged-Results Checkout & Git-Bundle/Override Hygiene {#decision-3}

- **Implements:** [REQ-0003](spec.md#req-0003), [REQ-0006](spec.md#req-0006), aligned with [Launcher](../launcher/design.md) & [CodeMender Runner System Design](../../systems/codemender-runner/design.md) Decision 2.
- **Choice:** `templates/codemender.yml` defaults `git_depth` to `"0"` so GitLab Runner clones full history natively (handling `CI_JOB_TOKEN`, proxy, and `CI_SERVER_TLS_CA_FILE`); `cm-gitlab find` verifies local `head`, `base`, and merge-base availability, detaches `HEAD` at `CI_MERGE_REQUEST_SOURCE_BRANCH_SHA` with hooks disabled and unsafe Git config keys overridden when GitLab Runner checked out a merged-results commit, delegates `shared/repo.bundle` packaging and repository hygiene to `Launcher.ensure_repo_snapshot()`, and dispatches Cloud Run tasks with `--cache-uri`, `--task-id`, a task-bounded timeout, and zero ambient host environment variables (forwarding only an explicitly configured, validated per-task `CM_MODEL` when set).
- **Alternatives Considered:**
  - *Default `git_depth: "1"` with in-Python `git fetch`:* Re-implements GitLab Runner's clone auth, proxy, and custom CA transport inside Python and expands the `CI_JOB_TOKEN` attack surface, whereas `GIT_DEPTH: "0"` clones needed history before the job starts.

### Decision 4: Reporter Bot Token & Configurable Exit-Code Merge Gating {#decision-4}

- **Implements:** [REQ-0001](spec.md#req-0001), [REQ-0007](spec.md#req-0007), [REQ-0008](spec.md#req-0008) ([ADR-0004](../../../../../adr/ADR-0004.md), [RepoHost REQ-0005](../repohost/spec.md#req-0005)).
- **Choice:** `cm-gitlab` reads/posts MR notes with an optional non-Protected, Masked-and-hidden `api`-scoped Reporter token (`CODEMENDER_GITLAB_TOKEN`; `find` still scans and stages SARIF when unset, while `verify` exits `1`), verifies note authorship, and neutralizes `/` quick actions and `@` mentions. Instead of setting commit statuses, `cm-gitlab find` gates merges via `CODEMENDER_FAIL_ON_FINDINGS` (default `'true'`), exiting `1` when un-dismissed findings remain or `0` when `'false'`.
- **Rationale:** `CI_JOB_TOKEN` cannot read user/collaborator endpoints or write MR notes, Protected variables do not reach feature-branch MR pipelines, and Reporter limits any leak to reading and commenting (commit-status writes return `403 Forbidden`). Exiting `1` after staging artifacts (`when: always`) and posting suggestions gates merges across GitLab Free, Premium, and Ultimate via `"Pipelines must succeed"` without extra CI jobs, while carrying forward prior `<head_sha>` dismissals lets a retried scan pass once findings are refuted and `'false'` exits `0` for GitLab Ultimate SARIF ingestion.
- **Alternatives Considered:**
  - *Always exit `0` and rely solely on GitLab MR approval policies:* Leaves GitLab Free and Premium repositories without merge gating because `reports: sarif:` ingestion and security approval policies require GitLab Ultimate.
  - *Separate downstream `codemender-gate` CI job:* Adds extra runner queue wait, container pull, and WIF token exchange overhead on every MR pipeline.

### Decision 5: In-Process WIF Impersonation of Shared Coordinator Service Account {#decision-5}

- **Implements:** [REQ-0005](spec.md#req-0005).
- **Choice:** `cm-gitlab` writes `GCP_OIDC_TOKEN` and an `external_account` ADC file (`0600`, outside `$CI_PROJECT_DIR`) impersonating the shared coordinator `GCP_SERVICE_ACCOUNT` ([Terraform (GitLab) Decision 2](../terraform-gitlab/design.md#decision-2), [Terraform REQ-0004](../terraform/spec.md#req-0004)), since Cloud Run does not support federated principals directly.

### Decision 6: Deterministic MR + Commit Scan Prefix {#decision-6}

- **Implements:** [REQ-0008](spec.md#req-0008), [REQ-0009](spec.md#req-0009).
- **Choice:** Scans call the shared `build_gcs_cache_uri` helper to write under `gs://<bucket>/gitlab/<CI_PROJECT_ID>/prs/<mr_iid>/<head_sha>/`, using GitLab's numeric `CI_PROJECT_ID` and `CI_MERGE_REQUEST_IID`.
- **Rationale:** Using `CI_PROJECT_ID` keeps the project identifier a single safe path segment across nested GitLab subgroups and project renames, while reusing the shared cache URI helper without a GitLab-specific builder. Scoping by merge request keeps two merge requests on the same commit with different target branches from overwriting each other. A deterministic prefix lets retries reuse the cached repository bundle and lets manual `codemender-verify` jobs read prior scan outputs directly (or re-bundle from a full clone if the transit cache expired).
- **Alternatives Considered:**
  - *Per-job subfolder with a pointer file:* Adds extra cache handles, extra objects, and pointer-write failure paths, and prevents retries from reusing the cached bundle.
  - *Commit-only `<CI_PROJECT_ID>/<head_sha>` prefix:* Lets two merge requests sharing a head commit against different target branches overwrite each other's scan state.
  - *Nested `CI_PROJECT_PATH` prefix:* Requires maintaining a separate GitLab URI builder instead of reusing `build_gcs_cache_uri`.

### Decision 7: MR Diff SHA-Tuple Positioning, Single-Hunk `suggestion:-N+0` & Thread-Driven `verify` {#decision-7}

- **Implements:** [REQ-0008](spec.md#req-0008), [REQ-0009](spec.md#req-0009) ([ADR-0004](../../../../../adr/ADR-0004.md)).
- **Choice:** `GitLabRepoHost` anchors MR diff discussions with the SHA tuple (`base_sha`, `start_sha`, `head_sha`) from the MR's live `diff_refs`, sending `new_line` on added lines, both `old_line` and `new_line` on unchanged context lines (GitLab rejects either alone), and GitLab's raw `old_path`/`new_path` so renamed files anchor. It fetches the MR `/diffs` once per scanned head, only after confirming `diff_refs.head_sha` matches that head. Tier 1 posts ` ```suggestion:-N+0 ` on the last replaced line; GitLab's 100-line cap, ineligible edits, or oversized bodies downgrade to an anchored patch discussion. A `400`/`422` rejection, a moved MR head, or a line outside the diff falls back to a top-level `POST /discussions` (not `/notes`, so overlap and `verify` replies thread), while `401`/`403`/`429`/`5xx` fail closed.
- **Alternatives Considered:**
  - *One suggestion per hunk, deleted on partial failure:* GitLab has no atomic multi-note write, so reviewers can see or apply half a fix, and ADR-0004 limits Tier 1 to single-hunk edits.
  - *Pinning to the scanned commit's older MR diff version (`/versions`) when someone pushes mid-scan:* Needs extra API calls and version matching for a rare case, and the push already starts a new pipeline that scans the new commit.
- **Manual Thread-Driven `verify`:** Because GitLab CI has no MR-comment pipeline trigger without an external webhook receiver, `templates/codemender.yml` pairs `@codemender verify` replies on MR finding threads with a standalone `when: manual` job (`codemender-verify`, `needs: []`). Detaching `needs: []` keeps Play/Retry clickable in the MR pipeline even when `codemender-scan` exits `1` on findings, without running verification automatically on every push.

## Open Questions

1. **Per-project Cloud Run isolation ([Terraform REQ-0004](../terraform/spec.md#req-0004)):** Onboarded GitLab projects currently share one Cloud Run Job, runtime SA, and transit bucket, so a post-fix build running outside the Zone 3 inner sandbox could access another project's transit objects until Terraform provisions a per-project Cloud Run Job/runtime SA or bucket prefix IAM condition.
