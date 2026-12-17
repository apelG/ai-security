# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0001
# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0005
# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0006
# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0008
"""GitLab CI startup validation and Google Cloud WIF setup.

This module runs in two stages before any Cloud Run job starts:
1. Validate all required and optional GitLab CI settings in one pass.
2. Stage short-lived `0600` Google Cloud credential files outside the repo.
"""

from __future__ import annotations

import contextlib
import dataclasses
import json
import logging
import os
import re
import tempfile
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Self

from launcher import validators
from launcher.base import ModelConfig
from launcher.cache.errors import InvalidCacheKeyError
from launcher.cache.gcs import parse_gcs_uri

from repohost import formatting
from repohost.models import RepoHostError

logger = logging.getLogger(__name__)

# --- Defaults and validation patterns ---
DEFAULT_LOG_LEVEL = "info"
DEFAULT_FAIL_ON_FINDINGS = True
DEFAULT_FIX_ENABLED = True
DEFAULT_MAX_WORKERS = 4
# Empty string means "scan merge-request @codemender verify replies" by default.
DEFAULT_VERIFY_FINDING = ""
ALLOWED_LOG_LEVELS = frozenset(
    {"debug", "info", "warning", "error", "critical"}
)

# Env vars set while WIF credentials are active and restored afterward.
_WIF_MANAGED_ENV_VARS = (
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GOOGLE_CLOUD_PROJECT",
    "CLOUDSDK_CORE_PROJECT",
    "TMPDIR",
)
_TRUE_VALUES = frozenset({"true", "1", "yes"})
_FALSE_VALUES = frozenset({"false", "0", "no"})

# GCP project IDs: 6-30 lowercase letters, digits, or hyphens (starts a-z).
_GCP_PROJECT_ID_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]\Z")
# Full WIF provider resource path using numeric project number (not ID).
_GCP_WIF_PROVIDER_RE = re.compile(
    r"^projects/[1-9][0-9]*/locations/global/workloadIdentityPools/"
    r"[a-z0-9][a-z0-9_-]{0,61}[a-z0-9]/providers/"
    r"[a-z0-9][a-z0-9_-]{0,61}[a-z0-9]\Z"
)
_GCP_SERVICE_ACCOUNT_RE = re.compile(
    r"^[a-z][a-z0-9-]{1,28}[a-z0-9]@"
    r"[a-z][a-z0-9-]{4,28}[a-z0-9]\.iam\.gserviceaccount\.com\Z"
)
# Cloud Run job names: lowercase RFC-1123 label starting with a letter.
_CLOUD_RUN_JOB_RE = re.compile(r"^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_GCP_REGION_RE = re.compile(r"^[a-z]+(?:-[a-z]+)+[0-9]+\Z")
_INT_RE = re.compile(r"^[+-]?[0-9]+\Z")


class GitLabConfigError(RepoHostError):
  """Raised when `cm-gitlab` configuration, CLI flags, or WIF setup fails."""


# --- CI variable validation helpers ---
def _check_pattern(
    raw: str | None, name: str, pattern: re.Pattern[str], expected: str,
    errors: list[str],
) -> str:
  """Checks that `raw` is non-empty and matches `pattern`."""
  if raw is None or validators.non_empty_str_error(raw) is not None:
    errors.append(f"{name} is required; set it to {expected}")
    return ""
  candidate = raw.strip()
  if not pattern.match(candidate):
    errors.append(f"{name} must be {expected}")
    return ""
  return candidate


def _validate_transit_bucket(raw: str | None, errors: list[str]) -> str:
  """Checks that `CODEMENDER_GCS_TRANSIT_BUCKET` is a bare bucket name."""
  name = "CODEMENDER_GCS_TRANSIT_BUCKET"
  if raw is None or validators.non_empty_str_error(raw) is not None:
    errors.append(
        f"{name} is required; set it to the bare GCS bucket name used to "
        "stage Cloud Run scan files (such as 'my-transit-bucket')"
    )
    return ""
  candidate = raw.strip()
  # Reject `gs://...` URIs or `bucket/prefix` paths; callers pass bare names.
  if "/" in candidate or any(ch.isspace() for ch in candidate):
    errors.append(
        f"{name} must be a bare GCS bucket name without 'gs://' or '/' "
        "prefixes (such as 'my-transit-bucket')"
    )
    return ""
  try:
    bucket, prefix = parse_gcs_uri(f"gs://{candidate}")
  except InvalidCacheKeyError:
    errors.append(
        f"{name} must be a valid bare GCS bucket name (such as "
        "'my-transit-bucket')"
    )
    return ""
  if bucket != candidate or prefix:
    errors.append(
        f"{name} must be a bare GCS bucket name without a path prefix (such "
        "as 'my-transit-bucket')"
    )
    return ""
  return bucket


def _validate_gcp_region(raw: str | None, errors: list[str]) -> str:
  """Checks `CODEMENDER_GCP_REGION`, explicitly rejecting `'global'`."""
  name = "CODEMENDER_GCP_REGION"
  if raw is None or validators.non_empty_str_error(raw) is not None:
    errors.append(
        f"{name} is required; set it to the Cloud Run region (such as "
        "'us-central1')"
    )
    return ""
  candidate = raw.strip()
  if candidate.lower() == "global":
    errors.append(
        f"{name} cannot be 'global'; set it to the Cloud Run region (such as "
        "'us-central1')"
    )
    return ""
  if not _GCP_REGION_RE.match(candidate):
    errors.append(f"{name} must be a GCP region name (such as 'us-central1')")
    return ""
  return candidate


def _validate_secret_token(
    raw: str, name: str, required: bool, errors: list[str]
) -> str:
  """Validates a secret token without ever echoing its value."""
  if not raw:
    if required:
      if name == "GCP_OIDC_TOKEN":
        errors.append(
            "GCP_OIDC_TOKEN is missing; configure 'id_tokens: GCP_OIDC_TOKEN' "
            "in your GitLab CI job YAML so GitLab mints an OIDC token for "
            "Google Cloud sign-in"
        )
      else:
        errors.append(f"{name} is required")
    return ""
  if "\x00" in raw or any(ch.isspace() for ch in raw):
    errors.append(f"{name} must not contain whitespace or NUL bytes")
    return ""
  return raw


def validate_verify_finding(
    raw: str, *, field_name: str = "CODEMENDER_VERIFY_FINDING"
) -> str:
  """Validates `'all'` or comma-separated `SAFE_FINDING_ID_RE` selectors."""
  if validators.non_empty_str_error(raw) is not None:
    raise GitLabConfigError(
        f"{field_name} must be 'all' or comma-separated finding IDs (such as "
        "'finding-001')"
    )
  stripped = raw.strip()
  if stripped == "all":
    return "all"
  tokens = [part.strip() for part in stripped.split(",")]
  if any(not tok for tok in tokens) or "all" in tokens:
    raise GitLabConfigError(
        f"{field_name} must be either 'all' or comma-separated finding IDs "
        "(such as 'finding-001'), with no empty entries"
    )
  if any(not formatting.SAFE_FINDING_ID_RE.match(tok) for tok in tokens):
    raise GitLabConfigError(
        f"{field_name} contains an invalid finding ID (expected 'all' or IDs "
        "such as 'finding-001')"
    )
  return ",".join(tokens)


def _parse_bool_var(
    env: Mapping[str, str], name: str, default: bool, errors: list[str]
) -> bool:
  """Parses a boolean CI variable (`true`/`1`/`yes` or `false`/`0`/`no`)."""
  raw = env.get(name, "true" if default else "false")
  norm = raw.strip().lower() if "\x00" not in raw else ""
  if norm in _TRUE_VALUES:
    return True
  if norm in _FALSE_VALUES:
    return False
  errors.append(f"{name} must be true/1/yes or false/0/no")
  return default


def _parse_optional_vars(
    env: Mapping[str, str], errors: list[str]
) -> tuple[str, bool, bool, int, str]:
  """Parses optional `CODEMENDER_*` settings, filling in defaults when unset."""
  raw_level = env.get("CODEMENDER_LOG_LEVEL", DEFAULT_LOG_LEVEL)
  level_ok = (
      validators.non_empty_str_error(raw_level) is None
      and raw_level.strip().lower() in ALLOWED_LOG_LEVELS
  )
  log_level = raw_level.strip().lower() if level_ok else DEFAULT_LOG_LEVEL
  if not level_ok:
    errors.append(
        "CODEMENDER_LOG_LEVEL must be one of: debug, info, warning, error, "
        "critical"
    )

  fail_on_findings = _parse_bool_var(
      env, "CODEMENDER_FAIL_ON_FINDINGS", DEFAULT_FAIL_ON_FINDINGS, errors
  )
  fix_enabled = _parse_bool_var(
      env, "CODEMENDER_FIX_ENABLED", DEFAULT_FIX_ENABLED, errors
  )

  raw_workers = env.get("CODEMENDER_MAX_WORKERS", str(DEFAULT_MAX_WORKERS))
  w_str = raw_workers.strip() if "\x00" not in raw_workers else ""
  w_ok = bool(_INT_RE.match(w_str)) and int(w_str, 10) >= 1
  max_workers = int(w_str, 10) if w_ok else DEFAULT_MAX_WORKERS
  if not w_ok:
    errors.append("CODEMENDER_MAX_WORKERS must be an integer >= 1")

  raw_finding = env.get("CODEMENDER_VERIFY_FINDING", DEFAULT_VERIFY_FINDING)
  if "\x00" in raw_finding:
    errors.append("CODEMENDER_VERIFY_FINDING must not contain NUL bytes")
    finding = DEFAULT_VERIFY_FINDING
  elif not raw_finding.strip():
    finding = ""
  else:
    try:
      finding = validate_verify_finding(raw_finding)
    except GitLabConfigError as exc:
      errors.append(str(exc))
      finding = DEFAULT_VERIFY_FINDING
  return log_level, fail_on_findings, fix_enabled, max_workers, finding


@dataclasses.dataclass(frozen=True)
class GitLabRunnerConfig:
  """Validated environment configuration for `cm-gitlab`."""

  gcp_project_id: str
  gcp_wif_provider: str
  gcp_service_account: str
  gcs_transit_bucket: str
  cloud_run_job_name: str
  gcp_region: str
  # `repr=False` keeps tokens out of logs if this dataclass is ever printed.
  gcp_oidc_token: str = dataclasses.field(repr=False)
  gitlab_token: str = dataclasses.field(default="", repr=False)
  log_level: str = DEFAULT_LOG_LEVEL
  fail_on_findings: bool = DEFAULT_FAIL_ON_FINDINGS
  fix_enabled: bool = DEFAULT_FIX_ENABLED
  max_workers: int = DEFAULT_MAX_WORKERS
  verify_finding: str = DEFAULT_VERIFY_FINDING
  models: ModelConfig = dataclasses.field(default_factory=ModelConfig)

  @classmethod
  def from_env(cls, env: Mapping[str, str] | None = None) -> Self:
    """Loads and validates `GitLabRunnerConfig` in a single read-only pass."""
    source = os.environ if env is None else env
    # Gather every config problem into `errors` so CI reports them all at once.
    errors: list[str] = []
    # GitLab CI runs only on Cloud Run; local backend and sandbox flags fail.
    if source.get("CODEMENDER_BACKEND", "") != "":
      errors.append(
          "CODEMENDER_BACKEND is not supported in GitLab CI (scans always run "
          "on Cloud Run Jobs; unset CODEMENDER_BACKEND)"
      )
    for key in sorted(source):
      if key.startswith("CODEMENDER_SANDBOX_"):
        errors.append(
            f"{key} cannot be set in GitLab CI (sandbox settings are fixed on "
            "the Cloud Run Job)"
        )
    gcp_project, wif_provider, service_account, bucket, job_name, region = (
        cls._parse_required_vars(source, errors)
    )
    oidc_token = _validate_secret_token(
        source.get("GCP_OIDC_TOKEN", ""), "GCP_OIDC_TOKEN", True, errors
    )
    gitlab_token = _validate_secret_token(
        source.get("CODEMENDER_GITLAB_TOKEN", ""),
        "CODEMENDER_GITLAB_TOKEN",
        False,
        errors,
    )
    log_level, fail_on_findings, fix_enabled, max_workers, verify_finding = (
        _parse_optional_vars(source, errors)
    )
    try:
      models = ModelConfig.from_env(source)
    except ValueError as exc:
      errors.append(str(exc))
      models = ModelConfig()
    if errors:
      msg = errors[0] if len(errors) == 1 else "\n  - " + "\n  - ".join(errors)
      raise GitLabConfigError(msg)
    return cls(
        gcp_project_id=gcp_project,
        gcp_wif_provider=wif_provider,
        gcp_service_account=service_account,
        gcs_transit_bucket=bucket,
        cloud_run_job_name=job_name,
        gcp_region=region,
        gcp_oidc_token=oidc_token,
        gitlab_token=gitlab_token,
        log_level=log_level,
        fail_on_findings=fail_on_findings,
        fix_enabled=fix_enabled,
        max_workers=max_workers,
        verify_finding=verify_finding,
        models=models,
    )

  @staticmethod
  def _parse_required_vars(
      env: Mapping[str, str], errors: list[str]
  ) -> tuple[str, str, str, str, str, str]:
    """Validates all required Cloud Run and WIF variables."""
    project = _check_pattern(
        env.get("GCP_PROJECT_ID"),
        "GCP_PROJECT_ID",
        _GCP_PROJECT_ID_RE,
        "a GCP project ID such as 'my-gcp-project' (not a project number)",
        errors,
    )
    provider = _check_pattern(
        env.get("GCP_WIF_PROVIDER"),
        "GCP_WIF_PROVIDER",
        _GCP_WIF_PROVIDER_RE,
        (
            "'projects/<project-number>/locations/global/"
            "workloadIdentityPools/<pool>/providers/<provider>' "
            "(numeric project number, without 'https://iam.googleapis.com/')"
        ),
        errors,
    )
    sa_email = _check_pattern(
        env.get("GCP_SERVICE_ACCOUNT"),
        "GCP_SERVICE_ACCOUNT",
        _GCP_SERVICE_ACCOUNT_RE,
        (
            "a service account email ending in '.iam.gserviceaccount.com' "
            "(such as 'cm-caller@my-gcp-project.iam.gserviceaccount.com')"
        ),
        errors,
    )
    bucket_raw = env.get("CODEMENDER_GCS_TRANSIT_BUCKET")
    bucket = _validate_transit_bucket(bucket_raw, errors)
    job_key = "CODEMENDER_CLOUD_RUN_JOB_NAME"
    job = _check_pattern(
        env.get(job_key),
        job_key,
        _CLOUD_RUN_JOB_RE,
        (
            "a bare Cloud Run Job name such as 'codemender-runner' (not a "
            "'projects/.../jobs/...' path)"
        ),
        errors,
    )
    region = _validate_gcp_region(env.get("CODEMENDER_GCP_REGION"), errors)
    return project, provider, sa_email, bucket, job, region


# --- Workspace resolution and WIF credential files ---
def resolve_workspace_dir(
    workspace_dir: Path | None, env: Mapping[str, str] | None
) -> Path:
  """Returns the resolved repo checkout path (`CI_PROJECT_DIR` or `cwd`)."""
  if workspace_dir is not None:
    return workspace_dir.resolve()
  raw = (os.environ if env is None else env).get("CI_PROJECT_DIR", "").strip()
  if not raw:
    return Path.cwd().resolve()
  if "\x00" in raw:
    raise GitLabConfigError("CI_PROJECT_DIR must not contain NUL bytes.")
  return Path(raw).resolve()


def _select_temp_parent(
    workspace_resolved: Path, env: Mapping[str, str] | None
) -> Path:
  """Finds a writable temp folder that resolves outside the repo checkout."""
  source = os.environ if env is None else env
  env_candidates = [source.get(key, "") for key in ("TMPDIR", "TEMP", "TMP")]
  # Avoid `tempfile.gettempdir()`: an MR can point TMPDIR inside the repo, and
  # `gettempdir()` would probe and cache that unsafe path before we check it.
  cached_tmp = tempfile.tempdir if isinstance(tempfile.tempdir, str) else ""
  for raw in (*env_candidates, cached_tmp, "/tmp", "/var/tmp"):
    if not raw or "\x00" in raw:
      continue
    try:
      resolved = Path(raw).resolve()
      is_dir = resolved.is_dir()
    except (OSError, RuntimeError):
      continue
    if (
        is_dir
        and not resolved.is_relative_to(workspace_resolved)
        and os.access(resolved, os.W_OK | os.X_OK)
    ):
      return resolved
  raise GitLabConfigError(
      "No writable temp directory found outside CI_PROJECT_DIR (WIF "
      "credentials must stay outside the repo checkout so job artifacts never "
      "capture them)."
  )


def _write_secret_file(path: Path, content: str) -> None:
  """Creates `path` with owner-only `0o600` permissions, refusing symlinks."""
  flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
  fd = os.open(path, flags, 0o600)
  try:
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
      fd = -1  # `os.fdopen` now owns closing `fd`.
      handle.write(content)
  finally:
    if fd >= 0:
      os.close(fd)


def _build_adc_payload(
    config: GitLabRunnerConfig, token_path: Path
) -> dict[str, object]:
  """Builds the JSON config telling `google-auth` to exchange GitLab's JWT."""
  # Cloud Run Jobs require a GCP service account, so `google-auth` trades the
  # OIDC JWT at `token_path` via STS and impersonates `gcp_service_account`.
  return {
      "type": "external_account",
      "audience": f"//iam.googleapis.com/{config.gcp_wif_provider}",
      "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
      "token_url": "https://sts.googleapis.com/v1/token",
      "credential_source": {
          "file": str(token_path), "format": {"type": "text"}
      },
      "service_account_impersonation_url": (
          "https://iamcredentials.googleapis.com/v1/projects/-/"
          f"serviceAccounts/{config.gcp_service_account}:generateAccessToken"
      ),
  }


@contextlib.contextmanager
def _managed_wif_environ(
    config: GitLabRunnerConfig, adc_path: Path, temp_parent: Path
) -> Iterator[None]:
  """Points Google Cloud SDKs at `adc_path` and restores env vars on exit."""
  prior_env = {key: os.environ.get(key) for key in _WIF_MANAGED_ENV_VARS}
  prior_tempdir = tempfile.tempdir
  try:
    os.environ["GOOGLE_APPLICATION_CREDENTIALS"] = str(adc_path)
    os.environ["GOOGLE_CLOUD_PROJECT"] = config.gcp_project_id
    os.environ["CLOUDSDK_CORE_PROJECT"] = config.gcp_project_id
    os.environ["TMPDIR"] = str(temp_parent)
    tempfile.tempdir = str(temp_parent)
    yield
  finally:
    tempfile.tempdir = prior_tempdir
    for key, previous in prior_env.items():
      if previous is None:
        os.environ.pop(key, None)
      else:
        os.environ[key] = previous


# Governing: docs/openspec/specs/tech/components/gitlab/spec.md#req-0005
@contextlib.contextmanager
def setup_wif_credentials(
    config: GitLabRunnerConfig, *, workspace_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> Iterator[Path]:
  """Stages `0600` WIF files outside the repo and deletes them on exit."""
  source = os.environ if env is None else env
  if source.get("GOOGLE_APPLICATION_CREDENTIALS", "").strip():
    logger.warning(
        "Ignoring pre-existing GOOGLE_APPLICATION_CREDENTIALS; cm-gitlab "
        "signs in via GitLab OIDC (GCP_OIDC_TOKEN) instead."
    )
  ws_dir = resolve_workspace_dir(workspace_dir, env)
  temp_parent = _select_temp_parent(ws_dir, env)
  temp_dir_obj = tempfile.TemporaryDirectory(
      prefix="cm-gitlab-wif-", dir=temp_parent
  )
  temp_dir = Path(temp_dir_obj.name)
  token_path, adc_path = temp_dir / "oidc_token.jwt", temp_dir / "adc.json"
  try:
    os.chmod(temp_dir, 0o700)
    _write_secret_file(token_path, config.gcp_oidc_token)
    adc_json = json.dumps(_build_adc_payload(config, token_path), indent=2)
    _write_secret_file(adc_path, f"{adc_json}\n")
    with _managed_wif_environ(config, adc_path, temp_parent):
      yield adc_path
  finally:
    with contextlib.suppress(OSError):
      token_path.unlink(missing_ok=True)
      adc_path.unlink(missing_ok=True)
    temp_dir_obj.cleanup()
