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

# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0008
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0010
# Governing: docs/openspec/specs/tech/components/runner-attribution/spec.md#req-0002
# Governing: docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md#req-0001
# Governing: docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md#req-0002
"""Local Docker launcher: runs cm-runner with `docker run` on the GitHub Actions VM.

Why `docker run` and not a job-level `container:`: with `container:`, every
step of the job (including the ones holding GITHUB_TOKEN) runs inside the same
environment as the agent. With `docker run`, cm-runner is a separate process
that only receives what we explicitly pass in. `docker run` does not inherit
the host environment, so GITHUB_TOKEN never reaches the container.

Container runtime (`runtime`):
  runsc (default)  gVisor. The container gets `--cap-add SYS_ADMIN` so that
                   cm's own sandbox can create its namespaces. Under runsc
                   that capability is granted by gVisor's user-space kernel
                   only, never by the runner VM's real kernel.
  runc             Docker's default runtime, no extra capabilities. cm's
                   sandbox can't start under it (`operation not permitted`),
                   so this is only an explicit opt-out.

Never added, whatever the runtime: `--privileged`, `--security-opt ...=unconfined`,
`--env-file`, bare `-e VAR` (host-env passthrough), or any repository-host token
(`GITHUB_TOKEN`, `GH_TOKEN`, `ACTIONS_*`). Only explicit `KEY=VALUE` flags from
the allowlist below are passed into the container (ADR-0003).
"""

import contextlib
import logging
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import threading
from typing import BinaryIO, ContextManager, List, Optional, Sequence, Set
import urllib.parse
import uuid

from codemender.cm import validate_optional_model
from codemender.cm import validate_optional_team_id
from launcher import timeouts as _timeouts
from launcher.base import (
    EXIT_OK,
    Launcher,
    LauncherConfig,
    LauncherError,
    ParallelResult,
    ParallelTask,
    RunResult,
)
from launcher.cache import ArtifactCache
from launcher.cache.archive import (
    _check_symlink_and_device_boundaries,
    _generate_git_config_allowlist,
)
from launcher.validators import ValidationError

logger = logging.getLogger("codemender-github-actions")

_STOP_TIMEOUT_SECONDS = 10
_KILL_TIMEOUT_SECONDS = 10

RUNTIME_GVISOR = "runsc"
RUNTIME_RUNC = "runc"
SUPPORTED_RUNTIMES = (RUNTIME_GVISOR, RUNTIME_RUNC)

# Canonical in-container paths used by `find-diff` and `fix`.
CONTAINER_WORKSPACE_DIR = "/workspace"
CONTAINER_CM_HOME_DIR = "/root/.codemender"
CONTAINER_OUT_DIR = "/out"
CONTAINER_GCP_CREDENTIALS_PATH = "/creds/adc.json"

# Extra `docker run` flags per runtime. SYS_ADMIN is safe only under runsc,
# where gVisor's own kernel grants it.
_RUNTIME_FLAGS = {
    RUNTIME_GVISOR: ("--runtime=runsc", "--cap-add", "SYS_ADMIN"),
    RUNTIME_RUNC: (),
}

_CONTAINER_NAME_UNSAFE_CHARS = re.compile(r"[^a-zA-Z0-9_.-]")


# Governing: docs/openspec/specs/tech/components/timeouts/spec.md#req-0002
class LocalDockerLauncher(Launcher):
  """Runs cm-runner in throwaway container(s) on the local Docker daemon."""

  def __init__(
      self,
      image: str,
      log_level: str = "info",
      timeout_seconds: Optional[int] = None,
      docker_binary: str = "docker",
      runtime: str = RUNTIME_GVISOR,
      workspace_dir: Optional[str] = None,
      cm_home_dir: Optional[str] = None,
      out_dir: Optional[str] = None,
      gcp_credentials_file: Optional[str] = None,
      gcp_project: Optional[str] = None,
      cache: Optional[ArtifactCache] = None,
      config: Optional[LauncherConfig] = None,
      team_id: Optional[str] = None,
  ):
    """Initializes the launcher.

    Args:
      image: cm-runner image, pinned to a commit SHA tag.
      log_level: Passed to `cm-runner --log-level`. Logs go to stderr.
      timeout_seconds: Optional explicit container timeout override in seconds.
        When `None`, `run()` dispatches per-command Layer 2 defaults from
        `launcher.timeouts` while `.timeout_seconds` exposes the Layer 3 job
        ceiling (`SANDBOX_JOB_TIMEOUT_SECONDS`).
      docker_binary: Docker CLI to invoke (overridable for tests).
      runtime: Container runtime, `runsc` (gVisor, default) or `runc`.
      workspace_dir: Optional host directory mounted at `/workspace`
        (Transitional: deprecated, modern callers use ArtifactCache).
      cm_home_dir: Optional host directory mounted at `/root/.codemender`
        (Transitional: deprecated, modern callers use ArtifactCache).
      out_dir: Optional host directory mounted at `/out` for report/patch files
        (Transitional: deprecated, modern callers use ArtifactCache).
      gcp_credentials_file: Optional host WIF/ADC JSON file mounted read-only
        at `/creds/adc.json`.
      gcp_project: Optional GCP project ID passed as `GOOGLE_CLOUD_PROJECT`.
      cache: Optional ArtifactCache instance for container I/O.
      config: Optional `LauncherConfig` execution limits and timeout overrides.
      team_id: The customer's `CM_TEAM_ID`, passed into the container as given.
        `None` passes nothing, so the container applies the `cm-runner`
        default; `""` passes an empty value, which opts out.

    Raises:
      ValueError: If `image` is empty, `runtime` is not supported, or
        `team_id` is neither empty nor a valid team ID
        (`^[A-Za-z0-9._-]{1,63}$`).
    """
    super().__init__(
        cache=cache,
        config=config,
        explicit_timeout_seconds=timeout_seconds,
    )
    if not image:
      raise ValueError("A cm-runner image is required.")
    if runtime not in SUPPORTED_RUNTIMES:
      raise ValueError(
          f"Unsupported container runtime {runtime!r}; expected one of"
          f" {', '.join(SUPPORTED_RUNTIMES)}."
      )
    self.image = image
    self.log_level = log_level
    self.docker_binary = docker_binary
    self.runtime = runtime
    self.workspace_dir = workspace_dir
    self.cm_home_dir = cm_home_dir
    self.out_dir = out_dir
    self.gcp_credentials_file = gcp_credentials_file
    self.gcp_project = gcp_project
    self.team_id = validate_optional_team_id(team_id)
    self._running_lock = threading.RLock()
    self._running: Set[str] = set()
    self._stopped = False

  @property
  def stopped(self) -> bool:
    """Returns True if the launcher has been stopped."""
    with self._running_lock:
      return self._stopped

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0001
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0008
  def _resolve_local_cache_dir(self) -> str:
    """Resolves and validates the local filesystem directory for ArtifactCache.

    Returns:
      Absolute real path to the local cache directory.

    Raises:
      LauncherError: If no cache is configured, if the cache is non-local
        (e.g. gs://), or if the directory cannot be created or is not a directory.
    """
    if self.cache is None:
      raise LauncherError("Launcher requires an active ArtifactCache.")
    cache = self._require_cache()

    uri = getattr(cache, "uri", "") or ""
    has_root_dir = (
        hasattr(cache, "root_dir") and getattr(cache, "root_dir") is not None
    )
    is_file_uri = uri.startswith("file://")

    if uri.startswith("gs://") or (not is_file_uri and not has_root_dir):
      raise LauncherError(
          "LocalDockerLauncher requires a local filesystem ArtifactCache with a"
          f" file:// URI, got {uri!r}."
      )

    if has_root_dir:
      raw_path = str(cache.root_dir)
    elif is_file_uri:
      parsed = urllib.parse.urlparse(uri)
      raw_path = urllib.parse.unquote(parsed.path)
    else:
      raw_path = uri

    resolved = os.path.abspath(os.path.realpath(raw_path))
    if not os.path.exists(resolved):
      try:
        os.makedirs(resolved, exist_ok=True)
      except OSError as exc:
        raise LauncherError(
            f"Failed to create local cache directory {resolved!r}: {exc}"
        ) from exc
    elif not os.path.isdir(resolved):
      raise LauncherError(
          f"Local cache path {resolved!r} exists but is not a directory."
      )

    return resolved

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0008
  def build_worker_command(
      self,
      task_id: str,
      cache_uri: str,
      container_name: Optional[str] = None,
      *,
      model: Optional[str] = None,
  ) -> List[str]:
    """Builds the `docker run` argv for running cm-worker.

    Args:
      task_id: Unique task identifier.
      cache_uri: ArtifactCache URI (e.g. file:///cache).
      container_name: Optional `--name` for the container.
      model: Optional validated `CM_MODEL` override for this task.

    Returns:
      Complete `docker run` command list for cm-worker.

    Raises:
      ValueError: If `model` is not `None` and fails model-name validation.
    """
    validated_model = validate_optional_model(model)
    host_cache_dir = self._resolve_local_cache_dir()

    cmd: List[str] = [
        self.docker_binary,
        "run",
        "--rm",
        "--name",
        container_name or _worker_container_name(task_id),
    ]

    cmd.extend(_RUNTIME_FLAGS[self.runtime])

    # Bind mounts: only /cache and optional GCP credentials. Strictly zero /workspace mounts.
    cmd.extend(["-v", f"{host_cache_dir}:/cache"])
    if self.gcp_credentials_file:
      cmd.extend([
          "-v",
          f"{self.gcp_credentials_file}:{CONTAINER_GCP_CREDENTIALS_PATH}:ro",
      ])

    # Environment variables: explicit allowlist only (ADR-0003).
    if self.gcp_credentials_file:
      cmd.extend([
          "-e",
          f"GOOGLE_APPLICATION_CREDENTIALS={CONTAINER_GCP_CREDENTIALS_PATH}",
      ])
    if self.gcp_project:
      cmd.extend(["-e", f"GOOGLE_CLOUD_PROJECT={self.gcp_project}"])
    if self.team_id is not None:
      cmd.extend(["-e", f"CM_TEAM_ID={self.team_id}"])
    if validated_model is not None:
      cmd.extend(["-e", f"CM_MODEL={validated_model}"])

    # Entrypoint override before the image
    cmd.extend(["--entrypoint", "cm-worker", self.image])

    # Worker arguments passed to cm-worker
    cmd.extend(["--cache-uri", cache_uri, "--task-id", task_id])

    return cmd

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0007
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0008
  # Governing: docs/openspec/specs/tech/components/timeouts/spec.md#req-0002
  def _dispatch_worker(
      self,
      task_id: str,
      timeout_seconds: Optional[int] = None,
      *,
      model: Optional[str] = None,
  ) -> int:
    with self._running_lock:
      if self._stopped:
        raise LauncherError("Launcher was stopped.")

    limit = (
        timeout_seconds if timeout_seconds is not None else self.timeout_seconds
    )
    name = _worker_container_name(task_id)
    argv = self.build_worker_command(
        task_id, "file:///cache", container_name=name, model=model
    )

    with self._running_lock:
      if self._stopped:
        raise LauncherError("Launcher was stopped.")
      self._running.add(name)

    try:
      proc = subprocess.run(
          argv,
          stdout=subprocess.PIPE,
          stderr=subprocess.PIPE,
          timeout=limit,
          check=False,
      )
      exit_code = proc.returncode
      if exit_code != 0 and exit_code != 124:
        try:
          cache = self._require_cache()
          receipt = cache.get_receipt(task_id)
          if receipt.exit_code in (2, 3, 130, 143):
            return receipt.exit_code
        except Exception:  # pylint: disable=broad-exception-caught
          pass

      return exit_code
    except FileNotFoundError as e:
      raise LauncherError(
          f"Docker CLI {self.docker_binary!r} not found on this runner."
      ) from e
    except subprocess.TimeoutExpired:
      logger.warning("Worker container %s timed out after %ss", name, limit)
      self._kill([name])
      return 124
    except BaseException:
      self._kill([name])
      raise
    finally:
      with self._running_lock:
        self._running.discard(name)

  @property
  def timeout_seconds(self) -> int:
    """Effective job ceiling or explicit constructor timeout override."""
    if self._explicit_timeout_seconds is not None:
      return self._explicit_timeout_seconds
    return _timeouts.SANDBOX_JOB_TIMEOUT_SECONDS

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0010
  def stop(self) -> None:
    """Terminates all containers started by this launcher that are still running.

    Thread-safe, signal-safe, and idempotent across multiple invocations.
    """
    with self._running_lock:
      self._stopped = True
      names = sorted(self._running)
      self._running.clear()
    if names:
      self._terminate_containers(names)

  def _terminate_containers(self, names: Sequence[str]) -> None:
    """Executes two-stage Docker escalation (graceful SIGTERM then forceful SIGKILL).

    Stage 1: Sends SIGTERM via `docker stop -t 5`.
    Stage 2: If `docker stop` fails (non-zero exit code), times out, or raises an
      error, escalates to forceful `docker kill`.

    Args:
      names: Sequence of Docker container names or IDs to terminate.
    """
    if not names:
      return

    stop_argv = [self.docker_binary, "stop", "-t", "5", *names]
    logger.info("Stopping container(s) gracefully: %s", " ".join(names))
    needs_kill = False
    try:
      proc = subprocess.run(
          stop_argv,
          stdout=subprocess.DEVNULL,
          stderr=subprocess.PIPE,
          timeout=_STOP_TIMEOUT_SECONDS,
          check=False,
      )
      if proc.returncode != 0:
        logger.warning(
            "%s exited with code %s: %s; escalating to kill",
            " ".join(stop_argv),
            proc.returncode,
            (proc.stderr or b"").decode("utf-8", errors="replace").strip(),
        )
        needs_kill = True
    except subprocess.TimeoutExpired:
      logger.warning(
          "%s timed out after %ss; escalating to kill",
          " ".join(stop_argv),
          _STOP_TIMEOUT_SECONDS,
      )
      needs_kill = True
    except (OSError, subprocess.SubprocessError) as e:
      logger.warning(
          "Could not run %s: %s; escalating to kill", " ".join(stop_argv), e
      )
      needs_kill = True

    if needs_kill:
      self._kill(names)

  def _kill(self, names: Sequence[str]) -> None:
    """Issues forceful `docker kill` to container(s)."""
    if not names:
      return
    argv = [self.docker_binary, "kill", *names]
    logger.info("Killing cm-runner container(s): %s", " ".join(names))
    try:
      proc = subprocess.run(
          argv,
          stdout=subprocess.DEVNULL,
          stderr=subprocess.PIPE,
          timeout=_KILL_TIMEOUT_SECONDS,
          check=False,
      )
    except (OSError, subprocess.SubprocessError) as e:
      logger.warning("Could not run %s: %s", " ".join(argv), e)
      return
    if proc.returncode != 0:
      logger.warning(
          "%s exited with code %s: %s",
          " ".join(argv),
          proc.returncode,
          (proc.stderr or b"").decode("utf-8", errors="replace").strip(),
      )

  # ===========================================================================
  # TRANSITIONAL COMPATIBILITY LAYER: Legacy Launcher API
  #
  # NOTE FOR REVIEWERS:
  # The methods below (with_dirs, build_command, run, run_isolated,
  # _mount_and_env_flags) and associated helpers represent the transitional
  # compatibility surface retained to support unmigrated callers
  # (repohost / cm-github) until their scheduled cutover to ArtifactCache
  # and cm-worker.
  #
  # Modern callers invoke the standard Launcher API:
  #   - launcher.find(base, repo_dir)
  #   - launcher.fix(findings, repo_dir)
  #   - launcher.verify(findings, repo_dir)
  # which dispatch container worker tasks through _dispatch_worker() over an
  # active LocalArtifactCache without local file tarring or ad-hoc directory mounting.
  #
  # All methods and helpers in this section are scheduled for permanent deletion
  # once callers migrate to ArtifactCache and the unified execution loop.
  # ===========================================================================

  def with_dirs(
      self,
      *,
      workspace_dir: Optional[str] = None,
      cm_home_dir: Optional[str] = None,
      out_dir: Optional[str] = None,
      timeout_seconds: Optional[int] = None,
  ) -> "LocalDockerLauncher":
    """Returns a launcher with the same image and settings but different directories.

    TRANSITIONAL: Retained exclusively for legacy repohost / cm-github callers.
    Deprecated; modern callers configure an ArtifactCache instance on Launcher.

    The returned launcher shares this launcher's active-container set and lock
    so `stop()` on the parent terminates containers started by child launchers.

    Args:
      workspace_dir: Host directory mounted at `/workspace`.
      cm_home_dir: Host directory mounted at `/root/.codemender`.
      out_dir: Host directory mounted at `/out`.
      timeout_seconds: Optional timeout override in seconds.

    Returns:
      A new `LocalDockerLauncher` sharing active-container tracking.
    """
    child = LocalDockerLauncher(
        image=self.image,
        log_level=self.log_level,
        timeout_seconds=(
            self._explicit_timeout_seconds
            if timeout_seconds is None
            else timeout_seconds
        ),
        docker_binary=self.docker_binary,
        runtime=self.runtime,
        workspace_dir=(
            self.workspace_dir if workspace_dir is None else workspace_dir
        ),
        cm_home_dir=self.cm_home_dir if cm_home_dir is None else cm_home_dir,
        out_dir=self.out_dir if out_dir is None else out_dir,
        gcp_credentials_file=self.gcp_credentials_file,
        gcp_project=self.gcp_project,
        cache=self.cache,
        config=self._explicit_config,
        team_id=self.team_id,
    )
    child._running_lock = self._running_lock  # pylint: disable=protected-access
    child._running = self._running  # pylint: disable=protected-access
    return child

  def build_command(
      self,
      command: str,
      args: Sequence[str] = (),
      container_name: Optional[str] = None,
  ) -> List[str]:
    """Builds the `docker run` argv for one cm-runner command.

    TRANSITIONAL: Retained exclusively for legacy repohost callers. Deprecated;
    modern callers execute commands via cm-worker using build_worker_command().

    The image's ENTRYPOINT is `cm-runner`, so everything after the image name
    is passed to cm-runner. Host environment variables (and in particular
    `GITHUB_TOKEN`) are never inherited; only explicit allowlisted `-e
    KEY=VALUE` flags from `_mount_and_env_flags` are added.

    Args:
      command: cm-runner subcommand name.
      args: Extra arguments for the subcommand.
      container_name: Optional `--name` for the container.

    Returns:
      Complete `docker run` command list.
    """
    return [
        self.docker_binary,
        "run",
        "--rm",
        "--name",
        container_name or _container_name(command),
        *_RUNTIME_FLAGS[self.runtime],
        *self._mount_and_env_flags(),
        self.image,
        "--log-level",
        self.log_level,
        command,
        *args,
    ]

  # Governing: docs/openspec/specs/tech/components/timeouts/spec.md#req-0002
  def run(
      self,
      command: str,
      args: Sequence[str] = (),
      log_path: Optional[str] = None,
  ) -> RunResult:
    """Runs `cm-runner <command> [args]` in a throwaway container.

    TRANSITIONAL: Retained exclusively for legacy repohost callers. Deprecated;
    modern callers execute commands via Launcher.find(), fix(), or verify()
    over an ArtifactCache.

    Args:
      command: cm-runner subcommand, e.g. `"find-diff"` or `"fix"`.
      args: Extra arguments for the subcommand.
      log_path: Optional file path to redirect container `stderr` logs to
        instead of inheriting the host's `stderr`.

    Returns:
      `RunResult` with the process exit code and raw `stdout` bytes.

    Raises:
      LauncherError: If the Docker CLI is missing, `log_path` cannot be opened,
        or the container times out (after killing the timed-out container).
    """
    effective_timeout = self._resolve_timeout(command)
    name = _container_name(command)
    argv = self.build_command(command, args, container_name=name)
    logger.info("Starting cm-runner: %s", " ".join(argv))
    with _stderr_target(log_path) as stderr:
      with self._running_lock:
        if self._stopped:
          raise LauncherError("Launcher was stopped.")
        self._running.add(name)
      try:
        proc = subprocess.run(
            argv,
            stdout=subprocess.PIPE,
            stderr=stderr,
            timeout=effective_timeout,
            check=False,
        )
      except FileNotFoundError as e:
        raise LauncherError(
            f"Docker CLI {self.docker_binary!r} not found on this runner."
        ) from e
      except subprocess.TimeoutExpired as e:
        self._kill([name])
        raise LauncherError(
            f"cm-runner {command!r} timed out after {effective_timeout}s."
        ) from e
      finally:
        with self._running_lock:
          self._running.discard(name)

    return RunResult(exit_code=proc.returncode, stdout=proc.stdout or b"")

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0007
  def run_isolated(
      self,
      task: ParallelTask,
      src_workspace: str,
      temp_root: Optional[str] = None,
      timeout_seconds: Optional[int] = None,
  ) -> ParallelResult:
    """Runs `task` in its own isolated temp folder and container.

    TRANSITIONAL: Retained exclusively for legacy repohost callers. Deprecated;
    modern callers execute parallel tasks via Launcher.fix() or Launcher.verify().

    Args:
      task: Task descriptor with subcommand, arguments, and `/out` files.
      src_workspace: Host directory of the clean repository checkout to copy.
      temp_root: Optional parent directory for the task's temporary folder.
      timeout_seconds: Optional timeout override for this task's container run.

    Returns:
      `ParallelResult` with exit code, output bytes, and captured container log.
    """
    try:
      folder = tempfile.mkdtemp(prefix="codemender-task-", dir=temp_root or None)
    except OSError as e:
      return ParallelResult(
          key=task.key, error=f"Could not create task folder: {e}"
      )

    try:
      workspace_dir = os.path.join(folder, "workspace")
      cm_home_dir = os.path.join(folder, "cm-home")
      out_dir = os.path.join(folder, "out")
      log_path = os.path.join(folder, "task.log")
      try:
        src_root = Path(src_workspace).resolve()
        _check_symlink_and_device_boundaries(src_root)
        base_ignore = shutil.ignore_patterns(*_COPY_IGNORE)
        src_git_dir = src_root / ".git"

        def _isolated_copy_ignore(src: str, names: List[str]) -> Set[str]:
          ignored = set(base_ignore(src, names))
          src_p = Path(src)
          for name in names:
            p = src_p / name
            if (
                p == src_git_dir / "hooks"
                or p == src_git_dir / "objects" / "info" / "alternates"
                or p == src_root / ".codemender" / "command_policy.yaml"
            ):
              ignored.add(name)
          return ignored

        shutil.copytree(
            src_root,
            workspace_dir,
            symlinks=True,
            ignore=_isolated_copy_ignore,
        )
        staged_git_config = Path(workspace_dir) / ".git" / "config"
        if staged_git_config.is_file() and not staged_git_config.is_symlink():
          orig_cfg = staged_git_config.read_text(
              encoding="utf-8", errors="replace"
          )
          staged_git_config.write_bytes(
              _generate_git_config_allowlist(orig_cfg)
          )
        make_world_writable(workspace_dir)
        os.makedirs(cm_home_dir, exist_ok=True)
        os.makedirs(out_dir, exist_ok=True)
        for rel_name, content in task.input_files.items():
          target = os.path.join(out_dir, rel_name)
          os.makedirs(os.path.dirname(target), exist_ok=True)
          with open(target, "wb") as f:
            f.write(content)
      except (OSError, ValidationError) as e:
        return ParallelResult(
            key=task.key, error=f"Could not stage task folder: {e}"
        )

      with self._running_lock:
        if self._stopped:
          return ParallelResult(
              key=task.key, error="Stopped before the task started."
          )
        child = self.with_dirs(
            workspace_dir=workspace_dir,
            cm_home_dir=cm_home_dir,
            out_dir=out_dir,
            timeout_seconds=timeout_seconds,
        )

      try:
        run_res = child.run(task.command, task.args, log_path=log_path)
      except LauncherError as e:
        return ParallelResult(
            key=task.key, error=str(e), log=_read_text(log_path)
        )

      log_text = _read_text(log_path)
      output = b""
      if task.output_file:
        out_path = os.path.join(out_dir, task.output_file)
        if os.path.isfile(out_path) and not os.path.islink(out_path):
          try:
            with open(out_path, "rb") as f:
              output = f.read()
          except OSError as e:
            return ParallelResult(
                key=task.key,
                exit_code=run_res.exit_code,
                log=log_text,
                error=f"Could not read output file: {e}",
            )

      error = ""
      if run_res.exit_code == 3:
        error = ""
      elif run_res.exit_code != EXIT_OK:
        error = f"cm-runner exited with code {run_res.exit_code}."
      elif task.output_file and not output.strip():
        error = "cm-runner exited with code 0 but wrote no output."

      return ParallelResult(
          key=task.key,
          exit_code=run_res.exit_code,
          output=output,
          log=log_text,
          error=error,
      )
    finally:
      shutil.rmtree(folder, ignore_errors=True)

  def _mount_and_env_flags(self) -> List[str]:
    """Builds volume (`-v`) and allowlisted `-e KEY=VALUE` flags.

    TRANSITIONAL: Retained exclusively for legacy run() and run_isolated()
    pending caller migration to ArtifactCache. Modern cm-worker runs mount
    only /cache and credentials.
    """
    flags: List[str] = []
    if self.workspace_dir:
      flags += [
          "-v",
          f"{self.workspace_dir}:{CONTAINER_WORKSPACE_DIR}",
          # The container runs as UID 0 (root only inside gVisor, not on the
          # VM) while the checkout copy is owned by `runner` (UID 1001). Mark
          # `/workspace` safe so Git does not fail with dubious ownership.
          # Root-owned files left behind are fine on ephemeral GHA VMs.
          "-e",
          "GIT_CONFIG_COUNT=1",
          "-e",
          "GIT_CONFIG_KEY_0=safe.directory",
          "-e",
          f"GIT_CONFIG_VALUE_0={CONTAINER_WORKSPACE_DIR}",
      ]
    if self.cm_home_dir:
      flags += ["-v", f"{self.cm_home_dir}:{CONTAINER_CM_HOME_DIR}"]
    if self.out_dir:
      flags += ["-v", f"{self.out_dir}:{CONTAINER_OUT_DIR}"]
    if self.gcp_credentials_file:
      flags += [
          "-v",
          f"{self.gcp_credentials_file}:{CONTAINER_GCP_CREDENTIALS_PATH}:ro",
          "-e",
          f"GOOGLE_APPLICATION_CREDENTIALS={CONTAINER_GCP_CREDENTIALS_PATH}",
      ]
    if self.gcp_project:
      flags += ["-e", f"GOOGLE_CLOUD_PROJECT={self.gcp_project}"]
    if self.team_id is not None:
      flags += ["-e", f"CM_TEAM_ID={self.team_id}"]
    return flags


def _worker_container_name(task_id: str) -> str:
  safe_task = _CONTAINER_NAME_UNSAFE_CHARS.sub("-", task_id)
  return f"codemender-worker-{safe_task}-{uuid.uuid4().hex[:12]}"


# =============================================================================
# TRANSITIONAL COMPATIBILITY LAYER: Legacy Helpers and Utilities
#
# NOTE FOR REVIEWERS:
# The following constants and helper functions (_COPY_IGNORE, _container_name,
# _stderr_target, _read_text, _read_bytes, make_world_writable) represent the
# transitional compatibility surface retained to support unmigrated callers
# (repohost / cm-github) until their scheduled cutover to ArtifactCache
# and cm-worker.
#
# All helpers in this section are scheduled for permanent deletion once callers
# migrate to ArtifactCache and the unified execution loop.
# =============================================================================

# Excluded when staging isolated workspace copies for container runs.
# TRANSITIONAL: Retained exclusively for legacy run_isolated() workspace copying.
_COPY_IGNORE = ("gha-creds-*.json", ".cm_project", ".exploit")


def _container_name(command: str) -> str:
  """Builds a unique container name for legacy cm-runner execution."""
  safe_command = _CONTAINER_NAME_UNSAFE_CHARS.sub("-", command)
  return f"codemender-{safe_command}-{uuid.uuid4().hex[:12]}"


def _stderr_target(
    log_path: Optional[str],
) -> ContextManager[Optional[BinaryIO]]:
  """Yields an open file handle or nullcontext for container stderr redirection."""
  if not log_path:
    return contextlib.nullcontext()
  try:
    return open(log_path, "wb")
  except OSError as e:
    raise LauncherError(
        f"Could not open cm-runner log file {log_path!r}: {e}"
    ) from e


def _read_text(path: str) -> str:
  """Reads file contents as UTF-8 text safely returning empty string on error."""
  if not path or not os.path.isfile(path):
    return ""
  try:
    with open(path, "rb") as f:
      return f.read().decode("utf-8", errors="replace")
  except OSError:
    return ""


def _read_bytes(path: str) -> bytes:
  """Reads file contents safely returning empty bytes on missing file."""
  if not path or not os.path.isfile(path):
    return b""
  try:
    with open(path, "rb") as f:
      return f.read()
  except OSError:
    return b""


def make_world_writable(root: str) -> None:
  """Makes directories and regular files under `root` writable inside gVisor.

  TRANSITIONAL: Retained exclusively for legacy workspace staging pending
  repohost migration to clean ArtifactCache Git bundles.
  """
  for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
    if not os.path.islink(dirpath):
      try:
        os.chmod(dirpath, stat.S_IMODE(os.stat(dirpath).st_mode) | 0o777)
      except OSError:
        pass
    for name in (*dirnames, *filenames):
      full = os.path.join(dirpath, name)
      if os.path.islink(full):
        continue
      try:
        mode = stat.S_IMODE(os.stat(full).st_mode)
        os.chmod(full, mode | (0o777 if os.path.isdir(full) else 0o666))
      except OSError:
        pass
