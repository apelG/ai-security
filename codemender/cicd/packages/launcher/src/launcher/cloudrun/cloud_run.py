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

# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0007
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0009
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0010

"""Cloud Run launcher: runs cm-runner in Google Cloud Run via in-process SDK."""

from __future__ import annotations

from collections.abc import Sequence
import json
import logging
import os
import shutil
import tempfile
import threading
from typing import Any

from launcher import timeouts as _timeouts
from launcher.base import (
    Launcher,
    LauncherConfig,
    LauncherError,
    ParallelResult,
    ParallelTask,
    RunResult,
)
from launcher.cache import ArtifactCache
from launcher.cloudrun.client import (
    CloudRunClient,
    CloudRunConfig,
    CloudRunError,
    CloudRunTimeoutError,
    ExecutionReceipt,
)
from launcher.validators import ValidationError

__all__ = [
    "CloudRunClient",
    "CloudRunConfig",
    "CloudRunError",
    "CloudRunLauncher",
    "CloudRunTimeoutError",
    "ExecutionReceipt",
]

logger = logging.getLogger("codemender-github-actions")


def _read_bytes(path: str) -> bytes:
  try:
    with open(path, "rb") as f:
      return f.read()
  except OSError:
    return b""


def _read_text(path: str) -> str:
  try:
    with open(path, "r", encoding="utf-8", errors="replace") as f:
      return f.read()
  except OSError:
    return ""


# Governing: docs/openspec/specs/tech/components/timeouts/spec.md#req-0002
class CloudRunLauncher(Launcher):
  """Executes cm-runner tasks in Google Cloud Run via in-process CloudRunClient."""

  def __init__(
      self,
      client: Any | None = None,
      log_level: str = "info",
      timeout_seconds: int | None = None,
      workspace_dir: str | None = None,
      out_dir: str | None = None,
      cache: ArtifactCache | None = None,
      config: LauncherConfig | None = None,
  ):
    """Initializes the launcher.

    Args:
      client: CloudRunClient instance or mock implementing run() / run_worker().
      log_level: Log verbosity string passed to the client.
      timeout_seconds: Optional explicit container timeout override in seconds.
        When `None`, `run()` and `run_isolated()` dispatch per-command Layer 2
        defaults from `launcher.timeouts` while `.timeout_seconds` exposes the
        Layer 3 job ceiling (`SANDBOX_JOB_TIMEOUT_SECONDS`).
      workspace_dir: Optional host directory mapped from `/workspace`.
      out_dir: Optional host directory mapped from `/out`.
      cache: Optional ArtifactCache instance for container I/O.
      config: Optional `LauncherConfig` execution limits and timeout overrides.

    Raises:
      ValueError: if client is None or not provided.
    """
    super().__init__(
        cache=cache,
        config=config,
        explicit_timeout_seconds=timeout_seconds,
    )
    if not client:
      raise ValueError("A CloudRunClient instance is required for Cloud Run.")

    self.client = client
    self.log_level = log_level
    self.workspace_dir = workspace_dir
    self.out_dir = out_dir
    self._stopped = False
    self._lock = threading.RLock()

  @property
  def stopped(self) -> bool:
    with self._lock:
      return self._stopped

  # Governing: docs/openspec/specs/tech/components/timeouts/spec.md#req-0002
  def _dispatch_worker(
      self,
      task_id: str,
      timeout_seconds: int | None = None,
      *,
      model: str | None = None,
  ) -> int:
    with self._lock:
      if self._stopped:
        raise LauncherError("Launcher was stopped.")

    cache = self._require_cache()
    cache_uri = getattr(cache, "uri", "")
    if not cache_uri.startswith("gs://"):
      raise LauncherError(
          "CloudRunLauncher requires a GcsArtifactCache with a gs:// URI,"
          f" got {cache_uri!r}."
      )

    timeout = (
        timeout_seconds if timeout_seconds is not None else self.timeout_seconds
    )

    if model is not None:
      exit_code = self.client.run_worker(
          task_id=task_id,
          cache_uri=cache.uri,
          timeout_seconds=timeout,
          model=model,
      )
    else:
      exit_code = self.client.run_worker(
          task_id=task_id,
          cache_uri=cache.uri,
          timeout_seconds=timeout,
      )

    if exit_code != 0 and exit_code != 124:
      try:
        receipt = cache.get_receipt(task_id)
        receipt_exit = getattr(receipt, "exit_code", None)
        if receipt_exit in (2, 3, 130, 143):
          return receipt_exit
      except Exception:  # pylint: disable=broad-exception-caught # noqa: BLE001, S110
        pass

    return exit_code

  @property
  def timeout_seconds(self) -> int:
    """Effective job ceiling or explicit constructor timeout override."""
    if self._explicit_timeout_seconds is not None:
      return self._explicit_timeout_seconds
    return _timeouts.SANDBOX_JOB_TIMEOUT_SECONDS

  def with_dirs(
      self,
      *,
      workspace_dir: str | None = None,
      cm_home_dir: str | None = None,
      out_dir: str | None = None,
      timeout_seconds: int | None = None,
  ) -> CloudRunLauncher:
    """Returns a launcher with the same client and settings but different directories."""
    del cm_home_dir
    return CloudRunLauncher(
        client=self.client,
        log_level=self.log_level,
        timeout_seconds=(
            self._explicit_timeout_seconds
            if timeout_seconds is None
            else timeout_seconds
        ),
        workspace_dir=(
            self.workspace_dir if workspace_dir is None else workspace_dir
        ),
        out_dir=self.out_dir if out_dir is None else out_dir,
        cache=self.cache,
        config=self._explicit_config,
    )

  def stop(self) -> None:
    """Stops any in-flight Cloud Run Job execution."""
    with self._lock:
      self._stopped = True
    if hasattr(self.client, "cancel"):
      try:
        self.client.cancel()
      except Exception as e:  # pylint: disable=broad-exception-caught # noqa: BLE001
        logger.warning("Error cancelling Cloud Run client: %s", e)

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0007
  # Governing: docs/openspec/specs/tech/components/timeouts/spec.md#req-0002
  def run_isolated(
      self,
      task: ParallelTask,
      src_workspace: str,
      temp_root: str | None = None,
      timeout_seconds: int | None = None,
  ) -> ParallelResult:
    """Runs one task in an isolated Cloud Run Job execution."""
    if self._stopped:
      return ParallelResult(key=task.key, error="Launcher was stopped.")
    if not os.path.isdir(src_workspace):
      return ParallelResult(
          key=task.key,
          error=f"Source workspace does not exist: {src_workspace!r}",
      )

    limit = self._resolve_timeout(task.command, timeout_seconds)
    folder = tempfile.mkdtemp(
        prefix="codemender-cr-task-", dir=temp_root or None
    )
    try:
      out_dir = os.path.join(folder, "out")
      os.makedirs(out_dir, exist_ok=True)
      for name, data in task.input_files.items():
        path = os.path.join(out_dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
          f.write(data)

      rewritten_args = []
      for arg in task.args:
        if arg == "/workspace":
          rewritten_args.append(src_workspace)
        elif arg == "/out":
          rewritten_args.append(out_dir)
        elif arg.startswith("/out/"):
          rewritten_args.append(os.path.join(out_dir, arg[len("/out/") :]))
        else:
          rewritten_args.append(arg)

      try:
        receipt = self.client.run(
            command=task.command,
            args=rewritten_args,
            log_level=self.log_level,
            timeout_seconds=limit,
        )
      except ValidationError as e:
        raise LauncherError(f"Cloud Run validation failed: {e}") from e
      except (CloudRunTimeoutError, CloudRunError, LauncherError) as e:
        return ParallelResult(
            key=task.key,
            exit_code=None,
            log=_read_text(os.path.join(out_dir, "runner.log")),
            error=str(e),
        )

      raw_exit_code = getattr(receipt, "exit_code", None)
      status = getattr(receipt, "status", None)
      if isinstance(raw_exit_code, int):
        exit_code = raw_exit_code
      elif isinstance(raw_exit_code, (str, float)):
        try:
          exit_code = int(raw_exit_code)
        except (ValueError, TypeError):
          exit_code = 0 if status == "SUCCESS" else 1
      elif status == "FAILURE":
        exit_code = 1
      else:
        exit_code = 0

      log_text = _read_text(os.path.join(out_dir, "runner.log"))
      output = b""
      if task.output_file:
        output = _read_bytes(os.path.join(out_dir, task.output_file))
      if not output:
        raw_stdout = getattr(receipt, "stdout", None)
        if isinstance(raw_stdout, bytes) and raw_stdout:
          output = raw_stdout

      if exit_code == 0 and (not task.output_file or output.strip()):
        error = ""
      elif exit_code == 0:
        error = "cm-runner exited with code 0 but wrote no output."
      elif exit_code == 3:
        error = ""
      else:
        receipt_err = getattr(receipt, "error", None)
        error = (
            str(receipt_err)
            if receipt_err
            else f"cm-runner exited with code {exit_code}."
        )

      return ParallelResult(
          key=task.key,
          exit_code=exit_code,
          output=output,
          log=log_text,
          error=error,
      )
    finally:
      shutil.rmtree(folder, ignore_errors=True)

  # Governing: docs/openspec/specs/tech/components/timeouts/spec.md#req-0002
  def run(
      self,
      command: str,
      args: Sequence[str] = (),
      log_path: str | None = None,
  ) -> RunResult:
    """Runs a command via the in-process CloudRunClient and waits for completion."""
    del log_path
    with self._lock:
      if self._stopped:
        raise LauncherError("Launcher was stopped.")
    # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0003
    # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0005
    effective_timeout = self._resolve_timeout(command)
    client_cfg = getattr(self.client, "config", None)
    cfg_ws = (
        self.workspace_dir
        if self.workspace_dir is not None
        else getattr(client_cfg, "workspace_dir", None)
    )
    ws_dir = cfg_ws.strip() if isinstance(cfg_ws, str) else ""
    cfg_out = (
        self.out_dir
        if self.out_dir is not None
        else getattr(client_cfg, "out_dir", None)
    )
    out_dir = cfg_out.strip() if isinstance(cfg_out, str) else ""

    rewritten_args = []
    for arg in args:
      if arg == "/workspace" and ws_dir:
        rewritten_args.append(ws_dir)
      elif arg == "/out" and out_dir:
        rewritten_args.append(out_dir)
      elif arg.startswith("/out/") and out_dir:
        rewritten_args.append(os.path.join(out_dir, arg[len("/out/") :]))
      else:
        rewritten_args.append(arg)

    logger.info(
        "Executing Cloud Run task in-process: command=%s args=%s",
        command,
        rewritten_args,
    )

    try:
      receipt = self.client.run(
          command=command,
          args=rewritten_args,
          log_level=self.log_level,
          timeout_seconds=effective_timeout,
      )
    except CloudRunTimeoutError as e:
      raise LauncherError(
          f"Cloud Run command {command!r} timed out after {effective_timeout}s."
      ) from e
    except CloudRunError as e:
      raise LauncherError(
          f"Cloud Run execution failed: {e}"
      ) from e
    except ValidationError as e:
      raise LauncherError(
          f"Cloud Run validation failed: {e}"
      ) from e

    # Support receipt attributes per ADR-0002 and worker receipt contract
    raw_exit_code = getattr(receipt, "exit_code", None)
    status = getattr(receipt, "status", None)
    finding_count = getattr(receipt, "finding_count", None)
    error = getattr(receipt, "error", None)

    if isinstance(raw_exit_code, int):
      exit_code = raw_exit_code
    elif isinstance(raw_exit_code, (str, float)):
      try:
        exit_code = int(raw_exit_code)
      except (ValueError, TypeError):
        exit_code = 0 if status == "SUCCESS" else 1
    elif status == "SUCCESS":
      exit_code = 0
    elif status == "FAILURE":
      exit_code = 1
    else:
      exit_code = 0

    if finding_count is not None and exit_code == 0:
      exit_code = 0

    if error and isinstance(error, str):
      logger.info("Cloud Run execution reported error: %s", error)

    # Extract parsed events from receipt per ADR-0002
    raw_events = getattr(receipt, "events", None)
    if isinstance(raw_events, (list, tuple)):
      events = list(raw_events)
    else:
      raw_event = getattr(receipt, "event", None)
      if isinstance(raw_event, dict):
        events = [raw_event]
      else:
        events = []

    # Extract raw stdout or fall back to event JSON
    raw_stdout = getattr(receipt, "stdout", None)
    stdout = b""
    if isinstance(raw_stdout, bytes) and raw_stdout:
      stdout = raw_stdout
    elif isinstance(raw_stdout, str) and raw_stdout:
      stdout = raw_stdout.encode("utf-8")
    elif events:
      try:
        stdout = json.dumps(events[0]).encode("utf-8")
      except (TypeError, ValueError):
        stdout = b""
    elif getattr(receipt, "event", None) and isinstance(receipt.event, dict):
      try:
        stdout = json.dumps(receipt.event).encode("utf-8")
      except (TypeError, ValueError):
        stdout = b""

    return RunResult(exit_code=exit_code, stdout=stdout, events=events)
