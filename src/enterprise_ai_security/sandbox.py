"""Allowlisted process execution with scrubbed environment, timeout, and output bounds."""

from __future__ import annotations

import os
import shutil
import signal
import stat
import subprocess
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import IO, Any

from enterprise_ai_security.exceptions import SandboxError
from enterprise_ai_security.guardrails import redact_secrets

DEFAULT_ALLOWLIST: frozenset[str] = frozenset()
DEFAULT_MAX_OUTPUT_BYTES = 1_048_576
_MAX_ERROR_CHARS = 500
_SAFE_ENV_KEYS = ("LANG", "LC_ALL")


def _kill_process_tree(proc: subprocess.Popen[bytes]) -> None:
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            return
        except (ProcessLookupError, PermissionError, OSError):
            pass
    try:
        proc.kill()
    except OSError:
        pass


def validate_argv(argv: Any) -> list[str]:
    if isinstance(argv, (str, bytes)) or not isinstance(argv, Sequence):
        raise SandboxError("argv must be a list or tuple of strings")
    items = list(argv)
    if not items:
        raise SandboxError("empty command")
    validated: list[str] = []
    for index, item in enumerate(items):
        if not isinstance(item, str) or "\x00" in item:
            raise SandboxError("argv entries must be strings without null bytes")
        if index == 0 and not item.strip():
            raise SandboxError("empty command")
        validated.append(item)
    return validated


def _read_bounded(
    stream: IO[bytes],
    limit: int,
    out: list[bytes],
    overflow: list[bool],
    proc: subprocess.Popen[bytes],
) -> None:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = stream.read(min(8192, limit + 1 - total))
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            overflow[0] = True
            _kill_process_tree(proc)
            break
        chunks.append(chunk)
    out.append(b"".join(chunks))


class ExecutionSandbox:
    def __init__(
        self,
        allowlist: frozenset[str] | None = None,
        *,
        timeout_seconds: int = 10,
        allowed_cwds: frozenset[Path] | None = None,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    ) -> None:
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be a positive integer")
        if isinstance(max_output_bytes, bool) or not isinstance(max_output_bytes, int) or max_output_bytes <= 0:
            raise ValueError("max_output_bytes must be a positive integer")
        self._allowlist = DEFAULT_ALLOWLIST if allowlist is None else allowlist
        self._timeout_seconds = timeout_seconds
        self._max_output_bytes = max_output_bytes
        self._allowed_cwds: frozenset[Path] | None = (
            frozenset(path.resolve() for path in allowed_cwds) if allowed_cwds is not None else None
        )

    def _safe_path_env(self) -> str:
        raw_path = os.environ.get("PATH", "")
        safe_dirs: list[str] = []
        for entry in raw_path.split(os.pathsep):
            if not entry or entry == ".":
                continue
            path = Path(entry)
            if not path.is_absolute():
                continue
            try:
                mode = path.stat().st_mode
            except OSError:
                continue
            if mode & stat.S_IWOTH:
                continue
            safe_dirs.append(entry)
        return os.pathsep.join(safe_dirs)

    def _safe_env(self) -> dict[str, str]:
        env = {"PATH": self._safe_path_env()}
        for key in _SAFE_ENV_KEYS:
            value = os.environ.get(key)
            if value is not None:
                env[key] = value
        return env

    def validate_cwd(self, cwd: Path | None) -> Path | None:
        if cwd is None:
            return None
        if not isinstance(cwd, Path):
            raise SandboxError("cwd must be a pathlib.Path")
        if self._allowed_cwds is None:
            raise SandboxError("cwd override is not allowed")
        resolved = cwd.resolve()
        if not any(resolved == base or resolved.is_relative_to(base) for base in self._allowed_cwds):
            raise SandboxError("cwd is not allowed")
        if not resolved.is_dir():
            raise SandboxError("cwd does not exist")
        return resolved

    def _resolve(self, argv0: str) -> str:
        if argv0 in self._allowlist and Path(argv0).is_absolute():
            canonical = Path(argv0).resolve()
            if not canonical.is_file() or not os.access(canonical, os.X_OK):
                raise SandboxError(f"command {argv0} is not available")
            return str(canonical)
        name = Path(argv0).name
        if name not in self._allowlist:
            raise SandboxError(f"command {name} is not allowlisted")
        located = shutil.which(name, path=self._safe_path_env())
        if located is None:
            raise SandboxError(f"command {name} is not available")
        canonical = Path(located).resolve()
        if Path(argv0).is_absolute() or "/" in argv0 or "\\" in argv0:
            requested = Path(argv0).resolve()
            if requested != canonical:
                raise SandboxError("executable path does not match the allowlisted command")
        return str(canonical)

    def run(self, argv: Sequence[str], *, cwd: Path | None = None) -> str:
        validated = validate_argv(argv)
        executable = self._resolve(validated[0])
        safe_cwd = self.validate_cwd(cwd)
        try:
            proc = subprocess.Popen(  # noqa: S603
                [executable, *validated[1:]],
                cwd=safe_cwd,
                env=self._safe_env(),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=(os.name == "posix"),
                shell=False,
            )
        except OSError as exc:
            raise SandboxError("sandboxed command could not start") from exc

        assert proc.stdout is not None and proc.stderr is not None
        stdout_buf: list[bytes] = []
        stderr_buf: list[bytes] = []
        stdout_overflow = [False]
        stderr_overflow = [False]
        t_out = threading.Thread(
            target=_read_bounded,
            args=(proc.stdout, self._max_output_bytes, stdout_buf, stdout_overflow, proc),
            daemon=True,
        )
        t_err = threading.Thread(
            target=_read_bounded,
            args=(proc.stderr, self._max_output_bytes, stderr_buf, stderr_overflow, proc),
            daemon=True,
        )
        t_out.start()
        t_err.start()
        try:
            proc.wait(timeout=self._timeout_seconds)
        except subprocess.TimeoutExpired as exc:
            _kill_process_tree(proc)
            proc.wait()
            raise SandboxError("sandboxed command timed out") from exc
        finally:
            t_out.join(timeout=1.0)
            t_err.join(timeout=1.0)
            if not t_out.is_alive():
                try:
                    proc.stdout.close()
                except (OSError, ValueError):
                    pass
            if not t_err.is_alive():
                try:
                    proc.stderr.close()
                except (OSError, ValueError):
                    pass

        if stdout_overflow[0] or stderr_overflow[0]:
            raise SandboxError("sandboxed command output exceeded limit")
        stdout_text = (stdout_buf[0] if stdout_buf else b"").decode("utf-8", errors="replace")
        stderr_text = (stderr_buf[0] if stderr_buf else b"").decode("utf-8", errors="replace")
        if proc.returncode != 0:
            sanitized = redact_secrets(stderr_text.strip())[:_MAX_ERROR_CHARS]
            raise SandboxError(sanitized or "sandboxed command failed")
        return stdout_text
