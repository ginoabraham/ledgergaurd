"""Allowlisted process execution. No shell, no network tools."""

from __future__ import annotations

import subprocess
from pathlib import Path

from enterprise_ai_security.exceptions import SandboxError

DEFAULT_ALLOWLIST = frozenset({"python3", "pytest"})


class ExecutionSandbox:
    def __init__(self, allowlist: frozenset[str] | None = None, *, timeout_seconds: int = 10) -> None:
        self._allowlist = allowlist or DEFAULT_ALLOWLIST
        self._timeout_seconds = timeout_seconds

    def run(self, argv: list[str], *, cwd: Path | None = None) -> str:
        if not argv:
            raise SandboxError("empty command")
        executable = Path(argv[0]).name
        if executable not in self._allowlist:
            raise SandboxError(f"command {executable} is not allowlisted")
        if any(token in {";", "|", "&", ">", "<", "`"} or "$(" in token for token in argv):
            raise SandboxError("shell metacharacters are denied")
        try:
            completed = subprocess.run(  # noqa: S603
                argv,
                cwd=cwd,
                check=False,
                capture_output=True,
                text=True,
                timeout=self._timeout_seconds,
                shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise SandboxError("sandboxed command timed out") from exc
        if completed.returncode != 0:
            raise SandboxError(completed.stderr.strip() or "sandboxed command failed")
        return completed.stdout
