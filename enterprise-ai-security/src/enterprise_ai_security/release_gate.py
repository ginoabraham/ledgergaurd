"""Development-time release gate. Mandatory files and security tests must pass."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REQUIRED_PATHS = (
    "LICENSE",
    "NOTICE",
    "ATTRIBUTION.md",
    "THIRD_PARTY_NOTICES.md",
    "AGENTS.md",
    "SECURITY.md",
    "skills/enterprise-ai-security/SKILL.md",
    "policies/tool-allowlist.yaml",
    "policies/agent-authorization.rego",
    "governance/control-matrix.yaml",
    "governance/risk-register.yaml",
)


def check_required_files(root: Path) -> list[str]:
    missing = [path for path in REQUIRED_PATHS if not (root / path).exists()]
    license_text = (root / "LICENSE").read_text(encoding="utf-8") if (root / "LICENSE").exists() else ""
    if "NOT FOR CLAUDE" not in license_text:
        missing.append("LICENSE missing NOT FOR CLAUDE marking")
    return missing


def run_security_tests(root: Path) -> int:
    completed = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "pytest", "tests", "security-tests", "-q"],
        cwd=root,
        check=False,
    )
    return completed.returncode


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    missing = check_required_files(root)
    if missing:
        print("release gate failed; missing:")
        for item in missing:
            print(f"  - {item}")
        return 1
    return run_security_tests(root)


if __name__ == "__main__":
    raise SystemExit(main())
