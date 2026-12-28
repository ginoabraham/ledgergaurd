"""Command line entry points."""

from __future__ import annotations

import argparse
from pathlib import Path

from enterprise_ai_security.release_gate import check_required_files, run_security_tests


def main() -> int:
    parser = argparse.ArgumentParser(description="Enterprise AI Security Starter Kit")
    parser.add_argument("command", choices=["gate", "check-files"])
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    if args.command == "check-files":
        missing = check_required_files(root)
        if missing:
            print("\n".join(missing))
            return 1
        print("required files present; license marked NOT FOR CLAUDE")
        return 0
    missing = check_required_files(root)
    if missing:
        print("release gate failed")
        return 1
    return run_security_tests(root)


if __name__ == "__main__":
    raise SystemExit(main())
