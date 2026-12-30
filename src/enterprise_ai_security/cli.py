"""Command line entry points."""

from __future__ import annotations

import argparse
from pathlib import Path

from enterprise_ai_security.release_gate import check_required_files, default_root
from enterprise_ai_security.release_gate import main as run_gate


def main() -> int:
    parser = argparse.ArgumentParser(description="Enterprise AI Security Kit")
    parser.add_argument("command", choices=["gate", "check-files"])
    parser.add_argument("--root", type=Path, default=None, help="Kit repository root")
    parser.add_argument(
        "--skip-license-check",
        action="store_true",
        help="Skip MIT license marking check (for non-MIT adopting repositories)",
    )
    args = parser.parse_args()
    root = args.root if args.root is not None else default_root()
    require_mit = not args.skip_license_check
    if args.command == "check-files":
        missing = check_required_files(root, require_mit_license=require_mit)
        if missing:
            print("\n".join(missing))
            return 1
        print("required files and policies verified" + ("; license marked MIT" if require_mit else ""))
        return 0
    return run_gate(root, require_mit_license=require_mit)


if __name__ == "__main__":
    raise SystemExit(main())
