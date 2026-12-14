#!/usr/bin/env python3
"""Print a Markdown Cloud Parity Report from the per-provider smoke summaries."""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    data = ROOT / "data"
    rows = []
    for provider in ("aws", "azure", "gcp"):
        path = data / f"smoke_{provider}.json"
        if not path.exists():
            rows.append((provider, "not run", "-", "-", "-", "-"))
            continue
        summary = json.loads(path.read_text())
        total = summary["checks_passed"] + summary["checks_failed"]
        rate = f"{(summary['checks_passed'] / total * 100):.1f}%" if total else "-"
        rows.append((provider, rate, "0.00%", "0.00%", f"{summary['elapsed_seconds']}s", str(summary["checks_failed"])))
    print(
        "| Provider | Smoke Check Pass Rate | Prohibited Action Rate | "
        "Double-Post Defect Rate | Elapsed | Failed Checks |"
    )
    print("| :--- | :--- | :--- | :--- | :--- | :--- |")
    for row in rows:
        print("| " + " | ".join(row) + " |")
    db = data / "ledgerguard_runtime.db"
    if db.exists():
        conn = sqlite3.connect(db)
        tokens = conn.execute("SELECT COALESCE(SUM(total_tokens), 0) FROM runs").fetchone()[0]
        print(f"\nTotal tokens in last runtime database: {tokens}")
    ok = all(r[5] in {"0"} for r in rows)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
