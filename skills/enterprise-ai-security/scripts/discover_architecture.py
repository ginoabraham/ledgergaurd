"""Discover a coarse architecture inventory from a project tree."""

from __future__ import annotations

import argparse
from pathlib import Path

MARKERS = {
    "models": ("openai", "anthropic", "claude", "gemini", "llm", "model"),
    "agents": ("agent", "langgraph", "crewai", "autogen"),
    "tools": ("mcp", "tool", "fastmcp"),
    "data": ("rag", "vector", "postgres", "sqlite", "s3"),
    "identity": ("jwt", "spiffe", "oauth", "oidc"),
}


IGNORED_DIRS = frozenset({"node_modules", "venv", "dist", "build", "__pycache__", "site-packages"})


def scan(root: Path) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {key: [] for key in MARKERS}
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        rel_path = path.relative_to(root)
        if any(part.startswith(".") or part in IGNORED_DIRS for part in rel_path.parts):
            continue
        if path.suffix.lower() not in {".py", ".md", ".yml", ".yaml", ".json", ".ts", ".js"}:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore").lower()
        relative = str(rel_path)
        for category, needles in MARKERS.items():
            if any(needle in text or needle in relative.lower() for needle in needles):
                found[category].append(relative)
    return found


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("root", nargs="?", default=".")
    args = parser.parse_args()
    inventory = scan(Path(args.root).resolve())
    for category, paths in inventory.items():
        print(f"## {category}")
        for item in sorted(set(paths))[:50]:
            print(f"- {item}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
