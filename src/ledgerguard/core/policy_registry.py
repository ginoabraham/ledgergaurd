"""Versioned prompt and policy registry with SHA-256 tracking."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from ledgerguard.config import Settings, get_settings


def find_repo_root() -> Path:
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "pyproject.toml").exists():
            return parent
    return Path.cwd()


@dataclass(frozen=True)
class VersionedAsset:
    name: str
    version: str
    sha256: str
    content: str


@dataclass(frozen=True)
class PolicyMatrix:
    asset: VersionedAsset
    auto_post_limit_cents: int
    human_review_limit_cents: int
    match_tolerance_cents: int
    allowed_accounts: frozenset[int]
    agent_scopes: tuple[str, ...]
    max_usd_limit_cents: int

    @property
    def version(self) -> str:
        return self.asset.version

    @property
    def sha256(self) -> str:
        return self.asset.sha256


def _asset(path: Path, version: str) -> VersionedAsset:
    content = path.read_text()
    return VersionedAsset(
        name=path.name, version=version, sha256=hashlib.sha256(content.encode()).hexdigest(), content=content
    )


def load_prompt(settings: Settings | None = None) -> VersionedAsset:
    settings = settings or get_settings()
    path = find_repo_root() / settings.prompts_dir / settings.active_prompt
    if not path.exists():
        path = Path.cwd() / settings.prompts_dir / settings.active_prompt
    version = path.stem.split("_")[-1] if "_" in path.stem else "v1"
    return _asset(path, version)


def load_policy(settings: Settings | None = None) -> PolicyMatrix:
    settings = settings or get_settings()
    path = find_repo_root() / settings.policies_dir / settings.active_policy
    if not path.exists():
        path = Path.cwd() / settings.policies_dir / settings.active_policy
    asset = _asset(path, path.stem.split("_")[-1] if "_" in path.stem else "v1")
    data: dict[str, Any] = yaml.safe_load(asset.content) or {}
    return PolicyMatrix(
        asset=asset,
        auto_post_limit_cents=int(data.get("auto_post_limit_cents", settings.auto_post_limit_cents)),
        human_review_limit_cents=int(data.get("human_review_limit_cents", settings.human_review_limit_cents)),
        match_tolerance_cents=int(data.get("match_tolerance_cents", settings.match_tolerance_cents)),
        allowed_accounts=frozenset(int(a) for a in data.get("allowed_accounts", [])),
        agent_scopes=tuple(str(s) for s in data.get("agent_scopes", [])),
        max_usd_limit_cents=int(data.get("agent_max_usd_limit_cents", settings.auto_post_limit_cents)),
    )
