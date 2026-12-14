"""Shared fixtures. Integration tests use the AWS emulator (moto) plus a local TigerBeetle."""

from __future__ import annotations

import os
import socket
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import pytest

os.environ.setdefault("CLOUD_PROVIDER", "aws")
os.environ.setdefault("EMULATOR_MODE", "true")
os.environ.setdefault("LLM_MODE", "mock")
os.environ.setdefault("AWS_ENDPOINT_URL", "http://127.0.0.1:4566")


def _port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


def tigerbeetle_available() -> bool:
    return _port_open(3000)


@pytest.fixture
def data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("RUNTIME_DB_PATH", str(tmp_path / "runtime.db"))
    monkeypatch.setenv("DUCKDB_PATH", str(tmp_path / "erp.duckdb"))
    from ledgerguard.config import reset_settings_cache

    reset_settings_cache()
    yield tmp_path
    reset_settings_cache()


@pytest.fixture
async def engine(data_dir: Path) -> AsyncIterator[object]:
    if not tigerbeetle_available():
        pytest.skip("TigerBeetle is not running on :3000")
    from ledgerguard.adapters.factory import build_adapters, prepare_resources
    from ledgerguard.config import get_settings
    from ledgerguard.core.agent import ReconciliationEngine
    from ledgerguard.core.checkpointer import RuntimeStore
    from ledgerguard.core.erp import ERPStore
    from ledgerguard.core.policy_registry import load_policy, load_prompt
    from ledgerguard.seed_data import ERP_SEED

    settings = get_settings()
    adapters = build_adapters(settings)
    if not await adapters.object_store.health_check():
        pytest.skip("active cloud emulator is not running")
    await prepare_resources(adapters, settings)
    store = RuntimeStore(settings=settings)
    erp = ERPStore(settings=settings)
    erp.load_seed(ERP_SEED)
    eng = ReconciliationEngine(
        adapters=adapters,
        store=store,
        erp=erp,
        settings=settings,
        prompt=load_prompt(settings),
        policy=load_policy(settings),
    )
    await eng.configure_secrets()
    await adapters.ledger.ensure_accounts()
    eng.store_ref = store  # type: ignore[attr-defined]
    yield eng
    await adapters.ledger.close()
    store.close()
    erp.close()
