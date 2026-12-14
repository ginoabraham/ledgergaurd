from __future__ import annotations

import socket

import pytest
from fastapi.testclient import TestClient


def _up(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


def _emulator_ready() -> bool:
    import os

    provider = os.environ.get("CLOUD_PROVIDER", "aws")
    ports = {"aws": (4566,), "azure": (10000, 10001), "gcp": (4443, 8085)}.get(provider, (4566,))
    return _up(3000) and all(_up(port) for port in ports)


@pytest.mark.skipif(not _emulator_ready(), reason="TigerBeetle or the active cloud emulator is not running")
def test_health_metrics_and_runs(data_dir: object) -> None:
    from ledgerguard.api.main import app

    with TestClient(app) as client:
        assert client.get("/healthz").json() == {"status": "ok"}
        ready = client.get("/readyz")
        assert ready.status_code == 200, ready.text
        assert all(ready.json()["checks"].values())
        metrics = client.get("/metrics")
        assert metrics.status_code == 200
        assert "ledgerguard_http_requests_total" in metrics.text
        assert "ledgerguard_pending_approvals_gauge" in metrics.text
        runs = client.get("/runs")
        assert runs.status_code == 200 and "runs" in runs.json()
        assert client.get("/runs/does-not-exist").status_code == 404
        assert client.get("/approvals").status_code == 200
        assert client.post("/runs/does-not-exist/resume", json={"reviewer": "x"}).status_code == 404
        assert client.get("/security/events").status_code == 200
        assert client.get("/ledger/balances").status_code == 200
