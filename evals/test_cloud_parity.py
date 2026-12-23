"""Cloud parity checks and the import-boundary linter."""

from __future__ import annotations

import ast
import os
import socket
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parent.parent / "src" / "ledgerguard"
CLOUD_PREFIXES = ("boto3", "botocore", "azure", "google")
ALLOWED_DIRS = {SRC / "adapters" / "aws", SRC / "adapters" / "azure", SRC / "adapters" / "gcp"}


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text())
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def test_cloud_sdks_only_imported_inside_provider_adapters() -> None:
    violations: list[str] = []
    for path in SRC.rglob("*.py"):
        if any(allowed in path.parents for allowed in ALLOWED_DIRS):
            continue
        for name in _imports(path):
            if name.split(".")[0] in CLOUD_PREFIXES:
                violations.append(f"{path.relative_to(SRC)} imports {name}")
    assert not violations, violations


def test_business_logic_never_imports_provider_adapters_directly() -> None:
    violations: list[str] = []
    for package in ("domain", "core", "ports"):
        for path in (SRC / package).rglob("*.py"):
            for name in _imports(path):
                if name.startswith(
                    ("ledgerguard.adapters.aws", "ledgerguard.adapters.azure", "ledgerguard.adapters.gcp")
                ):
                    violations.append(f"{path.name} imports {name}")
                if name.split(".")[0] in CLOUD_PREFIXES:
                    violations.append(f"{path.name} imports {name}")
    assert not violations, violations


def test_ports_are_runtime_protocols() -> None:
    from ledgerguard.ports import LedgerPort, LLMPort, MessageQueuePort, ObjectStorePort, SecretStorePort

    for port in (ObjectStorePort, MessageQueuePort, SecretStorePort, LedgerPort, LLMPort):
        assert getattr(port, "_is_runtime_protocol", False)


def _up(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


PROVIDER_PORTS = {"aws": [4566], "azure": [10000, 10001], "gcp": [4443, 8085]}


@pytest.mark.parametrize("provider", ["aws", "azure", "gcp"])
async def test_provider_adapters_roundtrip(provider: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    if not all(_up(p) for p in PROVIDER_PORTS[provider]):
        pytest.skip(f"{provider} emulator not running")
    monkeypatch.setenv("CLOUD_PROVIDER", provider)
    monkeypatch.setenv("EMULATOR_MODE", "true")
    monkeypatch.setenv("LOCAL_SECRETS_PATH", str(tmp_path / "secrets.json"))
    from ledgerguard.adapters.factory import build_adapters, prepare_resources, verify_resources
    from ledgerguard.config import Settings

    settings = Settings(cloud_provider=provider, emulator_mode=True, local_secrets_path=str(tmp_path / "secrets.json"))  # type: ignore[arg-type]
    adapters = build_adapters(settings)
    await prepare_resources(adapters, settings)
    await verify_resources(adapters, settings)
    key = f"parity/{provider}-{os.getpid()}.json"
    await adapters.object_store.put_bytes(settings.invoices_bucket, key, b'{"ok": true}')
    assert await adapters.object_store.get_bytes(settings.invoices_bucket, key) == b'{"ok": true}'
    assert key in await adapters.object_store.list_keys(settings.invoices_bucket, "parity/")
    assert await adapters.object_store.health_check()
    assert await adapters.queue.health_check()
    assert await adapters.secrets.health_check()
    secret = await adapters.secrets.get_secret(settings.jwt_signing_key_secret)
    assert secret

    # Drain anything left over, then verify publish/receive/ack and trace propagation.
    for stale in await adapters.queue.drain(settings.jobs_queue, max_messages=500):
        await adapters.queue.ack(settings.jobs_queue, stale.receipt_handle)
    from ledgerguard.telemetry import span

    with span("parity.publish"):
        await adapters.queue.publish(
            settings.jobs_queue, {"invoice_id": "PARITY", "provider": provider}, dedup_id=f"parity-{provider}"
        )
    received = await adapters.queue.receive(settings.jobs_queue, max_messages=5, wait_seconds=5)
    assert received, "published message was not received"
    message = received[0]
    assert message.payload["provider"] == provider
    assert message.attributes.get("dedup_id") == f"parity-{provider}"
    assert message.attributes.get("traceparent", "").startswith("00-")
    await adapters.queue.ack(settings.jobs_queue, message.receipt_handle)
    await adapters.ledger.close()


@pytest.mark.parametrize("provider", ["aws", "azure", "gcp"])
def test_factory_binds_emulator_environment(provider: str, monkeypatch: pytest.MonkeyPatch) -> None:
    from ledgerguard.adapters.factory import configure_emulator_environment
    from ledgerguard.config import Settings

    for var in ("AWS_ENDPOINT_URL", "AZURITE_CONNECTION_STRING", "STORAGE_EMULATOR_HOST", "PUBSUB_EMULATOR_HOST"):
        monkeypatch.delenv(var, raising=False)
    settings = Settings(cloud_provider=provider, emulator_mode=True)  # type: ignore[arg-type]
    configure_emulator_environment(settings)
    if provider == "aws":
        assert os.environ["AWS_ENDPOINT_URL"].endswith(":4566")
    elif provider == "azure":
        assert "10000" in os.environ["AZURITE_CONNECTION_STRING"]
    else:
        assert os.environ["PUBSUB_EMULATOR_HOST"].endswith(":8085")
        assert os.environ["STORAGE_EMULATOR_HOST"].endswith(":4443")
