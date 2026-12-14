"""GCP Secret Manager adapter with a local encrypted JSON fallback for emulator mode."""

from __future__ import annotations

import asyncio

from ledgerguard.adapters.local_secrets import LocalEncryptedSecretStore
from ledgerguard.config import Settings, get_settings
from ledgerguard.ports.secrets import SecretStorePort
from ledgerguard.telemetry import span


class GCPSecretManagerStore:
    def __init__(self, settings: Settings | None = None) -> None:
        from google.cloud import secretmanager

        self.settings = settings or get_settings()
        self._client = secretmanager.SecretManagerServiceClient()

    @staticmethod
    def _name(name: str) -> str:
        return name.replace("/", "-")

    async def get_secret(self, name: str) -> str:
        with span("gcp.secretmanager.access", {"secret.name": name}):
            path = f"projects/{self.settings.gcp_project_id}/secrets/{self._name(name)}/versions/latest"
            response = await asyncio.to_thread(self._client.access_secret_version, name=path)
            return str(response.payload.data.decode())

    async def put_secret(self, name: str, value: str) -> None:
        from google.api_core.exceptions import AlreadyExists

        parent = f"projects/{self.settings.gcp_project_id}"
        try:
            await asyncio.to_thread(
                self._client.create_secret,
                request={"parent": parent, "secret_id": self._name(name), "secret": {"replication": {"automatic": {}}}},
            )
        except AlreadyExists:
            pass
        await asyncio.to_thread(
            self._client.add_secret_version,
            request={"parent": f"{parent}/secrets/{self._name(name)}", "payload": {"data": value.encode()}},
        )

    async def health_check(self) -> bool:
        try:
            await asyncio.to_thread(
                lambda: next(
                    iter(self._client.list_secrets(request={"parent": f"projects/{self.settings.gcp_project_id}"})),
                    None,
                )
            )
            return True
        except Exception:  # noqa: BLE001
            return False


def build_gcp_secret_store(settings: Settings | None = None) -> SecretStorePort:
    settings = settings or get_settings()
    if settings.emulator_mode:
        return LocalEncryptedSecretStore(settings)
    return GCPSecretManagerStore(settings)
