"""Azure Key Vault secret adapter with a local encrypted JSON fallback for emulator mode."""

from __future__ import annotations

import asyncio

from ledgerguard.adapters.local_secrets import LocalEncryptedSecretStore
from ledgerguard.config import Settings, get_settings
from ledgerguard.ports.secrets import SecretStorePort
from ledgerguard.telemetry import span


class KeyVaultSecretStore:
    def __init__(self, settings: Settings | None = None) -> None:
        from azure.identity import DefaultAzureCredential
        from azure.keyvault.secrets import SecretClient

        self.settings = settings or get_settings()
        self._client = SecretClient(vault_url=self.settings.azure_key_vault_url, credential=DefaultAzureCredential())

    @staticmethod
    def _name(name: str) -> str:
        return name.replace("/", "-").replace("_", "-")

    async def get_secret(self, name: str) -> str:
        with span("azure.keyvault.get_secret", {"secret.name": name}):
            secret = await asyncio.to_thread(self._client.get_secret, self._name(name))
            return str(secret.value or "")

    async def put_secret(self, name: str, value: str) -> None:
        await asyncio.to_thread(self._client.set_secret, self._name(name), value)

    async def health_check(self) -> bool:
        try:
            await asyncio.to_thread(lambda: next(iter(self._client.list_properties_of_secrets()), None))
            return True
        except Exception:  # noqa: BLE001
            return False


def build_azure_secret_store(settings: Settings | None = None) -> SecretStorePort:
    settings = settings or get_settings()
    if settings.emulator_mode or not settings.azure_key_vault_url:
        return LocalEncryptedSecretStore(settings)
    return KeyVaultSecretStore(settings)
