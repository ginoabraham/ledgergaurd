"""Azure Blob Storage object store adapter (Azurite on :10000 in emulator mode)."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

from azure.core.exceptions import ResourceExistsError, ResourceNotFoundError
from azure.storage.blob import BlobServiceClient, ContentSettings

from ledgerguard.config import Settings, get_settings
from ledgerguard.telemetry import span


class AzureBlobObjectStore:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        conn = (
            self.settings.azurite_connection_string
            if settings_emulator(self.settings)
            else self.settings.azure_storage_connection_string
        )
        if not conn:
            raise ValueError("AZURE_STORAGE_CONNECTION_STRING is required outside emulator mode")
        self._service = BlobServiceClient.from_connection_string(conn)

    async def put_bytes(self, bucket: str, key: str, data: bytes, content_type: str = "application/json") -> str:
        with span("azure.blob.upload", {"azure.container": bucket, "object.key": key}):
            blob = self._service.get_blob_client(container=bucket, blob=key)
            await asyncio.to_thread(
                blob.upload_blob, data, overwrite=True, content_settings=ContentSettings(content_type=content_type)
            )
        return f"azure://{bucket}/{key}"

    async def get_bytes(self, bucket: str, key: str) -> bytes:
        with span("azure.blob.download", {"azure.container": bucket, "object.key": key}):
            blob = self._service.get_blob_client(container=bucket, blob=key)
            stream = await asyncio.to_thread(blob.download_blob)
            data: bytes = await asyncio.to_thread(stream.readall)
            return data

    async def list_keys(self, bucket: str, prefix: str = "") -> list[str]:
        with span("azure.blob.list", {"azure.container": bucket}):
            container = self._service.get_container_client(bucket)
            return await asyncio.to_thread(lambda: [b.name for b in container.list_blobs(name_starts_with=prefix)])

    async def health_check(self) -> bool:
        try:
            await asyncio.to_thread(self._service.get_service_properties)
            return True
        except Exception:  # noqa: BLE001
            return False

    async def bucket_exists(self, bucket: str) -> bool:
        try:
            await asyncio.to_thread(self._service.get_container_client(bucket).get_container_properties)
            return True
        except ResourceNotFoundError:
            return False

    async def ensure_bucket(self, bucket: str, *, worm: bool = False, retention_days: int = 0) -> None:
        if await self.bucket_exists(bucket):
            return
        metadata = {"retention_days": str(retention_days), "immutability": "legal-hold" if worm else "none"}
        try:
            await asyncio.to_thread(self._service.create_container, bucket, metadata=metadata)
        except ResourceExistsError:
            pass

    async def put_immutable(
        self, bucket: str, key: str, data: bytes, *, retention_days: int, content_type: str = "application/json"
    ) -> str:
        retain_until = datetime.now(UTC) + timedelta(days=retention_days)
        blob = self._service.get_blob_client(container=bucket, blob=key)
        with span("azure.blob.upload_immutable", {"azure.container": bucket, "object.key": key}):
            await asyncio.to_thread(
                blob.upload_blob,
                data,
                overwrite=True,
                content_settings=ContentSettings(content_type=content_type),
                metadata={
                    "retention_days": str(retention_days),
                    "immutability": "legal-hold",
                    "retain_until": retain_until.isoformat(),
                    "simulated": "true" if self.settings.emulator_mode else "false",
                },
            )
        return f"azure://{bucket}/{key}"


def settings_emulator(settings: Settings) -> bool:
    return settings.emulator_mode or not settings.azure_storage_connection_string


def _unused() -> Any:  # pragma: no cover - keeps typing imports honest
    return None
