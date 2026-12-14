"""Google Cloud Storage object store adapter (fake-gcs-server on :4443 in emulator mode)."""

from __future__ import annotations

import asyncio
import os
from datetime import UTC, datetime, timedelta
from typing import Any

from google.api_core.exceptions import NotFound
from google.cloud import storage  # type: ignore[attr-defined]

from ledgerguard.config import Settings, get_settings
from ledgerguard.telemetry import span


class GCSObjectStore:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        if self.settings.emulator_mode:
            os.environ.setdefault("STORAGE_EMULATOR_HOST", self.settings.storage_emulator_host)
            self._client = storage.Client.create_anonymous_client()
            self._client.project = self.settings.gcp_project_id
        else:
            self._client = storage.Client(project=self.settings.gcp_project_id)

    async def put_bytes(self, bucket: str, key: str, data: bytes, content_type: str = "application/json") -> str:
        with span("gcs.upload", {"gcs.bucket": bucket, "object.key": key}):
            blob = self._client.bucket(bucket).blob(key)
            await asyncio.to_thread(blob.upload_from_string, data, content_type=content_type)
        return f"gs://{bucket}/{key}"

    async def get_bytes(self, bucket: str, key: str) -> bytes:
        with span("gcs.download", {"gcs.bucket": bucket, "object.key": key}):
            blob = self._client.bucket(bucket).blob(key)
            data: bytes = await asyncio.to_thread(blob.download_as_bytes)
            return data

    async def list_keys(self, bucket: str, prefix: str = "") -> list[str]:
        with span("gcs.list", {"gcs.bucket": bucket}):
            return await asyncio.to_thread(lambda: [b.name for b in self._client.list_blobs(bucket, prefix=prefix)])

    async def health_check(self) -> bool:
        try:
            await asyncio.to_thread(lambda: list(self._client.list_buckets(max_results=1)))
            return True
        except Exception:  # noqa: BLE001
            return False

    async def bucket_exists(self, bucket: str) -> bool:
        try:
            await asyncio.to_thread(self._client.get_bucket, bucket)
            return True
        except NotFound:
            return False
        except Exception:  # noqa: BLE001 - fake-gcs returns generic errors for missing buckets
            return False

    async def ensure_bucket(self, bucket: str, *, worm: bool = False, retention_days: int = 0) -> None:
        if await self.bucket_exists(bucket):
            return

        def _create() -> None:
            b = self._client.bucket(bucket)
            if worm and retention_days and not self.settings.emulator_mode:
                b.retention_period = retention_days * 86400
            self._client.create_bucket(b)
            if worm and retention_days and not self.settings.emulator_mode:
                b.lock_retention_policy()
            if not worm:
                b.lifecycle_rules = [
                    {"action": {"type": "Delete"}, "condition": {"age": 30, "matchesPrefix": ["staging/"]}}
                ]
                try:
                    b.patch()
                except Exception as exc:  # noqa: BLE001 - lifecycle patch unsupported by some emulators
                    import logging

                    logging.getLogger("ledgerguard.gcs").info("lifecycle patch skipped: %s", exc)

        await asyncio.to_thread(_create)

    async def put_immutable(
        self, bucket: str, key: str, data: bytes, *, retention_days: int, content_type: str = "application/json"
    ) -> str:
        retain_until = datetime.now(UTC) + timedelta(days=retention_days)
        blob = self._client.bucket(bucket).blob(key)
        blob.metadata = {
            "retention_days": str(retention_days),
            "bucket_lock": "retention-policy",
            "retain_until": retain_until.isoformat(),
            "simulated": "true" if self.settings.emulator_mode else "false",
        }
        with span("gcs.upload_immutable", {"gcs.bucket": bucket, "object.key": key}):
            await asyncio.to_thread(blob.upload_from_string, data, content_type=content_type)
        return f"gs://{bucket}/{key}"


def _unused() -> Any:  # pragma: no cover
    return None
