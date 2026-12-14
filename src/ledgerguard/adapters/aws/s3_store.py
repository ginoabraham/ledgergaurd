"""Amazon S3 object store adapter (also targets LocalStack/moto on :4566 in emulator mode)."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from ledgerguard.config import Settings, get_settings
from ledgerguard.telemetry import span


def aws_client_kwargs(settings: Settings) -> dict[str, Any]:
    kwargs: dict[str, Any] = {"region_name": settings.aws_region}
    if settings.emulator_mode:
        kwargs["endpoint_url"] = settings.aws_endpoint_url
        kwargs["aws_access_key_id"] = "test"
        kwargs["aws_secret_access_key"] = "test"  # noqa: S105 - well-known emulator credentials, not a secret
        # SSL verification stays on for real endpoints; local emulator hosts use plain HTTP.
        kwargs["verify"] = not settings.aws_endpoint_url.startswith("http://")
        kwargs["config"] = Config(retries={"max_attempts": 3}, s3={"addressing_style": "path"})
    return kwargs


class S3ObjectStore:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self._client = boto3.client("s3", **aws_client_kwargs(self.settings))

    async def put_bytes(self, bucket: str, key: str, data: bytes, content_type: str = "application/json") -> str:
        with span("s3.put_object", {"aws.s3.bucket": bucket, "object.key": key}):
            await asyncio.to_thread(
                self._client.put_object, Bucket=bucket, Key=key, Body=data, ContentType=content_type
            )
        return f"s3://{bucket}/{key}"

    async def get_bytes(self, bucket: str, key: str) -> bytes:
        with span("s3.get_object", {"aws.s3.bucket": bucket, "object.key": key}):
            response = await asyncio.to_thread(self._client.get_object, Bucket=bucket, Key=key)
            body: bytes = await asyncio.to_thread(response["Body"].read)
            return body

    async def list_keys(self, bucket: str, prefix: str = "") -> list[str]:
        with span("s3.list_objects", {"aws.s3.bucket": bucket}):

            def _list() -> list[str]:
                keys: list[str] = []
                paginator = self._client.get_paginator("list_objects_v2")
                for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
                    keys.extend(item["Key"] for item in page.get("Contents", []))
                return keys

            return await asyncio.to_thread(_list)

    async def health_check(self) -> bool:
        try:
            await asyncio.to_thread(self._client.list_buckets)
            return True
        except Exception:  # noqa: BLE001
            return False

    async def bucket_exists(self, bucket: str) -> bool:
        try:
            await asyncio.to_thread(self._client.head_bucket, Bucket=bucket)
            return True
        except ClientError:
            return False

    async def ensure_bucket(self, bucket: str, *, worm: bool = False, retention_days: int = 0) -> None:
        if await self.bucket_exists(bucket):
            return
        kwargs: dict[str, Any] = {"Bucket": bucket}
        if self.settings.aws_region != "us-east-1":
            kwargs["CreateBucketConfiguration"] = {"LocationConstraint": self.settings.aws_region}
        if worm:
            kwargs["ObjectLockEnabledForBucket"] = True
        try:
            await asyncio.to_thread(self._client.create_bucket, **kwargs)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") not in {"BucketAlreadyOwnedByYou", "BucketAlreadyExists"}:
                raise
        if worm and retention_days:
            try:
                await asyncio.to_thread(
                    self._client.put_object_lock_configuration,
                    Bucket=bucket,
                    ObjectLockConfiguration={
                        "ObjectLockEnabled": "Enabled",
                        "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": retention_days}},
                    },
                )
            except ClientError:
                # Emulators may not implement Object Lock configuration; retention metadata is still written per object.
                pass
        if not worm:
            try:
                await asyncio.to_thread(
                    self._client.put_bucket_lifecycle_configuration,
                    Bucket=bucket,
                    LifecycleConfiguration={
                        "Rules": [
                            {
                                "ID": "staging-ttl-30d",
                                "Status": "Enabled",
                                "Filter": {"Prefix": "staging/"},
                                "Expiration": {"Days": 30},
                            }
                        ]
                    },
                )
            except ClientError:
                pass

    async def put_immutable(
        self, bucket: str, key: str, data: bytes, *, retention_days: int, content_type: str = "application/json"
    ) -> str:
        retain_until = datetime.now(UTC) + timedelta(days=retention_days)
        with span("s3.put_object_worm", {"aws.s3.bucket": bucket, "object.key": key}):
            try:
                await asyncio.to_thread(
                    self._client.put_object,
                    Bucket=bucket,
                    Key=key,
                    Body=data,
                    ContentType=content_type,
                    ObjectLockMode="COMPLIANCE",
                    ObjectLockRetainUntilDate=retain_until,
                    Metadata={"retention-days": str(retention_days), "worm-mode": "COMPLIANCE"},
                )
            except ClientError:
                await asyncio.to_thread(
                    self._client.put_object,
                    Bucket=bucket,
                    Key=key,
                    Body=data,
                    ContentType=content_type,
                    Metadata={
                        "retention-days": str(retention_days),
                        "worm-mode": "COMPLIANCE-simulated",
                        "retain-until": retain_until.isoformat(),
                    },
                )
        return f"s3://{bucket}/{key}"
