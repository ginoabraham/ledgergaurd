"""AWS Secrets Manager adapter."""

from __future__ import annotations

import asyncio

import boto3
from botocore.exceptions import ClientError

from ledgerguard.adapters.aws.s3_store import aws_client_kwargs
from ledgerguard.config import Settings, get_settings
from ledgerguard.domain.exceptions import ConfigurationError
from ledgerguard.telemetry import span


class SecretsManagerStore:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self._client = boto3.client("secretsmanager", **aws_client_kwargs(self.settings))

    async def get_secret(self, name: str) -> str:
        with span("secretsmanager.get_secret_value", {"secret.name": name}):
            try:
                response = await asyncio.to_thread(self._client.get_secret_value, SecretId=name)
            except ClientError as exc:
                if self.settings.emulator_mode:
                    defaults = {
                        self.settings.jwt_signing_key_secret: self.settings.local_jwt_signing_key,
                        self.settings.audit_encryption_key_secret: self.settings.local_audit_encryption_key
                        or f"{self.settings.local_jwt_signing_key}:audit",
                    }
                    if name in defaults:
                        return defaults[name]
                raise ConfigurationError(
                    f"secret {name!r} unavailable: {exc.response.get('Error', {}).get('Code')}"
                ) from exc
            return str(response.get("SecretString", ""))

    async def put_secret(self, name: str, value: str) -> None:
        try:
            await asyncio.to_thread(self._client.create_secret, Name=name, SecretString=value)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ResourceExistsException":
                await asyncio.to_thread(self._client.put_secret_value, SecretId=name, SecretString=value)
            else:
                raise

    async def health_check(self) -> bool:
        try:
            await asyncio.to_thread(self._client.list_secrets, MaxResults=1)
            return True
        except Exception:  # noqa: BLE001
            return False
