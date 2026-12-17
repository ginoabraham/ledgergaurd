"""Local encrypted JSON / environment secret adapter used by Azure and GCP emulator modes."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ledgerguard.config import Settings, get_settings
from ledgerguard.domain.exceptions import ConfigurationError
from ledgerguard.telemetry import span


class LocalEncryptedSecretStore:
    """SecretStorePort backed by environment variables, falling back to an AES-GCM encrypted JSON file."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.path = Path(self.settings.local_secrets_path)
        self._key = hashlib.sha256(self.settings.local_secrets_key.encode()).digest()

    def _read_file(self) -> dict[str, str]:
        if not self.path.exists():
            return {}
        envelope = json.loads(self.path.read_text())
        plaintext = AESGCM(self._key).decrypt(
            base64.b64decode(envelope["nonce"]), base64.b64decode(envelope["ciphertext"]), b"ledgerguard-secrets"
        )
        data: dict[str, str] = json.loads(plaintext)
        return data

    def _write_file(self, data: dict[str, str]) -> None:
        nonce = os.urandom(12)
        ciphertext = AESGCM(self._key).encrypt(nonce, json.dumps(data).encode(), b"ledgerguard-secrets")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps({"nonce": base64.b64encode(nonce).decode(), "ciphertext": base64.b64encode(ciphertext).decode()})
        )
        os.chmod(self.path, 0o600)

    @staticmethod
    def _env_name(name: str) -> str:
        return "LEDGERGUARD_SECRET_" + "".join(ch if ch.isalnum() else "_" for ch in name).upper()

    async def get_secret(self, name: str) -> str:
        with span("secrets.get", {"secret.name": name}):
            env_value = os.environ.get(self._env_name(name))
            if env_value is not None:
                return env_value
            data = self._read_file()
            if name in data:
                return data[name]
            defaults = {
                self.settings.jwt_signing_key_secret: self.settings.local_jwt_signing_key,
                self.settings.audit_encryption_key_secret: self.settings.local_audit_encryption_key
                or f"{self.settings.local_jwt_signing_key}:audit",
            }
            if name in defaults:
                return defaults[name]
            raise ConfigurationError(f"secret {name!r} not found in local secret store")

    async def put_secret(self, name: str, value: str) -> None:
        data = self._read_file()
        data[name] = value
        self._write_file(data)

    async def health_check(self) -> bool:
        try:
            self._read_file()
            return True
        except Exception:  # noqa: BLE001
            return False
