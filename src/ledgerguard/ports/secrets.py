"""Secret store port."""

from __future__ import annotations

from typing import Protocol, runtime_checkable


@runtime_checkable
class SecretStorePort(Protocol):
    async def get_secret(self, name: str) -> str: ...
    async def health_check(self) -> bool: ...
    async def put_secret(self, name: str, value: str) -> None: ...
