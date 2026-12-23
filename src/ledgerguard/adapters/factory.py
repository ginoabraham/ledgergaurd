"""Provider factory: resolves AWS / Azure / GCP adapters from runtime configuration."""

from __future__ import annotations

import os
from dataclasses import dataclass

from ledgerguard.adapters.ledger_tb import TigerBeetleLedger
from ledgerguard.adapters.llm_claude import ClaudeLLMAdapter, MockLLMAdapter
from ledgerguard.config import Settings, get_settings
from ledgerguard.core.checkpointer import RETENTION_DAYS_7Y
from ledgerguard.domain.exceptions import ConfigurationError, ResourceMissingError
from ledgerguard.ports.ledger import LedgerPort
from ledgerguard.ports.llm import LLMPort
from ledgerguard.ports.queue import MessageQueuePort
from ledgerguard.ports.secrets import SecretStorePort
from ledgerguard.ports.storage import ObjectStorePort
from ledgerguard.telemetry import get_logger

log = get_logger("ledgerguard.factory")


@dataclass
class AdapterBundle:
    provider: str
    object_store: ObjectStorePort
    queue: MessageQueuePort
    secrets: SecretStorePort
    ledger: LedgerPort
    llm: LLMPort


def configure_emulator_environment(settings: Settings) -> None:
    """Bind SDK endpoints to local emulator hosts when EMULATOR_MODE=true."""
    if not settings.emulator_mode:
        return
    if settings.cloud_provider == "aws":
        os.environ.setdefault("AWS_ENDPOINT_URL", settings.aws_endpoint_url)
        os.environ.setdefault("AWS_ACCESS_KEY_ID", "test")
        os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "test")
        os.environ.setdefault("AWS_DEFAULT_REGION", settings.aws_region)
    elif settings.cloud_provider == "azure":
        os.environ.setdefault("AZURITE_CONNECTION_STRING", settings.azurite_connection_string)
    elif settings.cloud_provider == "gcp":
        os.environ.setdefault("STORAGE_EMULATOR_HOST", settings.storage_emulator_host)
        os.environ.setdefault("PUBSUB_EMULATOR_HOST", settings.pubsub_emulator_host)


def build_object_store(settings: Settings) -> ObjectStorePort:
    if settings.cloud_provider == "aws":
        from ledgerguard.adapters.aws.s3_store import S3ObjectStore

        return S3ObjectStore(settings)
    if settings.cloud_provider == "azure":
        from ledgerguard.adapters.azure.blob_store import AzureBlobObjectStore

        return AzureBlobObjectStore(settings)
    if settings.cloud_provider == "gcp":
        from ledgerguard.adapters.gcp.gcs_store import GCSObjectStore

        return GCSObjectStore(settings)
    raise ConfigurationError(f"unsupported CLOUD_PROVIDER {settings.cloud_provider!r}")


def build_queue(settings: Settings) -> MessageQueuePort:
    if settings.cloud_provider == "aws":
        from ledgerguard.adapters.aws.sqs_queue import SQSMessageQueue

        return SQSMessageQueue(settings)
    if settings.cloud_provider == "azure":
        from ledgerguard.adapters.azure.queue_store import AzureQueueMessageQueue

        return AzureQueueMessageQueue(settings)
    if settings.cloud_provider == "gcp":
        from ledgerguard.adapters.gcp.pubsub_queue import PubSubMessageQueue

        return PubSubMessageQueue(settings)
    raise ConfigurationError(f"unsupported CLOUD_PROVIDER {settings.cloud_provider!r}")


def build_secrets(settings: Settings) -> SecretStorePort:
    if settings.cloud_provider == "aws":
        from ledgerguard.adapters.aws.secrets_manager import SecretsManagerStore

        return SecretsManagerStore(settings)
    if settings.cloud_provider == "azure":
        from ledgerguard.adapters.azure.keyvault_or_local import build_azure_secret_store

        return build_azure_secret_store(settings)
    if settings.cloud_provider == "gcp":
        from ledgerguard.adapters.gcp.secret_manager import build_gcp_secret_store

        return build_gcp_secret_store(settings)
    raise ConfigurationError(f"unsupported CLOUD_PROVIDER {settings.cloud_provider!r}")


def build_llm(settings: Settings, secrets_value: str | None = None) -> LLMPort:
    if settings.llm_mode == "mock":
        return MockLLMAdapter(settings)
    api_key = secrets_value or os.environ.get("ANTHROPIC_API_KEY", "")
    if not api_key:
        raise ConfigurationError("LLM_MODE=claude requires an Anthropic API key")
    return ClaudeLLMAdapter(api_key, settings)


def build_adapters(settings: Settings | None = None, *, ledger: LedgerPort | None = None) -> AdapterBundle:
    settings = settings or get_settings()
    configure_emulator_environment(settings)
    return AdapterBundle(
        provider=settings.cloud_provider,
        object_store=build_object_store(settings),
        queue=build_queue(settings),
        secrets=build_secrets(settings),
        ledger=ledger or TigerBeetleLedger(settings),
        llm=build_llm(settings),
    )


async def bootstrap_resources(bundle: AdapterBundle, settings: Settings | None = None) -> None:
    """Idempotently create buckets/containers, queues, and baseline secrets (emulator mode)."""
    settings = settings or get_settings()
    for bucket, worm in (
        (settings.invoices_bucket, False),
        (settings.artifacts_bucket, False),
        (settings.audit_bucket, True),
    ):
        await bundle.object_store.ensure_bucket(bucket, worm=worm, retention_days=RETENTION_DAYS_7Y if worm else 0)
    await bundle.queue.ensure_queue(settings.jobs_queue)
    await bundle.queue.ensure_queue(settings.dlq_queue)
    if settings.cloud_provider == "aws":
        await bundle.secrets.put_secret(settings.jwt_signing_key_secret, settings.local_jwt_signing_key)
        await bundle.secrets.put_secret(
            settings.audit_encryption_key_secret,
            settings.local_audit_encryption_key or f"{settings.local_jwt_signing_key}:audit",
        )
    log.info("resources_bootstrapped", provider=bundle.provider)


async def verify_resources(bundle: AdapterBundle, settings: Settings | None = None) -> None:
    """Fail fast when required buckets/containers/queues do not exist."""
    settings = settings or get_settings()
    missing: list[str] = []
    for bucket in (settings.invoices_bucket, settings.artifacts_bucket, settings.audit_bucket):
        if not await bundle.object_store.bucket_exists(bucket):
            missing.append(f"bucket:{bucket}")
    for queue in (settings.jobs_queue, settings.dlq_queue):
        if not await bundle.queue.queue_exists(queue):
            missing.append(f"queue:{queue}")
    if missing:
        raise ResourceMissingError("required cloud resources are missing: " + ", ".join(missing))


async def prepare_resources(bundle: AdapterBundle, settings: Settings | None = None) -> None:
    settings = settings or get_settings()
    if settings.emulator_mode:
        await bootstrap_resources(bundle, settings)
    await verify_resources(bundle, settings)
