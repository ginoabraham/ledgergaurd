"""Twelve-factor runtime configuration via pydantic-settings."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Externalized configuration. Every value can be overridden by an environment variable."""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # Cloud selection
    cloud_provider: Literal["aws", "azure", "gcp"] = "aws"
    emulator_mode: bool = True
    llm_mode: Literal["mock", "claude"] = "mock"
    llm_model: str = "claude-3-5-sonnet-20241022"
    execution_mode: Literal["shadow", "active"] = "active"

    # Feature flags
    feature_auto_post_enabled: bool = True
    canary_vendor_allowlist: str = ""

    # Storage locations
    data_dir: str = "data"
    runtime_db_path: str = "data/ledgerguard_runtime.db"
    duckdb_path: str = "data/ledgerguard_erp.duckdb"
    invoices_bucket: str = "ledgerguard-invoices"
    artifacts_bucket: str = "ledgerguard-artifacts"
    audit_bucket: str = "ledgerguard-audit"
    jobs_queue: str = "ledgerguard-jobs"
    dlq_queue: str = "ledgerguard-dlq"
    audit_encryption_key_secret: str = "ledgerguard/audit-encryption-key"  # noqa: S105 - secret name, not a secret value
    jwt_signing_key_secret: str = "ledgerguard/jwt-signing-key"  # noqa: S105 - secret name, not a secret value

    # TigerBeetle
    tigerbeetle_addresses: str = "127.0.0.1:3000"
    tigerbeetle_cluster_id: int = 0
    ledger_id: int = 1

    # Financial policy
    auto_post_limit_cents: int = 50_000
    human_review_limit_cents: int = 1_000_000
    match_tolerance_cents: int = 1
    duplicate_window_days: int = 30

    # FinOps guardrails
    max_tool_calls: int = 12
    max_run_cost_usd_micros: int = 250_000  # $0.25 expressed in micro-dollars (integer math only)
    vendor_daily_budget_usd_micros: int = 5_000_000  # $5.00 per vendor per day
    input_token_price_usd_micros_per_mtok: int = 3_000_000
    output_token_price_usd_micros_per_mtok: int = 15_000_000

    # Security. local_jwt_signing_key is an Ed25519 seed or PKCS8 PEM, not an HMAC secret.
    jwt_ttl_seconds: int = 900
    local_jwt_signing_key: str = "ledgerguard-local-dev-signing-key-change-me"
    approval_hold_timeout_seconds: int = 86_400
    local_audit_encryption_key: str = ""  # empty => derived deterministically for local/emulator runs
    tenant_id: str = "tenant-default"
    spiffe_trust_domain: str = "ledgerguard.local"
    tool_allowlist_policy: str = "tool-allowlist.yaml"
    require_approver_token: bool = False
    security_kill_switch: bool = False

    # AWS
    aws_region: str = "us-east-1"
    aws_endpoint_url: str = "http://localhost:4566"

    # Azure
    azurite_connection_string: str = (
        "DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;"
        "AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==;"
        "BlobEndpoint=http://127.0.0.1:10000/devstoreaccount1;QueueEndpoint=http://127.0.0.1:10001/devstoreaccount1;"
    )
    azure_storage_connection_string: str = ""
    azure_key_vault_url: str = ""

    # GCP
    gcp_project_id: str = "ledgerguard-local"
    storage_emulator_host: str = "http://localhost:4443"
    pubsub_emulator_host: str = "localhost:8085"

    # Secrets for local adapters (Azure/GCP emulator modes)
    local_secrets_path: str = "data/local_secrets.json"
    local_secrets_key: str = "ledgerguard-local-secrets-key"

    # Observability
    otel_exporter_otlp_endpoint: str = ""
    otel_console_export: bool = False
    service_name: str = "ledgerguard"
    log_level: str = "INFO"
    metrics_port_worker: int = 9101

    # Worker behaviour
    max_receive_attempts: int = 3
    worker_poll_wait_seconds: int = 2

    prompts_dir: str = "prompts"
    policies_dir: str = "policies"
    active_prompt: str = "reconcile_v1.md"
    active_policy: str = "ap_thresholds_v1.yaml"

    api_host: str = "0.0.0.0"  # noqa: S104  # nosec B104 - container binding is intentional
    api_port: int = 8000

    cost_center: str = Field(default="finance-ap")

    @field_validator("cloud_provider", mode="before")
    @classmethod
    def _lower_provider(cls, value: object) -> object:
        return value.lower() if isinstance(value, str) else value

    @field_validator(
        "auto_post_limit_cents",
        "human_review_limit_cents",
        "match_tolerance_cents",
        "max_run_cost_usd_micros",
        "approval_hold_timeout_seconds",
        mode="after",
    )
    @classmethod
    def _ints_only(cls, value: int) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("monetary configuration must be an integer")
        return value

    @field_validator("approval_hold_timeout_seconds", mode="after")
    @classmethod
    def _hold_timeout(cls, value: int) -> int:
        if value <= 0 or value > 4_294_967_295:
            raise ValueError("approval hold timeout must be between 1 and 4294967295 seconds")
        return value

    @property
    def canary_vendors(self) -> frozenset[str]:
        return frozenset(v.strip() for v in self.canary_vendor_allowlist.split(",") if v.strip())


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


def reset_settings_cache() -> None:
    get_settings.cache_clear()
