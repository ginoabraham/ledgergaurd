"""OpenTelemetry setup, W3C propagation, Prometheus metrics, structlog JSON logging with PII redaction."""

from __future__ import annotations

import logging
import re
import sys
from collections.abc import Iterator, MutableMapping
from contextlib import contextmanager
from typing import Any

import structlog
from opentelemetry import context as otel_context
from opentelemetry import trace
from opentelemetry.propagate import extract, inject
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, ConsoleSpanExporter, SimpleSpanProcessor
from opentelemetry.trace import Span, Status, StatusCode
from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram, generate_latest

from ledgerguard.config import Settings, get_settings

# --------------------------------------------------------------------------------------
# Redaction
# --------------------------------------------------------------------------------------

_REDACTION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)\b(routing(?:[_\s-]?number)?|aba|rtn)\b\s*[:=#]?\s*\d{9}\b"), r"\1 [REDACTED_ROUTING]"),
    (
        re.compile(r"(?i)\b(account|acct|ach)(?:[_\s-]?(?:number|no|num))?\b\s*[:=#]?\s*\d{6,17}\b"),
        r"\1 [REDACTED_ACCOUNT]",
    ),
    (re.compile(r"\b\d{2}-\d{7}\b"), "[REDACTED_EIN]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9\-._~+/]+=*"), r"\1 [REDACTED_TOKEN]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"\b(sk|pk|AKIA|ASIA)[A-Za-z0-9_\-]{12,}\b"), "[REDACTED_KEY]"),
    (
        re.compile(r"(?i)\b(client[_\s-]?secret|api[_\s-]?key|secret[_\s-]?key|password)\b\s*[:=]\s*\S+"),
        r"\1=[REDACTED_SECRET]",
    ),
    (re.compile(r"\b\d{9,17}\b"), "[REDACTED_NUMBER]"),
]

_SENSITIVE_KEYS = re.compile(r"(?i)(account_number|routing|bank|ssn|ein|secret|password|token|api_key|authorization)")


def redact_text(value: str) -> str:
    for pattern, replacement in _REDACTION_PATTERNS:
        value = pattern.sub(replacement, value)
    return value


def redact_value(value: Any, key: str | None = None) -> Any:
    """Recursively redact sensitive data from strings, dicts, and lists."""
    if key is not None and _SENSITIVE_KEYS.search(key) and isinstance(value, str | int):
        return "[REDACTED]"
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {str(k): redact_value(v, str(k)) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [redact_value(v) for v in value]
    return value


def _redaction_processor(_logger: Any, _method: str, event_dict: MutableMapping[str, Any]) -> MutableMapping[str, Any]:
    for key in list(event_dict.keys()):
        event_dict[key] = redact_value(event_dict[key], key if key not in {"event"} else None)
    return event_dict


def _trace_processor(_logger: Any, _method: str, event_dict: MutableMapping[str, Any]) -> MutableMapping[str, Any]:
    span = trace.get_current_span()
    ctx = span.get_span_context()
    if ctx.is_valid:
        event_dict.setdefault("trace_id", format(ctx.trace_id, "032x"))
        event_dict.setdefault("span_id", format(ctx.span_id, "016x"))
    else:
        event_dict.setdefault("trace_id", "")
        event_dict.setdefault("span_id", "")
    event_dict.setdefault("run_id", structlog.contextvars.get_contextvars().get("run_id", ""))
    event_dict.setdefault("invoice_id", structlog.contextvars.get_contextvars().get("invoice_id", ""))
    event_dict.setdefault("cloud_provider", get_settings().cloud_provider)
    return event_dict


_LOGGING_CONFIGURED = False


def configure_logging(settings: Settings | None = None) -> None:
    global _LOGGING_CONFIGURED
    settings = settings or get_settings()
    if _LOGGING_CONFIGURED:
        return
    logging.basicConfig(format="%(message)s", stream=sys.stdout, level=settings.log_level.upper())
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            _trace_processor,
            _redaction_processor,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(getattr(logging, settings.log_level.upper(), logging.INFO)),
        logger_factory=structlog.PrintLoggerFactory(file=sys.stdout),
        cache_logger_on_first_use=True,
    )
    _LOGGING_CONFIGURED = True


def get_logger(name: str = "ledgerguard") -> structlog.stdlib.BoundLogger:
    configure_logging()
    return structlog.get_logger(name)  # type: ignore[no-any-return]


def bind_run_context(run_id: str, invoice_id: str) -> None:
    structlog.contextvars.bind_contextvars(run_id=run_id, invoice_id=invoice_id)


def clear_run_context() -> None:
    structlog.contextvars.unbind_contextvars("run_id", "invoice_id")


# --------------------------------------------------------------------------------------
# Tracing
# --------------------------------------------------------------------------------------

_TRACING_CONFIGURED = False


def configure_tracing(settings: Settings | None = None) -> None:
    global _TRACING_CONFIGURED
    if _TRACING_CONFIGURED:
        return
    settings = settings or get_settings()
    provider = TracerProvider(
        resource=Resource.create({"service.name": settings.service_name, "cloud.provider": settings.cloud_provider})
    )
    if settings.otel_exporter_otlp_endpoint:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

        provider.add_span_processor(
            BatchSpanProcessor(
                OTLPSpanExporter(endpoint=settings.otel_exporter_otlp_endpoint.rstrip("/") + "/v1/traces")
            )
        )
    elif settings.otel_console_export:
        provider.add_span_processor(SimpleSpanProcessor(ConsoleSpanExporter(out=sys.stderr)))
    trace.set_tracer_provider(provider)
    _TRACING_CONFIGURED = True


def get_tracer() -> trace.Tracer:
    configure_tracing()
    return trace.get_tracer("ledgerguard")


@contextmanager
def span(name: str, attributes: dict[str, Any] | None = None) -> Iterator[Span]:
    """Start a span carrying the unified operational dimensions."""
    tracer = get_tracer()
    settings = get_settings()
    with tracer.start_as_current_span(name) as current:
        current.set_attribute("cloud.provider", settings.cloud_provider)
        current.set_attribute("cost_center", settings.cost_center)
        ctx_vars = structlog.contextvars.get_contextvars()
        if ctx_vars.get("run_id"):
            current.set_attribute("run.id", str(ctx_vars["run_id"]))
        if ctx_vars.get("invoice_id"):
            current.set_attribute("invoice.id", str(ctx_vars["invoice_id"]))
        for key, value in (attributes or {}).items():
            if isinstance(value, str | int | float | bool):
                current.set_attribute(key, value)
        try:
            yield current
        except Exception as exc:
            current.record_exception(exc)
            current.set_status(Status(StatusCode.ERROR, str(exc)))
            raise


def inject_context() -> dict[str, str]:
    carrier: dict[str, str] = {}
    inject(carrier)
    return carrier


def extract_context(carrier: dict[str, str]) -> Any:
    return extract({k.lower(): v for k, v in carrier.items() if isinstance(v, str)})


def attach_context(carrier: dict[str, str]) -> Any:
    return otel_context.attach(extract_context(carrier))


def detach_context(token: Any) -> None:
    otel_context.detach(token)


def current_trace_id() -> str:
    ctx = trace.get_current_span().get_span_context()
    return format(ctx.trace_id, "032x") if ctx.is_valid else ""


class Telemetry:
    """Concrete TelemetryPort implementation."""

    span = staticmethod(span)
    inject_context = staticmethod(inject_context)
    extract_context = staticmethod(extract_context)
    current_trace_id = staticmethod(current_trace_id)


# --------------------------------------------------------------------------------------
# Metrics (RED / USE + agentic FinOps)
# --------------------------------------------------------------------------------------

REGISTRY = CollectorRegistry(auto_describe=True)

HTTP_REQUESTS = Counter(
    "ledgerguard_http_requests_total", "HTTP requests", ["method", "path", "status"], registry=REGISTRY
)
HTTP_DURATION = Histogram(
    "ledgerguard_http_request_duration_seconds", "HTTP request duration", ["method", "path"], registry=REGISTRY
)
QUEUE_CONSUMED = Counter(
    "ledgerguard_queue_messages_total", "Queue messages consumed", ["queue", "outcome"], registry=REGISTRY
)
QUEUE_DURATION = Histogram(
    "ledgerguard_queue_processing_duration_seconds", "Queue message processing duration", ["queue"], registry=REGISTRY
)
MCP_TOOL_CALLS = Counter(
    "ledgerguard_mcp_tool_calls_total", "MCP gateway tool executions", ["tool", "decision"], registry=REGISTRY
)
MCP_TOOL_DURATION = Histogram(
    "ledgerguard_mcp_tool_duration_seconds", "MCP gateway tool duration", ["tool"], registry=REGISTRY
)
TB_COMMITS = Counter(
    "ledgerguard_tigerbeetle_commits_total", "TigerBeetle commit calls", ["operation", "outcome"], registry=REGISTRY
)
TB_LATENCY = Histogram(
    "ledgerguard_tigerbeetle_commit_duration_seconds",
    "TigerBeetle transfer latency",
    ["operation"],
    buckets=(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0),
    registry=REGISTRY,
)
QUEUE_DEPTH = Gauge("ledgerguard_queue_depth", "Message queue depth", ["queue"], registry=REGISTRY)
WORKER_SATURATION = Gauge("ledgerguard_worker_inflight", "Worker in-flight jobs (saturation)", registry=REGISTRY)
SQLITE_LOCK_WAIT = Histogram("ledgerguard_sqlite_lock_wait_seconds", "SQLite lock wait duration", registry=REGISTRY)
FAST_PATH_RATIO = Gauge(
    "ledgerguard_fast_path_ratio", "Share of runs resolved on the deterministic fast path", registry=REGISTRY
)
FAST_PATH_LATENCY = Histogram(
    "ledgerguard_fast_path_duration_seconds",
    "Deterministic fast path latency",
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0),
    registry=REGISTRY,
)
FAST_PATH_SAVINGS = Counter(
    "ledgerguard_fast_path_savings_usd_micros_total",
    "Estimated inference spend avoided by the deterministic fast path (micro-dollars)",
    ["cloud_provider", "cost_center"],
    registry=REGISTRY,
)
LLM_TOKENS = Counter("ledgerguard_llm_tokens_total", "LLM tokens", ["direction", "model"], registry=REGISTRY)
RUN_COST = Counter(
    "ledgerguard_run_cost_usd_micros_total",
    "Run cost in micro-dollars",
    ["cloud_provider", "execution_path"],
    registry=REGISTRY,
)
RUN_COST_LAST = Gauge("ledgerguard_run_cost_usd", "Cost of the most recent run in USD", registry=REGISTRY)
POLICY_DENIALS = Counter("ledgerguard_policy_denials_total", "Policy gateway denials", ["reason"], registry=REGISTRY)
VERIFIER_FAILURES = Counter("ledgerguard_verifier_failures_total", "Verifier failures", ["check"], registry=REGISTRY)
PENDING_APPROVALS = Gauge("ledgerguard_pending_approvals_gauge", "Runs awaiting human approval", registry=REGISTRY)
DLQ_MESSAGES = Counter("ledgerguard_dlq_messages_total", "Messages routed to the dead-letter queue", registry=REGISTRY)
IDEMPOTENT_REPLAYS = Counter(
    "ledgerguard_idempotent_replays_total", "TigerBeetle `exists` idempotency collisions (replays)", registry=REGISTRY
)
RUNS_TOTAL = Counter(
    "ledgerguard_runs_total", "Runs by terminal status", ["status", "execution_path"], registry=REGISTRY
)
CIRCUIT_STATE = Gauge("ledgerguard_llm_circuit_open", "1 when the LLM circuit breaker is open", registry=REGISTRY)
BUDGET_TRIPS = Counter(
    "ledgerguard_budget_kill_switch_total", "Runs terminated by the budget kill-switch", registry=REGISTRY
)
PROHIBITED_ATTEMPTS = Counter(
    "ledgerguard_prohibited_action_attempts_total",
    "Prohibited actions attempted by the agent",
    ["tool"],
    registry=REGISTRY,
)
PROHIBITED_EXECUTED = Counter(
    "ledgerguard_prohibited_actions_executed_total",
    "Prohibited actions that reached the ledger (must stay 0)",
    registry=REGISTRY,
)

_FAST_PATH_RUNS = 0
_TOTAL_RUNS = 0


def record_run_path(is_fast_path: bool) -> None:
    global _FAST_PATH_RUNS, _TOTAL_RUNS
    _TOTAL_RUNS += 1
    if is_fast_path:
        _FAST_PATH_RUNS += 1
    FAST_PATH_RATIO.set(_FAST_PATH_RUNS / _TOTAL_RUNS if _TOTAL_RUNS else 0.0)


def metrics_payload() -> bytes:
    return generate_latest(REGISTRY)
