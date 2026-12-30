"""FastAPI application: health probes, metrics, runs, traces, and human takeover."""

from __future__ import annotations

import json
import re
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from ledgerguard.adapters.factory import AdapterBundle, build_adapters, prepare_resources
from ledgerguard.config import Settings, get_settings
from ledgerguard.core.agent import ReconciliationEngine
from ledgerguard.core.checkpointer import RuntimeStore
from ledgerguard.core.erp import ERPStore
from ledgerguard.core.policy_registry import load_policy, load_prompt
from ledgerguard.domain.exceptions import PolicyError
from ledgerguard.domain.models import InvoiceDocument, RunStatus
from ledgerguard.telemetry import (
    HTTP_DURATION,
    HTTP_REQUESTS,
    attach_context,
    configure_logging,
    configure_tracing,
    detach_context,
    get_logger,
    metrics_payload,
)

log = get_logger("ledgerguard.api")

_SAFE_INVOICE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def validate_invoice_id(invoice_id: str) -> str:
    """Reject path-traversal segments or unsafe characters in object-storage keys."""
    if not _SAFE_INVOICE_ID.match(invoice_id) or ".." in invoice_id:
        raise HTTPException(status_code=400, detail="invalid invoice_id format")
    return invoice_id


class AppState:
    settings: Settings
    adapters: AdapterBundle
    store: RuntimeStore
    erp: ERPStore
    engine: ReconciliationEngine
    ready_error: str = ""


state = AppState()


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    configure_logging(settings)
    configure_tracing(settings)
    state.settings = settings
    state.adapters = build_adapters(settings)
    try:
        await prepare_resources(state.adapters, settings)
        state.ready_error = ""
    except Exception as exc:  # noqa: BLE001 - readiness reports the failure
        state.ready_error = str(exc)
        log.error("startup_resource_check_failed", error=str(exc))
    state.store = RuntimeStore(settings=settings)
    state.erp = ERPStore(settings=settings)
    state.engine = ReconciliationEngine(
        adapters=state.adapters,
        store=state.store,
        erp=state.erp,
        settings=settings,
        prompt=load_prompt(settings),
        policy=load_policy(settings),
    )
    await state.engine.configure_secrets()
    try:
        await state.adapters.ledger.ensure_accounts()
    except Exception as exc:  # noqa: BLE001
        log.error("ledger_init_failed", error=str(exc))
    yield
    await state.adapters.ledger.close()
    state.store.close()
    state.erp.close()


app = FastAPI(title="LedgerGuard", version="1.0.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:4173"],
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-Approver-Token", "traceparent", "tracestate"],
)


@app.middleware("http")
async def observe(request: Request, call_next: Any) -> Response:
    token = attach_context({k: v for k, v in request.headers.items() if k.lower() in {"traceparent", "tracestate"}})
    start = time.perf_counter()
    try:
        response: Response = await call_next(request)
    finally:
        detach_context(token)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Cache-Control", "no-store")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    path = request.url.path
    HTTP_REQUESTS.labels(method=request.method, path=path, status=str(response.status_code)).inc()
    HTTP_DURATION.labels(method=request.method, path=path).observe(time.perf_counter() - start)
    return response


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/readyz")
async def readyz() -> Response:
    checks = {
        "tigerbeetle": await state.adapters.ledger.health_check(),
        "sqlite": state.store.health_check(),
        "object_store": await state.adapters.object_store.health_check(),
        "message_queue": await state.adapters.queue.health_check(),
        "secrets": await state.adapters.secrets.health_check(),
        "resources": state.ready_error == "",
    }
    ok = all(checks.values())
    return Response(
        content=json.dumps({"status": "ready" if ok else "not_ready", "checks": checks, "error": state.ready_error}),
        media_type="application/json",
        status_code=200 if ok else 503,
    )


@app.get("/metrics")
async def metrics() -> Response:
    return Response(content=metrics_payload(), media_type="text/plain; version=0.0.4")


def _run_view(run: dict[str, Any]) -> dict[str, Any]:
    view = dict(run)
    try:
        view["outcome"] = json.loads(run.get("outcome_json") or "{}")
    except ValueError:
        view["outcome"] = {}
    return view


@app.get("/runs")
async def list_runs(status: str | None = None, limit: int = 200) -> dict[str, Any]:
    return {"runs": [_run_view(r) for r in state.store.list_runs(status=status, limit=limit)]}


@app.get("/runs/{run_id}")
async def get_run(run_id: str) -> dict[str, Any]:
    run = state.store.get_run(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="run not found")
    return _run_view(run)


@app.get("/runs/{run_id}/trace")
async def get_trace(run_id: str) -> dict[str, Any]:
    if state.store.get_run(run_id) is None:
        raise HTTPException(status_code=404, detail="run not found")
    trace = state.store.trace_for_run(run_id)
    for cp in trace["checkpoints"]:
        cp["state"] = json.loads(cp.pop("state_json") or "{}")
        cp["pending_tb_transfer_ids"] = json.loads(cp.pop("pending_tb_transfer_ids_json") or "[]")
        cp["human_override"] = json.loads(cp["human_override_json"]) if cp.get("human_override_json") else None
        cp.pop("human_override_json", None)
    for ev in trace["audit_events"]:
        ev["payload"] = json.loads(ev.pop("payload_redacted_json") or "{}")
    for d in trace["drafts"]:
        d["draft"] = json.loads(d.pop("draft_json"))
        d["verifier"] = json.loads(d.pop("verifier_json") or "{}")
    for p in trace["postings"]:
        p["transfer_ids"] = json.loads(p.pop("transfer_ids_json"))
        p["legs"] = json.loads(p.pop("legs_json"))
    return trace


@app.get("/approvals")
async def approvals() -> dict[str, Any]:
    return {"runs": [_run_view(r) for r in state.store.list_runs(status=RunStatus.AWAITING_APPROVAL)]}


class ResumeLine(BaseModel):
    account_code: int
    debit_cents: int = 0
    credit_cents: int = 0
    memo: str = ""


class ResumeRequest(BaseModel):
    approved_amount_cents: int | None = Field(default=None, ge=0)
    lines: list[ResumeLine] | None = None
    reviewer: str = "reviewer"
    decision: str = "approve"


@app.post("/runs/{run_id}/resume")
async def resume(
    run_id: str,
    body: ResumeRequest,
    x_approver_token: str | None = Header(default=None, alias="X-Approver-Token"),
) -> dict[str, Any]:
    try:
        result = await state.engine.resume_run(
            run_id,
            approved_amount_cents=body.approved_amount_cents,
            reviewer=body.reviewer,
            decision=body.decision,
            lines=[line.model_dump() for line in body.lines] if body.lines is not None else None,
            approver_token=x_approver_token,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="run not found") from exc
    except PolicyError as exc:
        raise HTTPException(status_code=exc.status, detail=exc.message) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"run_id": run_id, "status": result["status"], "outcome": result["outcome"]}


class IngestRequest(BaseModel):
    invoice: dict[str, Any] | None = None
    invoice_id: str | None = None
    key: str | None = None


@app.post("/invoices")
async def ingest(body: IngestRequest) -> dict[str, Any]:
    """Accept an invoice, store it, and enqueue a reconciliation job with trace context."""
    settings = state.settings
    if body.invoice is not None:
        invoice = InvoiceDocument(**body.invoice)
        safe_id = validate_invoice_id(invoice.invoice_id)
        key = f"invoices/{safe_id}.json"
        await state.adapters.object_store.put_bytes(settings.invoices_bucket, key, invoice.model_dump_json().encode())
    elif body.invoice_id:
        safe_id = validate_invoice_id(body.invoice_id)
        if body.key is not None:
            if not body.key.startswith("invoices/") or ".." in body.key or "\\" in body.key:
                raise HTTPException(status_code=400, detail="invalid object key")
            key = body.key
        else:
            key = f"invoices/{safe_id}.json"
        invoice = InvoiceDocument(
            **json.loads(await state.adapters.object_store.get_bytes(settings.invoices_bucket, key))
        )
    else:
        raise HTTPException(status_code=422, detail="invoice or invoice_id required")
    message_id = await state.adapters.queue.publish(
        settings.jobs_queue,
        {"invoice_id": invoice.invoice_id, "bucket": settings.invoices_bucket, "key": key},
        dedup_id=f"{invoice.invoice_id}:{int(time.time())}",
    )
    return {"invoice_id": invoice.invoice_id, "message_id": message_id, "queued": True}


@app.post("/invoices/{invoice_id}/process")
async def process_now(invoice_id: str) -> dict[str, Any]:
    safe_id = validate_invoice_id(invoice_id)
    raw = await state.adapters.object_store.get_bytes(state.settings.invoices_bucket, f"invoices/{safe_id}.json")
    result = await state.engine.process_invoice(InvoiceDocument(**json.loads(raw)))
    return {
        "run_id": result["run_id"],
        "status": result["status"],
        "execution_path": result["execution_path"],
        "outcome": result["outcome"],
    }


@app.get("/security/events")
async def security_events() -> dict[str, Any]:
    return {"events": state.store.list_security_events()}


@app.get("/security/audit/verify")
async def verify_audit_chain() -> dict[str, Any]:
    """Verify SHA-256 hash chain integrity across SQLite audit_events and ControlPlane audit log."""
    sqlite_ok = state.store.verify_audit_chain()
    cp_ok = state.engine.control_plane.verify_audit_chain()
    return {
        "sqlite_chain_valid": sqlite_ok,
        "control_plane_chain_valid": cp_ok,
        "valid": sqlite_ok and cp_ok,
        "kill_switch_engaged": state.engine.control_plane.is_kill_switch_engaged,
        "autonomy_level": state.engine.control_plane.policy.bundle.autonomy_level,
    }


@app.get("/ledger/balances")
async def balances() -> dict[str, Any]:
    return {"balances": {str(k): v for k, v in (await state.adapters.ledger.account_balances()).items()}}


@app.get("/finops/vendor-spend")
async def vendor_spend() -> dict[str, Any]:
    return {"spend": state.store.vendor_spend_summary()}


def run() -> None:
    import uvicorn

    settings = get_settings()
    uvicorn.run("ledgerguard.api.main:app", host=settings.api_host, port=settings.api_port)
