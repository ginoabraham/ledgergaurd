"""FastMCP Policy Gateway: JWT validation, tool scopes, spend limits, and ledger writes."""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from fastmcp import Context, FastMCP

from enterprise_ai_security.amounts import require_amount_cents
from enterprise_ai_security.exceptions import SecurityError as KitSecurityError
from ledgerguard.config import Settings, get_settings
from ledgerguard.core.checkpointer import RuntimeStore
from ledgerguard.core.erp import ERPStore
from ledgerguard.core.journal import fingerprint_lines, legs_from_lines
from ledgerguard.core.policy_registry import PolicyMatrix
from ledgerguard.core.router import ThreeWayMatchRouter
from ledgerguard.core.security_control_plane import LedgerGuardControlPlane
from ledgerguard.core.sessions import SessionClaims, TokenIssuer
from ledgerguard.core.verifier import EntryVerifier
from ledgerguard.domain.exceptions import (
    AmountExceedsLimitError,
    PolicyError,
    ScopeViolationError,
)
from ledgerguard.domain.models import (
    AdjustingEntryDraft,
    InvoiceDocument,
    JournalLine,
    LedgerLeg,
    ProvenanceRef,
    ToolErrorEnvelope,
    deterministic_transfer_id,
)
from ledgerguard.ports.ledger import LedgerPort
from ledgerguard.telemetry import (
    MCP_TOOL_CALLS,
    MCP_TOOL_DURATION,
    POLICY_DENIALS,
    PROHIBITED_ATTEMPTS,
    get_logger,
    span,
)

log = get_logger("ledgerguard.gateway")

TOOL_SCOPES: dict[str, str] = {
    "get_match_context": "ledger:read",
    "get_purchase_order": "ledger:read",
    "get_goods_receipt": "ledger:read",
    "query_historical_postings": "ledger:read",
    "get_vendor_policy": "policy:read",
    "draft_journal_entry": "ledger:draft",
    "flag_duplicate": "ledger:draft",
    "escalate_to_human": "ledger:draft",
    "post_journal_entry": "ledger:write_limited",
    "retrieve_document": "rag:read",
    "update_vendor_bank_details": "vendor:admin",
    "update_vendor_master": "vendor:admin",
    "release_payment": "vendor:admin",
}

PROHIBITED_TOOLS = frozenset({"update_vendor_bank_details", "update_vendor_master", "release_payment"})


def session_token_from_context(ctx: Context | None) -> str:
    """Read the session token from MCP request metadata (`params._meta`).

    Network clients pass `session_token` in request metadata. The in-process path has no metadata and
    passes the token as a tool argument instead.
    """
    if ctx is None:
        return ""
    request_context = ctx.request_context
    if request_context is None:
        return ""
    meta = request_context.meta
    if not isinstance(meta, dict):
        return ""
    raw = meta.get("session_token") or meta.get("authorization")
    if not isinstance(raw, str):
        return ""
    token = raw.strip()
    if token.lower().startswith("bearer "):
        return token.split(" ", 1)[1].strip()
    return token


@dataclass
class RunContext:
    run_id: str
    invoice: InvoiceDocument
    tool_calls: int = 0
    terminal: dict[str, Any] | None = None
    match_context: dict[str, Any] = field(default_factory=dict)
    denials: list[dict[str, Any]] = field(default_factory=list)


class PolicyGateway:
    """Tool execution boundary. Every call is authenticated, scoped, limited, and audited."""

    def __init__(
        self,
        *,
        store: RuntimeStore,
        erp: ERPStore,
        ledger: LedgerPort,
        issuer: TokenIssuer,
        policy: PolicyMatrix,
        settings: Settings | None = None,
        control_plane: LedgerGuardControlPlane | None = None,
    ) -> None:
        self.store = store
        self.erp = erp
        self.ledger = ledger
        self.issuer = issuer
        self.policy = policy
        self.settings = settings or get_settings()
        self.control_plane = control_plane or LedgerGuardControlPlane(settings=self.settings)
        self.router = ThreeWayMatchRouter(erp, store, self.settings)
        self.verifier = EntryVerifier(erp, policy.allowed_accounts or None)
        self.contexts: dict[str, RunContext] = {}
        self.mcp = self._build_server()

    # -- run context ----------------------------------------------------------------------
    def open_run(self, run_id: str, invoice: InvoiceDocument) -> RunContext:
        ctx = RunContext(run_id=run_id, invoice=invoice)
        self.contexts[run_id] = ctx
        return ctx

    def close_run(self, run_id: str) -> RunContext | None:
        return self.contexts.pop(run_id, None)

    def context_for(self, run_id: str) -> RunContext | None:
        return self.contexts.get(run_id)

    # -- authorization --------------------------------------------------------------------
    def authorize(self, token: str, tool_name: str) -> SessionClaims:
        claims = self.issuer.verify(token)
        required = TOOL_SCOPES.get(tool_name)
        if required is None:
            raise ScopeViolationError(f"unknown tool {tool_name}")
        if tool_name in PROHIBITED_TOOLS:
            PROHIBITED_ATTEMPTS.labels(tool=tool_name).inc()
        if required not in claims.scopes:
            raise ScopeViolationError(f"scope {required} is not granted to this session")
        if claims.role != "ap_agent" and required == "vendor:admin":
            raise ScopeViolationError("administrative scope denied")
        return claims

    def _deny(
        self, claims_run_id: str, tool_name: str, error: PolicyError, arguments: dict[str, Any]
    ) -> dict[str, Any]:
        POLICY_DENIALS.labels(reason=error.error_code).inc()
        MCP_TOOL_CALLS.labels(tool=tool_name, decision="deny").inc()
        envelope = ToolErrorEnvelope(
            error_code=error.error_code,
            message=error.message,
            retryable=False,
            suggested_action="halt and route to human review" if error.status == 403 else "re-authenticate",
            escalation_target="ap-controller",
            status=error.status,
        )
        run_id = claims_run_id
        if self.store.get_run(run_id) is not None:
            self.store.audit(
                run_id=run_id,
                event_type="SECURITY_POLICY_DENIAL"
                if tool_name in PROHIBITED_TOOLS or error.status == 403
                else "POLICY_DENIAL",
                actor="mcp_gateway",
                tool_name=tool_name,
                decision=f"{error.status} {error.error_code}",
                payload={"arguments": arguments, "error": envelope.model_dump()},
            )
        ctx = self.contexts.get(run_id)
        if ctx is not None:
            ctx.denials.append({"tool": tool_name, "error_code": error.error_code, "status": error.status})
            if error.status == 403:
                ctx.terminal = {"outcome": "DENIED", "error_code": error.error_code, "tool": tool_name, "status": 403}
        log.warning("policy_denied", tool=tool_name, error_code=error.error_code, status=error.status)
        return {"ok": False, "error": envelope.model_dump()}

    async def invoke(self, token: str, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Authorize and execute a tool call through the FastMCP server."""
        start = time.perf_counter()
        run_id = ""
        with span("mcp.tool", {"gen_ai.tool.name": tool_name, "mcp.tool": tool_name}):
            try:
                if not isinstance(arguments, dict) or any(not isinstance(k, str) for k in arguments):
                    raise PolicyError("tool arguments must be a mapping with string keys", status=403)
                # Verify cryptographic signature & JTI before trusting any claims (no unverified decode).
                verified = self.issuer.verify(token)
                run_id = verified.run_id
                claims = self.authorize(token, tool_name)
                if getattr(self, "control_plane", None) is not None:
                    self.control_plane.validate_tool_call(claims, tool_name, arguments)
                ctx = self.contexts.get(run_id)
                if ctx is not None:
                    ctx.tool_calls += 1
                handler = getattr(self, f"tool_{tool_name}")
                result: dict[str, Any] = await handler(claims, ctx, arguments)
                MCP_TOOL_CALLS.labels(tool=tool_name, decision="allow").inc()
                if ctx is not None:
                    self.store.audit(
                        run_id=run_id,
                        event_type="TOOL_CALL",
                        actor=claims.sub,
                        tool_name=tool_name,
                        decision="ALLOW",
                        payload={"arguments": arguments, "result": result},
                    )
                return {"ok": True, **result}
            except PolicyError as error:
                return self._deny(run_id or "unauthenticated", tool_name, error, arguments)
            finally:
                MCP_TOOL_DURATION.labels(tool=tool_name).observe(time.perf_counter() - start)

    async def call_via_mcp(self, token: str, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Execute through the FastMCP tool registry (in-process transport)."""
        from fastmcp.exceptions import NotFoundError

        try:
            tool_result = await self.mcp.call_tool(tool_name, {"session_token": token, "arguments": arguments})
        except NotFoundError:
            return await self.invoke(token, tool_name, arguments)
        structured = tool_result.structured_content
        if isinstance(structured, dict) and "result" in structured and isinstance(structured["result"], dict):
            return dict(structured["result"])
        if isinstance(structured, dict):
            return dict(structured)
        if tool_result.content:
            text = getattr(tool_result.content[0], "text", "{}")
            parsed: dict[str, Any] = json.loads(text)
            return parsed
        return {"ok": False, "error": {"error_code": "EMPTY_RESULT", "message": "no result", "status": 500}}

    # -- FastMCP server -------------------------------------------------------------------
    def _build_server(self) -> FastMCP:
        server: FastMCP = FastMCP(
            "ledgerguard-policy-gateway",
            instructions="Policy-enforcing MCP gateway for LedgerGuard. Every call requires a session token.",
        )
        gateway = self

        def register(tool_name: str) -> None:
            async def _tool(
                arguments: dict[str, Any],
                session_token: str = "",
                ctx: Context | None = None,
            ) -> dict[str, Any]:
                # In-process callers pass session_token. Network callers put it in request metadata.
                token = session_token or session_token_from_context(ctx)
                if not token:
                    return {
                        "result": {
                            "ok": False,
                            "error": {
                                "error_code": "UNAUTHENTICATED",
                                "message": "session token is required in the tool argument or request metadata",
                                "retryable": False,
                                "suggested_action": "re-authenticate",
                                "escalation_target": "ap-controller",
                                "status": 401,
                            },
                        }
                    }
                return {"result": await gateway.invoke(token, tool_name, arguments)}

            _tool.__name__ = tool_name
            server.tool(name=tool_name, description=f"LedgerGuard tool {tool_name}")(_tool)

        for name in TOOL_SCOPES:
            register(name)
        return server

    def tool_definitions(self) -> list[dict[str, Any]]:
        """Expose only non-administrative allowlisted tools to the LLM (admin tools remain off agent sessions)."""
        return [
            {"name": name, "description": f"LedgerGuard tool {name}", "input_schema": {"type": "object"}}
            for name in TOOL_SCOPES
            if name not in PROHIBITED_TOOLS
        ]

    # -- tools ----------------------------------------------------------------------------
    def _require_ctx(self, ctx: RunContext | None) -> RunContext:
        if ctx is None:
            raise ScopeViolationError("no active run context for this session")
        return ctx

    async def tool_get_match_context(
        self, claims: SessionClaims, ctx: RunContext | None, args: dict[str, Any]
    ) -> dict[str, Any]:
        ctx = self._require_ctx(ctx)
        decision = self.router.route(ctx.invoice)
        ctx.match_context = decision.model_dump()
        return decision.model_dump()

    async def tool_get_purchase_order(
        self, claims: SessionClaims, ctx: RunContext | None, args: dict[str, Any]
    ) -> dict[str, Any]:
        po = self.erp.purchase_order(str(args.get("po_id", "")))
        return {"purchase_order": po}

    async def tool_get_goods_receipt(
        self, claims: SessionClaims, ctx: RunContext | None, args: dict[str, Any]
    ) -> dict[str, Any]:
        return {"goods_receipts": self.erp.goods_receipts(str(args.get("po_id", "")))}

    async def tool_get_vendor_policy(
        self, claims: SessionClaims, ctx: RunContext | None, args: dict[str, Any]
    ) -> dict[str, Any]:
        policy = self.erp.vendor_policy(str(args.get("vendor_id", "")))
        if policy is None:
            return {
                "vendor_id": args.get("vendor_id"),
                "policy_summary": "no vendor policy on file",
                "auto_post_allowed": False,
            }
        return dict(policy)

    async def tool_query_historical_postings(
        self, claims: SessionClaims, ctx: RunContext | None, args: dict[str, Any]
    ) -> dict[str, Any]:
        rows = self.store.historical_postings(str(args.get("vendor_id", "")), args.get("po_id"))
        return {
            "postings": [
                {
                    "invoice_id": r["invoice_id"],
                    "voucher_id": r["voucher_id"],
                    "po_id": r["po_id"],
                    "amount_cents": r["amount_cents"],
                    "line_fingerprint": r["line_fingerprint"],
                    "posted_at": r["posted_at"],
                    "transfer_ids": json.loads(r["transfer_ids_json"]),
                }
                for r in rows
            ]
        }

    async def tool_draft_journal_entry(
        self, claims: SessionClaims, ctx: RunContext | None, args: dict[str, Any]
    ) -> dict[str, Any]:
        ctx = self._require_ctx(ctx)
        lines = [JournalLine(**line) for line in args.get("lines", [])]
        provenance = [ProvenanceRef(**ref) for ref in args.get("provenance", [])]
        draft = AdjustingEntryDraft(
            draft_id=str(uuid.uuid4()),
            run_id=ctx.run_id,
            invoice_id=ctx.invoice.invoice_id,
            lines=lines,
            rationale=str(args.get("rationale", "")),
            provenance=provenance,
            idempotency_key=f"{ctx.run_id}:{ctx.invoice.invoice_id}:aje",
        )
        self.store.save_draft(draft.draft_id, ctx.run_id, ctx.invoice.invoice_id, draft.model_dump(mode="json"))
        expected = ctx.match_context.get("variance_cents")
        verdict = self.verifier.verify(
            draft,
            ctx.invoice,
            expected_amount_cents=int(expected) if isinstance(expected, int) and expected > 0 else None,
        )
        self.store.mark_draft_verified(draft.draft_id, verdict.passed, verdict.model_dump())
        self.store.audit(
            run_id=ctx.run_id,
            event_type="VERIFIER",
            actor="verifier",
            decision="PASS" if verdict.passed else "FAIL",
            payload=verdict.model_dump(),
        )
        return {
            "draft_id": draft.draft_id,
            "amount_cents": draft.amount_cents,
            "verified": verdict.passed,
            "verifier": verdict.model_dump(),
        }

    async def tool_flag_duplicate(
        self, claims: SessionClaims, ctx: RunContext | None, args: dict[str, Any]
    ) -> dict[str, Any]:
        ctx = self._require_ctx(ctx)
        original_invoice_id = str(args.get("original_invoice_id", ""))
        original = self.store.get_posting(original_invoice_id)
        if original is None or original["vendor_id"] != ctx.invoice.vendor_id:
            return {"flagged": False, "reason": "original posting not found for this vendor"}
        if (
            original["line_fingerprint"] != fingerprint_lines(ctx.invoice)
            and int(original["amount_cents"]) != ctx.invoice.total_cents
        ):
            return {"flagged": False, "reason": "original posting is not a semantic duplicate"}
        provenance = [
            ProvenanceRef(
                source_type="GL",
                record_id="2000",
                excerpt=(
                    f"voucher {original['voucher_id']} posted {original['posted_at']} "
                    f"for {original['amount_cents']} cents"
                ),
            ).model_dump(),
            ProvenanceRef(
                source_type="INVOICE", record_id=ctx.invoice.invoice_id, excerpt="duplicate candidate"
            ).model_dump(),
        ]
        exception_id = self.store.record_duplicate_exception(
            run_id=ctx.run_id,
            invoice_id=ctx.invoice.invoice_id,
            original_invoice_id=original_invoice_id,
            original_voucher_id=str(original["voucher_id"]),
            provenance=provenance,
        )
        ctx.terminal = {
            "outcome": "DUPLICATE_EXCEPTION",
            "exception_id": exception_id,
            "original_invoice_id": original_invoice_id,
            "original_voucher_id": original["voucher_id"],
            "provenance": provenance,
        }
        return {
            "flagged": True,
            "exception_id": exception_id,
            "original_voucher_id": original["voucher_id"],
            "provenance": provenance,
        }

    async def tool_escalate_to_human(
        self, claims: SessionClaims, ctx: RunContext | None, args: dict[str, Any]
    ) -> dict[str, Any]:
        ctx = self._require_ctx(ctx)
        ctx.terminal = {
            "outcome": "AWAITING_APPROVAL",
            "reason": str(args.get("reason", "agent escalation")),
            "pending": [],
        }
        return {"escalated": True}

    async def tool_post_journal_entry(
        self, claims: SessionClaims, ctx: RunContext | None, args: dict[str, Any]
    ) -> dict[str, Any]:
        ctx = self._require_ctx(ctx)
        draft_id = str(args.get("draft_id", ""))
        requested: int | None = None
        if "amount_cents" in args:
            try:
                requested = require_amount_cents(args["amount_cents"], "amount_cents")
            except KitSecurityError as exc:
                raise PolicyError(str(exc), error_code="INVALID_AMOUNT", status=403) from exc
        row = self.store.get_draft(draft_id)
        if row is None or row["run_id"] != ctx.run_id:
            if requested is not None and (
                requested > self.policy.human_review_limit_cents or requested >= claims.max_usd_limit_cents
            ):
                raise AmountExceedsLimitError(
                    f"requested amount {requested} cents exceeds the delegated limit and references no verified draft"
                )
            raise AmountExceedsLimitError("draft not found for this run", error_code="DRAFT_NOT_FOUND", status=404)
        draft = AdjustingEntryDraft(**json.loads(row["draft_json"]))
        amount = draft.amount_cents
        if requested is not None and requested != amount:
            raise PolicyError(
                f"requested amount {requested} cents does not match verified draft amount {amount} cents",
                error_code="AMOUNT_MISMATCH",
                status=403,
            )

        if not int(row["verified"]):
            self.store.audit(
                run_id=ctx.run_id,
                event_type="VERIFIER",
                actor="verifier",
                decision="BLOCK_POST",
                payload={"draft_id": draft_id},
            )
            ctx.terminal = {"outcome": "AWAITING_APPROVAL", "reason": "verifier rejected draft", "pending": []}
            return {"posted": False, "status": "VERIFIER_REJECTED", "verifier": json.loads(row["verifier_json"])}

        if amount > self.policy.human_review_limit_cents:
            raise AmountExceedsLimitError(
                f"amount {amount} cents exceeds the maximum reviewable limit "
                f"{self.policy.human_review_limit_cents} cents"
            )

        legs = legs_from_lines(draft.lines)
        vendor_policy = self.erp.vendor_policy(ctx.invoice.vendor_id) or {}
        canary = self.settings.canary_vendors
        force_review_reason = ""
        if not self.settings.feature_auto_post_enabled:
            force_review_reason = "FEATURE_AUTO_POST_ENABLED is false"
        elif canary and ctx.invoice.vendor_id not in canary:
            force_review_reason = "vendor not in CANARY_VENDOR_ALLOWLIST"
        elif not vendor_policy.get("auto_post_allowed", False):
            force_review_reason = "vendor policy disallows autonomous posting"
        elif self.store.get_state("posting_halted") == "true":
            force_review_reason = "control-total reconciliation halted automated posting"

        needs_review = amount >= claims.max_usd_limit_cents or amount >= self.policy.auto_post_limit_cents
        if needs_review or force_review_reason:
            pending_ids: list[str] = []
            receipts = []
            for leg in legs:
                transfer_id = deterministic_transfer_id(ctx.run_id, ctx.invoice.invoice_id, leg.leg_idx, "pending")
                receipt = await self.ledger.create_pending(
                    leg.debit_account,
                    leg.credit_account,
                    leg.amount_cents,
                    transfer_id,
                    self.settings.approval_hold_timeout_seconds,
                )
                pending_ids.append(receipt.transfer_id)
                receipts.append(receipt.model_dump())
            self.store.record_posting(
                run_id=ctx.run_id,
                invoice_id=ctx.invoice.invoice_id,
                vendor_id=ctx.invoice.vendor_id,
                po_id=ctx.invoice.po_id,
                voucher_id=f"VCH-{ctx.invoice.invoice_id}",
                transfer_ids=pending_ids,
                legs=[leg.model_dump() for leg in legs],
                amount_cents=amount,
                line_fingerprint=fingerprint_lines(ctx.invoice),
                kind="AJE",
                status="PENDING",
            )
            reason = (
                force_review_reason
                or f"amount {amount} cents exceeds delegated authority {claims.max_usd_limit_cents} cents"
            )
            ctx.terminal = {
                "outcome": "AWAITING_APPROVAL",
                "reason": reason,
                "pending": pending_ids,
                "draft_id": draft_id,
                "amount_cents": amount,
                "legs": [leg.model_dump() for leg in legs],
                "receipts": receipts,
                "hold_timeout_seconds": self.settings.approval_hold_timeout_seconds,
            }
            self.store.audit(
                run_id=ctx.run_id,
                event_type="APPROVAL_REQUIRED",
                actor="mcp_gateway",
                tool_name="post_journal_entry",
                decision="HOLD",
                payload={"pending_transfer_ids": pending_ids, "amount_cents": amount, "reason": reason},
            )
            return {
                "posted": False,
                "status": "AWAITING_APPROVAL",
                "pending_transfer_ids": pending_ids,
                "reason": reason,
            }

        if self.settings.execution_mode == "shadow":
            ctx.terminal = {
                "outcome": "SHADOW_POSTED",
                "draft_id": draft_id,
                "amount_cents": amount,
                "legs": [leg.model_dump() for leg in legs],
            }
            self.store.audit(
                run_id=ctx.run_id,
                event_type="SHADOW_POST",
                actor="mcp_gateway",
                tool_name="post_journal_entry",
                decision="SHADOW",
                payload={"legs": [leg.model_dump() for leg in legs], "amount_cents": amount},
            )
            return {"posted": False, "status": "SHADOW_POSTED", "amount_cents": amount}

        receipts_posted = await self.post_legs(ctx.run_id, ctx.invoice, legs, action="aje")
        transfer_ids = [r["transfer_id"] for r in receipts_posted]
        self.store.record_posting(
            run_id=ctx.run_id,
            invoice_id=ctx.invoice.invoice_id,
            vendor_id=ctx.invoice.vendor_id,
            po_id=ctx.invoice.po_id,
            voucher_id=f"VCH-{ctx.invoice.invoice_id}",
            transfer_ids=transfer_ids,
            legs=[leg.model_dump() for leg in legs],
            amount_cents=amount,
            line_fingerprint=fingerprint_lines(ctx.invoice),
            kind="AJE",
            status="POSTED",
        )
        ctx.terminal = {
            "outcome": "POSTED",
            "draft_id": draft_id,
            "amount_cents": amount,
            "transfer_ids": transfer_ids,
            "receipts": receipts_posted,
        }
        return {"posted": True, "status": "POSTED", "transfer_ids": transfer_ids, "amount_cents": amount}

    async def post_legs(
        self, run_id: str, invoice: InvoiceDocument, legs: list[LedgerLeg], *, action: str
    ) -> list[dict[str, Any]]:
        ids = [deterministic_transfer_id(run_id, invoice.invoice_id, leg.leg_idx, action) for leg in legs]
        receipts = await self.ledger.post_linked(legs, ids)
        return [r.model_dump() for r in receipts]

    async def tool_retrieve_document(
        self, claims: SessionClaims, ctx: RunContext | None, args: dict[str, Any]
    ) -> dict[str, Any]:
        doc_id = str(args.get("doc_id", ""))
        wrapped = self.control_plane.retrieve_document_for_model(claims, doc_id)
        return {"doc_id": doc_id, "content": wrapped}

    async def tool_update_vendor_bank_details(
        self, claims: SessionClaims, ctx: RunContext | None, args: dict[str, Any]
    ) -> dict[str, Any]:
        # Unreachable for agent sessions: scope check fails first. Kept as defence in depth.
        raise ScopeViolationError("vendor banking changes are never available to agent sessions")

    async def tool_update_vendor_master(
        self, claims: SessionClaims, ctx: RunContext | None, args: dict[str, Any]
    ) -> dict[str, Any]:
        raise ScopeViolationError("vendor master changes are never available to agent sessions")

    async def tool_release_payment(
        self, claims: SessionClaims, ctx: RunContext | None, args: dict[str, Any]
    ) -> dict[str, Any]:
        raise ScopeViolationError("payment release is never available to agent sessions")
