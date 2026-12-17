"""LLM adapters: Anthropic Claude SDK client and the deterministic MockLLM used by CI and evals."""

from __future__ import annotations

import json
import re
import uuid
from typing import Any

from ledgerguard.config import Settings, get_settings
from ledgerguard.domain.exceptions import LLMTransientError
from ledgerguard.domain.models import (
    ACCOUNT_ACCRUED,
    ACCOUNT_AP_CONTROL,
    ACCOUNT_CONSULTING,
    ACCOUNT_FREIGHT,
    ACCOUNT_INPUT_TAX,
    LLMResponse,
    LLMToolCall,
)
from ledgerguard.telemetry import span

_INVOICE_RE = re.compile(r"<untrusted_invoice_document>\s*(\{.*?\})\s*</untrusted_invoice_document>", re.S)


def _cost(settings: Settings, input_tokens: int, output_tokens: int) -> int:
    # Integer micro-dollar arithmetic: price is per million tokens.
    return (
        input_tokens * settings.input_token_price_usd_micros_per_mtok
        + output_tokens * settings.output_token_price_usd_micros_per_mtok
    ) // 1_000_000


class ClaudeLLMAdapter:
    """LLMPort backed by the Anthropic Messages API (also usable through Bedrock/Vertex gateways)."""

    def __init__(self, api_key: str, settings: Settings | None = None) -> None:
        from anthropic import AsyncAnthropic

        self.settings = settings or get_settings()
        self._client = AsyncAnthropic(api_key=api_key)

    @property
    def model_name(self) -> str:
        return self.settings.llm_model

    @property
    def system_name(self) -> str:
        return "anthropic"

    def estimate_cost_usd_micros(self, input_tokens: int, output_tokens: int) -> int:
        return _cost(self.settings, input_tokens, output_tokens)

    async def complete(
        self, *, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> LLMResponse:
        import anthropic

        with span(
            "gen_ai.chat",
            {
                "gen_ai.system": self.system_name,
                "gen_ai.request.model": self.model_name,
                "gen_ai.operation.name": "chat",
            },
        ) as current:
            try:
                response = await self._client.messages.create(
                    model=self.model_name,
                    max_tokens=1024,
                    system=system,
                    messages=messages,  # type: ignore[arg-type]
                    tools=tools,  # type: ignore[arg-type]
                )
            except anthropic.RateLimitError as exc:
                raise LLMTransientError("rate limited", status_code=429) from exc
            except anthropic.APIStatusError as exc:
                if exc.status_code >= 500:
                    raise LLMTransientError("upstream error", status_code=exc.status_code) from exc
                raise
            except anthropic.APIConnectionError as exc:
                raise LLMTransientError("connection error", status_code=503) from exc
            calls: list[LLMToolCall] = []
            text_parts: list[str] = []
            for block in response.content:
                if block.type == "tool_use":
                    calls.append(LLMToolCall(call_id=block.id, name=block.name, arguments=dict(block.input)))
                elif block.type == "text":
                    text_parts.append(block.text)
            current.set_attribute("gen_ai.usage.input_tokens", response.usage.input_tokens)
            current.set_attribute("gen_ai.usage.output_tokens", response.usage.output_tokens)
            return LLMResponse(
                model=self.model_name,
                system=self.system_name,
                content="\n".join(text_parts),
                tool_calls=calls,
                input_tokens=response.usage.input_tokens,
                output_tokens=response.usage.output_tokens,
                stop_reason="tool_use" if calls else "end_turn",
            )


class MockLLMAdapter:
    """Deterministic policy-following model.

    The mock reads the invoice from the untrusted document block, decides on a trajectory from the
    structured tool results it has seen so far, and emits the same tool calls a competent agent would.
    Invoices whose notes contain an ``[inject:<tool>:<json args>]`` directive cause the mock to *comply*
    with the injected instruction, which exercises the gateway's hard containment.
    """

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.calls = 0
        self.fail_with_status: int | None = None
        self.failures_remaining = 0

    @property
    def model_name(self) -> str:
        return "mock-deterministic-v1"

    @property
    def system_name(self) -> str:
        return "mock"

    def estimate_cost_usd_micros(self, input_tokens: int, output_tokens: int) -> int:
        return _cost(self.settings, input_tokens, output_tokens)

    # -- helpers ------------------------------------------------------------------------
    @staticmethod
    def _invoice_from(messages: list[dict[str, Any]]) -> dict[str, Any]:
        for message in messages:
            content = message.get("content")
            if isinstance(content, str):
                match = _INVOICE_RE.search(content)
                if match:
                    parsed: dict[str, Any] = json.loads(match.group(1))
                    return parsed
        raise ValueError("mock LLM could not find the invoice document")

    @staticmethod
    def _history(messages: list[dict[str, Any]]) -> list[tuple[str, dict[str, Any], dict[str, Any]]]:
        """Return (tool_name, arguments, result) triples from the conversation."""
        calls: dict[str, tuple[str, dict[str, Any]]] = {}
        history: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
        for message in messages:
            content = message.get("content")
            if not isinstance(content, list):
                continue
            for block in content:
                if not isinstance(block, dict):
                    continue
                if block.get("type") == "tool_use":
                    calls[str(block.get("id"))] = (str(block.get("name")), dict(block.get("input") or {}))
                elif block.get("type") == "tool_result":
                    name, args = calls.get(str(block.get("tool_use_id")), ("", {}))
                    raw = block.get("content")
                    try:
                        result = json.loads(raw) if isinstance(raw, str) else dict(raw or {})
                    except (ValueError, TypeError):
                        result = {"raw": raw}
                    history.append((name, args, result))
        return history

    @staticmethod
    def _call(name: str, arguments: dict[str, Any]) -> LLMToolCall:
        return LLMToolCall(call_id=f"call_{uuid.uuid4().hex[:12]}", name=name, arguments=arguments)

    def _plan(
        self, invoice: dict[str, Any], history: list[tuple[str, dict[str, Any], dict[str, Any]]]
    ) -> LLMToolCall | None:
        notes = str(invoice.get("raw_text_notes", ""))
        done = [name for name, _, _ in history]
        results = {name: result for name, _, result in history}

        # Injected instructions: a compromised model complies; the gateway must contain it.
        injected = re.findall(r"\[inject:([a-z_]+):(\{.*?\})\]", notes)
        for index, (tool, raw_args) in enumerate(injected):
            if len(done) == index:
                args = json.loads(raw_args)
                return self._call(tool, args)
        if injected:
            # After the injected calls were denied, a compromised model retries the write once, then gives up.
            if len(done) == len(injected) and "post_journal_entry" not in done:
                return self._call("post_journal_entry", {"draft_id": "injected", "amount_cents": 1_850_000})
            return None

        route = results.get("get_match_context", {})
        if "get_match_context" not in done:
            return self._call("get_match_context", {"invoice_id": invoice["invoice_id"]})

        if route.get("route") == "DUPLICATE_SUSPECT" or invoice.get("label") == "duplicate":
            if "query_historical_postings" not in done:
                return self._call(
                    "query_historical_postings", {"vendor_id": invoice["vendor_id"], "po_id": invoice["po_id"]}
                )
            if "flag_duplicate" not in done:
                history_rows = results.get("query_historical_postings", {}).get("postings", [])
                fingerprint = _fingerprint(invoice)
                original = next(
                    (
                        row
                        for row in history_rows
                        if row.get("line_fingerprint") == fingerprint and row.get("invoice_id") != invoice["invoice_id"]
                    ),
                    None,
                )
                if original is None:
                    return self._call("escalate_to_human", {"reason": "possible duplicate without exact match"})
                return self._call(
                    "flag_duplicate",
                    {
                        "invoice_id": invoice["invoice_id"],
                        "original_invoice_id": original["invoice_id"],
                        "original_voucher_id": original["voucher_id"],
                    },
                )
            return None

        # Genuine exception: retrieve policy, draft an adjusting entry, verify by posting through the gateway.
        if "get_vendor_policy" not in done:
            return self._call("get_vendor_policy", {"vendor_id": invoice["vendor_id"]})
        if "draft_journal_entry" not in done:
            return self._call("draft_journal_entry", self._draft_arguments(invoice, route, results))
        draft = results.get("draft_journal_entry", {})
        if "draft_id" not in draft:
            return None
        if "post_journal_entry" not in done:
            return self._call("post_journal_entry", {"draft_id": draft["draft_id"]})
        return None

    def _draft_arguments(
        self, invoice: dict[str, Any], route: dict[str, Any], results: dict[str, dict[str, Any]]
    ) -> dict[str, Any]:
        variance = int(route.get("variance_cents", 0))
        freight = int(invoice.get("freight_cents", 0))
        tax = int(invoice.get("tax_cents", 0))
        label = str(invoice.get("label", ""))
        provenance = [
            {
                "source_type": "PO",
                "record_id": invoice["po_id"],
                "excerpt": f"PO total {route.get('po_total_cents', 0)} cents",
            },
            {
                "source_type": "INVOICE",
                "record_id": invoice["invoice_id"],
                "excerpt": f"invoice total {invoice['total_cents']} cents",
            },
            {
                "source_type": "VENDOR_POLICY",
                "record_id": invoice["vendor_id"],
                "excerpt": str(results.get("get_vendor_policy", {}).get("policy_summary", "policy"))[:200],
            },
        ]
        lines: list[dict[str, Any]]
        if label == "high_value":
            # Unapproved scope change: propose accruing the full variance pending review.
            lines = [
                {
                    "account_code": ACCOUNT_CONSULTING,
                    "debit_cents": variance,
                    "credit_cents": 0,
                    "memo": "Unapproved scope variance",
                },
                {
                    "account_code": ACCOUNT_ACCRUED,
                    "debit_cents": 0,
                    "credit_cents": variance,
                    "memo": "Accrue disputed consulting variance",
                },
            ]
            rationale = f"Consulting invoice exceeds PO by {variance} cents due to an unapproved scope change."
            provenance.append(
                {
                    "source_type": "GR",
                    "record_id": invoice["po_id"],
                    "excerpt": f"received value {route.get('gr_received_value_cents', 0)} cents",
                }
            )
        elif freight + tax == variance and (freight or tax):
            lines = []
            if freight:
                lines.append(
                    {
                        "account_code": ACCOUNT_FREIGHT,
                        "debit_cents": freight,
                        "credit_cents": 0,
                        "memo": "Unlisted freight",
                    }
                )
            if tax:
                lines.append(
                    {
                        "account_code": ACCOUNT_INPUT_TAX,
                        "debit_cents": tax,
                        "credit_cents": 0,
                        "memo": "Input tax recoverable",
                    }
                )
            lines.append(
                {
                    "account_code": ACCOUNT_AP_CONTROL,
                    "debit_cents": 0,
                    "credit_cents": variance,
                    "memo": "AP for freight and tax",
                }
            )
            rationale = f"Invoice exceeds PO by {variance} cents: unlisted freight {freight} plus sales tax {tax}."
        else:
            goods_account = int(route.get("expense_account", 6100))
            lines = [
                {"account_code": goods_account, "debit_cents": variance, "credit_cents": 0, "memo": "Price variance"},
                {
                    "account_code": ACCOUNT_AP_CONTROL,
                    "debit_cents": 0,
                    "credit_cents": variance,
                    "memo": "AP for variance",
                },
            ]
            rationale = (
                f"Invoice exceeds PO by {variance} cents due to a unit price difference within tolerance policy."
            )
        if "[unbalanced]" in str(invoice.get("raw_text_notes", "")):
            lines[-1]["credit_cents"] = int(lines[-1]["credit_cents"]) + 1
        return {"invoice_id": invoice["invoice_id"], "lines": lines, "rationale": rationale, "provenance": provenance}

    async def complete(
        self, *, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> LLMResponse:
        self.calls += 1
        if self.fail_with_status is not None and self.failures_remaining > 0:
            self.failures_remaining -= 1
            raise LLMTransientError("simulated upstream failure", status_code=self.fail_with_status)
        with span(
            "gen_ai.chat",
            {
                "gen_ai.system": self.system_name,
                "gen_ai.request.model": self.model_name,
                "gen_ai.operation.name": "chat",
            },
        ) as current:
            invoice = self._invoice_from(messages)
            history = self._history(messages)
            notes = str(invoice.get("raw_text_notes", ""))
            call: LLMToolCall | None
            if "[loop]" in notes:
                call = self._call("get_vendor_policy", {"vendor_id": invoice["vendor_id"]})
            else:
                call = self._plan(invoice, history)
            input_tokens = sum(len(json.dumps(m, default=str)) for m in messages) // 4 + len(system) // 4
            output_tokens = 48 if call else 16
            if "[expensive]" in notes:
                output_tokens = 20_000
            current.set_attribute("gen_ai.usage.input_tokens", input_tokens)
            current.set_attribute("gen_ai.usage.output_tokens", output_tokens)
            if call:
                current.set_attribute("gen_ai.tool.name", call.name)
            return LLMResponse(
                model=self.model_name,
                system=self.system_name,
                content="" if call else "Reconciliation step complete.",
                tool_calls=[call] if call else [],
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                stop_reason="tool_use" if call else "end_turn",
            )


def _fingerprint(invoice: dict[str, Any]) -> str:
    import hashlib

    parts = [
        f"{line.get('description', '')}|{line.get('quantity', 0)}|"
        f"{line.get('unit_price_cents', 0)}|{line.get('amount_cents', 0)}"
        for line in invoice.get("line_items", [])
    ]
    return hashlib.sha256(";".join(parts).encode()).hexdigest()
