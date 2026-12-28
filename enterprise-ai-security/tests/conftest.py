from __future__ import annotations

from pathlib import Path

import pytest

from enterprise_ai_security.control_plane import ControlPlane
from enterprise_ai_security.identity import TokenIssuer
from enterprise_ai_security.rag import Document, SecureRag

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "policies" / "tool-allowlist.yaml"
SECRET = "enterprise-ai-security-test-secret-key"


@pytest.fixture
def issuer() -> TokenIssuer:
    return TokenIssuer(SECRET)


@pytest.fixture
def plane(issuer: TokenIssuer) -> ControlPlane:
    rag = SecureRag(
        [
            Document(
                doc_id="inv-a",
                tenant_id="tenant-a",
                classification="internal",
                body="invoice for tenant a",
                readers=frozenset({"user-a", "agent-a"}),
            ),
            Document(
                doc_id="inv-b",
                tenant_id="tenant-b",
                classification="internal",
                body="invoice for tenant b",
                readers=frozenset({"user-b", "agent-b"}),
            ),
            Document(
                doc_id="secret-a",
                tenant_id="tenant-a",
                classification="confidential",
                body="confidential payroll",
                readers=frozenset({"user-a"}),
            ),
        ]
    )
    control = ControlPlane(policy_path=POLICY, issuer=issuer, rag=rag)

    def get_invoice(_claims: object, arguments: dict[str, object]) -> dict[str, object]:
        return {"invoice_id": arguments["invoice_id"]}

    def post_journal_entry(_claims: object, arguments: dict[str, object]) -> dict[str, object]:
        return {"posted": True, "amount_cents": arguments["amount_cents"]}

    control.register_tool("get_invoice", get_invoice)
    control.register_tool("post_journal_entry", post_journal_entry)
    return control


@pytest.fixture
def agent_token(issuer: TokenIssuer) -> str:
    return issuer.issue(
        subject="user-a",
        agent_id="agent-a",
        tenant_id="tenant-a",
        scopes=["ledger:read", "ledger:draft", "ledger:write_limited", "rag:read"],
        max_amount_cents=50000,
        spiffe_id="spiffe://ledgerguard.local/ns/ap/sa/agent-a",
        run_id="run-1",
    )
