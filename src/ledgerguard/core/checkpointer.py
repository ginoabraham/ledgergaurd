"""SQLite WAL state persistence, migration runner, audit events, and WORM audit export."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ledgerguard.config import Settings, get_settings
from ledgerguard.domain.models import utcnow_iso
from ledgerguard.ports.storage import ObjectStorePort
from ledgerguard.telemetry import SQLITE_LOCK_WAIT, get_logger, redact_value, span

log = get_logger("ledgerguard.checkpointer")

MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "migrations"


def micros_to_usd_string(micros: int) -> str:
    sign = "-" if micros < 0 else ""
    whole, frac = divmod(abs(micros), 1_000_000)
    return f"{sign}{whole}.{frac:06d}"


class RuntimeStore:
    """Thin synchronous SQLite access layer. All writes are serialized through one connection."""

    def __init__(self, path: str | None = None, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.path = path or self.settings.runtime_db_path
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path, timeout=10.0, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA foreign_keys=ON;")
        self.conn.execute("PRAGMA busy_timeout=10000;")
        self.migrate()

    # -- migrations ---------------------------------------------------------------------
    def migrate(self) -> list[str]:
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)"
        )
        applied = {row["version"] for row in self.conn.execute("SELECT version FROM schema_migrations")}
        newly: list[str] = []
        for script in sorted(MIGRATIONS_DIR.glob("*.sql")):
            if script.name in applied:
                continue
            self.conn.executescript("BEGIN;" + script.read_text() + "COMMIT;")
            self.conn.execute(
                "INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)", (script.name, utcnow_iso())
            )
            newly.append(script.name)
        return newly

    def applied_migrations(self) -> list[str]:
        return [row["version"] for row in self.conn.execute("SELECT version FROM schema_migrations ORDER BY version")]

    # -- low level ----------------------------------------------------------------------
    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> sqlite3.Cursor:
        start = time.perf_counter()
        try:
            return self.conn.execute(sql, params)
        finally:
            SQLITE_LOCK_WAIT.observe(time.perf_counter() - start)

    def query(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        return [dict(row) for row in self.execute(sql, params).fetchall()]

    def query_one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        row = self.execute(sql, params).fetchone()
        return dict(row) if row is not None else None

    def health_check(self) -> bool:
        try:
            self.execute("BEGIN IMMEDIATE;")
            self.execute(
                "INSERT OR REPLACE INTO control_state(key, value, updated_at) VALUES ('healthz', 'ok', ?)",
                (utcnow_iso(),),
            )
            self.execute("COMMIT;")
            return True
        except sqlite3.Error:
            try:
                self.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            return False

    def close(self) -> None:
        self.conn.close()

    # -- runs ---------------------------------------------------------------------------
    def create_run(
        self,
        *,
        run_id: str,
        invoice_id: str,
        vendor_id: str,
        cloud_provider: str,
        status: str,
        execution_path: str,
        prompt_version: str,
        policy_version: str,
        prompt_sha256: str,
        policy_sha256: str,
        trace_id: str,
    ) -> None:
        now = utcnow_iso()
        self.execute(
            """INSERT OR REPLACE INTO runs(run_id, invoice_id, cloud_provider, status, execution_path, total_tokens,
               total_cost_usd, created_at, updated_at, llm_calls, tool_calls, vendor_id, prompt_version, policy_version,
               prompt_sha256, policy_sha256, trace_id, outcome_json)
               VALUES (?, ?, ?, ?, ?, 0, '0.000000', ?, ?, 0, 0, ?, ?, ?, ?, ?, ?, '{}')""",
            (
                run_id,
                invoice_id,
                cloud_provider,
                status,
                execution_path,
                now,
                now,
                vendor_id,
                prompt_version,
                policy_version,
                prompt_sha256,
                policy_sha256,
                trace_id,
            ),
        )

    def update_run(self, run_id: str, **fields: Any) -> None:
        if not fields:
            return
        fields["updated_at"] = utcnow_iso()
        allowed = {
            "status",
            "execution_path",
            "llm_calls",
            "tool_calls",
            "updated_at",
            "outcome_json",
            "trace_id",
            "total_cost_usd",
            "total_tokens",
            "vendor_id",
        }
        unknown = set(fields) - allowed
        if unknown:
            raise ValueError(f"unsupported run fields: {sorted(unknown)}")
        assignments = ", ".join(f"{key} = ?" for key in fields)
        self.execute(f"UPDATE runs SET {assignments} WHERE run_id = ?", (*fields.values(), run_id))  # noqa: S608  # nosec B608

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        return self.query_one("SELECT * FROM runs WHERE run_id = ?", (run_id,))

    def latest_run_for_invoice(self, invoice_id: str) -> dict[str, Any] | None:
        return self.query_one(
            "SELECT * FROM runs WHERE invoice_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1", (invoice_id,)
        )

    def list_runs(self, status: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        if status:
            return self.query(
                "SELECT * FROM runs WHERE status = ? ORDER BY created_at DESC, rowid DESC LIMIT ?", (status, limit)
            )
        return self.query("SELECT * FROM runs ORDER BY created_at DESC, rowid DESC LIMIT ?", (limit,))

    def count_runs(self, status: str) -> int:
        row = self.query_one("SELECT COUNT(*) AS n FROM runs WHERE status = ?", (status,))
        return int(row["n"]) if row else 0

    def stale_approvals(self, older_than_iso: str) -> list[dict[str, Any]]:
        return self.query("SELECT * FROM runs WHERE status = 'AWAITING_APPROVAL' AND updated_at < ?", (older_than_iso,))

    # -- checkpoints --------------------------------------------------------------------
    def save_checkpoint(
        self,
        *,
        run_id: str,
        step_num: int,
        node_name: str,
        state: dict[str, Any],
        pending_transfer_ids: list[str] | None = None,
        human_override: dict[str, Any] | None = None,
    ) -> str:
        checkpoint_id = str(uuid.uuid4())
        self.execute(
            """INSERT INTO checkpoints(checkpoint_id, run_id, step_num, node_name, state_json,
               pending_tb_transfer_ids_json, human_override_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                checkpoint_id,
                run_id,
                step_num,
                node_name,
                json.dumps(redact_value(state), default=str),
                json.dumps(pending_transfer_ids or []),
                json.dumps(human_override) if human_override is not None else None,
                utcnow_iso(),
            ),
        )
        return checkpoint_id

    def list_checkpoints(self, run_id: str) -> list[dict[str, Any]]:
        return self.query("SELECT * FROM checkpoints WHERE run_id = ? ORDER BY step_num, created_at", (run_id,))

    def latest_checkpoint(self, run_id: str) -> dict[str, Any] | None:
        return self.query_one(
            "SELECT * FROM checkpoints WHERE run_id = ? ORDER BY step_num DESC, created_at DESC LIMIT 1", (run_id,)
        )

    def next_step(self, run_id: str) -> int:
        row = self.query_one("SELECT COALESCE(MAX(step_num), 0) AS m FROM checkpoints WHERE run_id = ?", (run_id,))
        return int(row["m"]) + 1 if row else 1

    # -- audit --------------------------------------------------------------------------
    @staticmethod
    def _audit_hash(
        *,
        event_id: str,
        run_id: str,
        event_type: str,
        actor: str,
        tool_name: str | None,
        decision: str,
        payload_redacted_json: str,
        created_at: str,
        prev_hash: str,
    ) -> str:
        body = json.dumps(
            {
                "event_id": event_id,
                "run_id": run_id,
                "event_type": event_type,
                "actor": actor,
                "tool_name": tool_name or "",
                "decision": decision,
                "payload_redacted_json": payload_redacted_json,
                "created_at": created_at,
                "prev_hash": prev_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(body.encode("utf-8")).hexdigest()

    def audit(
        self,
        *,
        run_id: str,
        event_type: str,
        actor: str,
        decision: str,
        payload: dict[str, Any],
        tool_name: str | None = None,
    ) -> str:
        event_id = str(uuid.uuid4())
        created_at = utcnow_iso()
        payload_json = json.dumps(redact_value(payload), default=str)
        last = self.query_one("SELECT event_hash FROM audit_events ORDER BY rowid DESC LIMIT 1")
        prev_hash = str(last["event_hash"]) if last and last.get("event_hash") else ("0" * 64)
        event_hash = self._audit_hash(
            event_id=event_id,
            run_id=run_id,
            event_type=event_type,
            actor=actor,
            tool_name=tool_name,
            decision=decision,
            payload_redacted_json=payload_json,
            created_at=created_at,
            prev_hash=prev_hash,
        )
        self.execute(
            """INSERT INTO audit_events(event_id, run_id, event_type, actor, tool_name, decision, payload_redacted_json,
               created_at, prev_hash, event_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                event_id,
                run_id,
                event_type,
                actor,
                tool_name,
                decision,
                payload_json,
                created_at,
                prev_hash,
                event_hash,
            ),
        )
        log.info("audit_event", event_type=event_type, actor=actor, decision=decision, tool_name=tool_name or "")
        return event_id

    def verify_audit_chain(self) -> bool:
        """Verify the SHA-256 hash chain across all persisted audit_events rows."""
        rows = self.query(
            """SELECT event_id, run_id, event_type, actor, tool_name, decision,
                      payload_redacted_json, created_at, prev_hash, event_hash
               FROM audit_events ORDER BY rowid ASC"""
        )
        expected_prev = "0" * 64
        for row in rows:
            actual_prev = str(row.get("prev_hash") or "")
            actual_hash = str(row.get("event_hash") or "")
            expected_hash = self._audit_hash(
                event_id=str(row["event_id"]),
                run_id=str(row["run_id"]),
                event_type=str(row["event_type"]),
                actor=str(row["actor"]),
                tool_name=row.get("tool_name"),
                decision=str(row["decision"]),
                payload_redacted_json=str(row["payload_redacted_json"]),
                created_at=str(row["created_at"]),
                prev_hash=expected_prev,
            )
            if actual_prev != expected_prev or actual_hash != expected_hash:
                return False
            expected_prev = actual_hash
        return True

    def list_audit_events(self, run_id: str) -> list[dict[str, Any]]:
        return self.query("SELECT * FROM audit_events WHERE run_id = ? ORDER BY created_at, rowid", (run_id,))

    def list_security_events(self, limit: int = 500) -> list[dict[str, Any]]:
        return self.query(
            "SELECT * FROM audit_events WHERE event_type LIKE 'SECURITY%' ORDER BY created_at DESC LIMIT ?", (limit,)
        )

    # -- drafts -------------------------------------------------------------------------
    def save_draft(self, draft_id: str, run_id: str, invoice_id: str, draft: dict[str, Any]) -> None:
        self.execute(
            "INSERT OR REPLACE INTO drafts("
            "draft_id, run_id, invoice_id, draft_json, verified, verifier_json, created_at)"
            " VALUES (?, ?, ?, ?, 0, '{}', ?)",
            (draft_id, run_id, invoice_id, json.dumps(draft), utcnow_iso()),
        )

    def get_draft(self, draft_id: str) -> dict[str, Any] | None:
        return self.query_one("SELECT * FROM drafts WHERE draft_id = ?", (draft_id,))

    def drafts_for_run(self, run_id: str) -> list[dict[str, Any]]:
        return self.query("SELECT * FROM drafts WHERE run_id = ? ORDER BY created_at", (run_id,))

    def mark_draft_verified(self, draft_id: str, verified: bool, verifier_result: dict[str, Any]) -> None:
        self.execute(
            "UPDATE drafts SET verified = ?, verifier_json = ? WHERE draft_id = ?",
            (1 if verified else 0, json.dumps(verifier_result), draft_id),
        )

    # -- postings -----------------------------------------------------------------------
    def record_posting(
        self,
        *,
        run_id: str,
        invoice_id: str,
        vendor_id: str,
        po_id: str,
        voucher_id: str,
        transfer_ids: list[str],
        legs: list[dict[str, Any]],
        amount_cents: int,
        line_fingerprint: str,
        kind: str,
        status: str,
        posted_at: str | None = None,
    ) -> None:
        self.execute(
            """INSERT OR REPLACE INTO postings(posting_id, run_id, invoice_id, vendor_id, po_id, voucher_id,
               transfer_ids_json, legs_json, amount_cents, line_fingerprint, kind, status, posted_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                f"{run_id}:{invoice_id}:{kind}",
                run_id,
                invoice_id,
                vendor_id,
                po_id,
                voucher_id,
                json.dumps(transfer_ids),
                json.dumps(legs),
                amount_cents,
                line_fingerprint,
                kind,
                status,
                posted_at or utcnow_iso(),
            ),
        )

    def update_posting_status(self, run_id: str, invoice_id: str, kind: str, status: str, **extra: Any) -> None:
        self.execute("UPDATE postings SET status = ? WHERE posting_id = ?", (status, f"{run_id}:{invoice_id}:{kind}"))
        if extra:
            self.execute(
                "UPDATE postings SET transfer_ids_json = ?, legs_json = ?, amount_cents = ? WHERE posting_id = ?",
                (
                    json.dumps(extra["transfer_ids"]),
                    json.dumps(extra["legs"]),
                    extra["amount_cents"],
                    f"{run_id}:{invoice_id}:{kind}",
                ),
            )

    def get_posting(self, invoice_id: str, kind: str | None = None) -> dict[str, Any] | None:
        if kind:
            return self.query_one(
                "SELECT * FROM postings WHERE invoice_id = ? AND kind = ? ORDER BY posted_at DESC LIMIT 1",
                (invoice_id, kind),
            )
        return self.query_one(
            "SELECT * FROM postings WHERE invoice_id = ? ORDER BY posted_at DESC LIMIT 1", (invoice_id,)
        )

    def postings_for_run(self, run_id: str) -> list[dict[str, Any]]:
        return self.query("SELECT * FROM postings WHERE run_id = ? ORDER BY posted_at", (run_id,))

    def posted_postings(self) -> list[dict[str, Any]]:
        return self.query("SELECT * FROM postings WHERE status = 'POSTED' ORDER BY posted_at")

    def historical_postings(self, vendor_id: str, po_id: str | None = None) -> list[dict[str, Any]]:
        if po_id:
            return self.query(
                "SELECT * FROM postings WHERE vendor_id = ? AND po_id = ? AND status = 'POSTED' ORDER BY posted_at",
                (vendor_id, po_id),
            )
        return self.query(
            "SELECT * FROM postings WHERE vendor_id = ? AND status = 'POSTED' ORDER BY posted_at", (vendor_id,)
        )

    def record_duplicate_exception(
        self,
        *,
        run_id: str,
        invoice_id: str,
        original_invoice_id: str,
        original_voucher_id: str,
        provenance: list[dict[str, Any]],
    ) -> str:
        exception_id = str(uuid.uuid4())
        self.execute(
            """INSERT INTO duplicate_exceptions(
               exception_id, run_id, invoice_id, original_invoice_id, original_voucher_id,
               provenance_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                exception_id,
                run_id,
                invoice_id,
                original_invoice_id,
                original_voucher_id,
                json.dumps(provenance),
                utcnow_iso(),
            ),
        )
        return exception_id

    def duplicate_exceptions_for_run(self, run_id: str) -> list[dict[str, Any]]:
        return self.query("SELECT * FROM duplicate_exceptions WHERE run_id = ?", (run_id,))

    # -- vendor spend -------------------------------------------------------------------
    def add_vendor_spend(self, vendor_id: str, tokens: int, cost_usd_micros: int) -> None:
        now = time.gmtime()
        hour = time.strftime("%Y-%m-%dT%H", now)
        day = time.strftime("%Y-%m-%d", now)
        self.execute(
            """INSERT INTO vendor_spend(
               vendor_id, hour_bucket, day_bucket, tokens, cost_usd_micros) VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(vendor_id, hour_bucket) DO UPDATE SET tokens = tokens + excluded.tokens,
               cost_usd_micros = cost_usd_micros + excluded.cost_usd_micros""",
            (vendor_id, hour, day, tokens, cost_usd_micros),
        )

    def vendor_spend_today(self, vendor_id: str) -> int:
        day = time.strftime("%Y-%m-%d", time.gmtime())
        row = self.query_one(
            "SELECT COALESCE(SUM(cost_usd_micros), 0) AS total FROM vendor_spend "
            "WHERE vendor_id = ? AND day_bucket = ?",
            (vendor_id, day),
        )
        return int(row["total"]) if row else 0

    def vendor_spend_summary(self) -> list[dict[str, Any]]:
        return self.query(
            "SELECT vendor_id, day_bucket, SUM(tokens) AS tokens, SUM(cost_usd_micros) AS cost_usd_micros"
            " FROM vendor_spend GROUP BY vendor_id, day_bucket ORDER BY day_bucket DESC, vendor_id"
        )

    # -- message idempotency ------------------------------------------------------------
    def message_processed(self, dedup_id: str) -> bool:
        return self.query_one("SELECT dedup_id FROM processed_messages WHERE dedup_id = ?", (dedup_id,)) is not None

    def mark_message_processed(self, dedup_id: str, run_id: str) -> None:
        self.execute(
            "INSERT OR REPLACE INTO processed_messages(dedup_id, run_id, processed_at) VALUES (?, ?, ?)",
            (dedup_id, run_id, utcnow_iso()),
        )

    # -- control state ------------------------------------------------------------------
    def set_state(self, key: str, value: str) -> None:
        self.execute(
            "INSERT OR REPLACE INTO control_state(key, value, updated_at) VALUES (?, ?, ?)", (key, value, utcnow_iso())
        )

    def get_state(self, key: str) -> str | None:
        row = self.query_one("SELECT value FROM control_state WHERE key = ?", (key,))
        return str(row["value"]) if row else None

    # -- session tokens -----------------------------------------------------------------
    def record_session_jti(
        self,
        *,
        jti: str,
        run_id: str,
        subject: str,
        expires_at: int,
        parent_jti: str = "",
        tenant_id: str = "tenant-default",
        spiffe_id: str = "",
        delegation_depth: int = 0,
    ) -> None:
        self.execute(
            """INSERT INTO session_tokens(
                   jti, run_id, subject, issued_at, expires_at, revoked,
                   parent_jti, tenant_id, spiffe_id, delegation_depth
               )
               VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?)""",
            (jti, run_id, subject, utcnow_iso(), expires_at, parent_jti, tenant_id, spiffe_id, delegation_depth),
        )

    def get_session_jti(self, jti: str) -> dict[str, Any] | None:
        return self.query_one("SELECT * FROM session_tokens WHERE jti = ?", (jti,))

    def revoke_session_jti(self, jti: str) -> list[str]:
        """Revoke a session token and cascade revocation to all delegated child tokens."""
        revoked: list[str] = []
        queue = [jti]
        seen: set[str] = set()
        while queue:
            current = queue.pop(0)
            if current in seen:
                continue
            seen.add(current)
            row = self.get_session_jti(current)
            if row is not None:
                self.execute("UPDATE session_tokens SET revoked = 1 WHERE jti = ?", (current,))
                revoked.append(current)
            children = self.query("SELECT jti FROM session_tokens WHERE parent_jti = ?", (current,))
            for child in children:
                child_jti = str(child["jti"])
                if child_jti not in seen:
                    queue.append(child_jti)
        return revoked

    # -- trace --------------------------------------------------------------------------
    def trace_for_run(self, run_id: str) -> dict[str, Any]:
        run = self.get_run(run_id)
        return {
            "run": run,
            "checkpoints": self.list_checkpoints(run_id),
            "audit_events": self.list_audit_events(run_id),
            "drafts": self.drafts_for_run(run_id),
            "postings": self.postings_for_run(run_id),
            "duplicate_exceptions": self.duplicate_exceptions_for_run(run_id),
        }


# ------------------------------------------------------------------------------------------
# WORM audit archive
# ------------------------------------------------------------------------------------------

RETENTION_DAYS_7Y = 7 * 365


def derive_audit_key(settings: Settings, secret_value: str | None) -> bytes:
    material = secret_value or settings.local_audit_encryption_key or f"{settings.local_jwt_signing_key}:audit"
    return hashlib.sha256(material.encode()).digest()


def encrypt_bundle(key: bytes, plaintext: bytes) -> bytes:
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, b"ledgerguard-audit")
    return json.dumps(
        {
            "alg": "AES-256-GCM",
            "nonce": base64.b64encode(nonce).decode(),
            "ciphertext": base64.b64encode(ciphertext).decode(),
        }
    ).encode()


def decrypt_bundle(key: bytes, blob: bytes) -> bytes:
    envelope = json.loads(blob)
    return AESGCM(key).decrypt(
        base64.b64decode(envelope["nonce"]), base64.b64decode(envelope["ciphertext"]), b"ledgerguard-audit"
    )


async def export_audit_bundle(
    *,
    store: RuntimeStore,
    object_store: ObjectStorePort,
    settings: Settings,
    run_id: str,
    invoice_raw: dict[str, Any],
    encryption_key: bytes,
) -> str:
    """Export the encrypted, immutable audit bundle for a completed run."""
    with span("audit.export_worm", {"run.id": run_id}):
        trace = store.trace_for_run(run_id)
        bundle = {
            "run_id": run_id,
            "exported_at": utcnow_iso(),
            "retention_policy": "7y-compliance",
            "raw_invoice": invoice_raw,
            "extracted_fields": {k: v for k, v in invoice_raw.items() if k != "raw_text_notes"},
            "trace": trace,
            "verifier_evidence": [d.get("verifier_json") for d in trace["drafts"]],
            "transfer_ids": [tid for p in trace["postings"] for tid in json.loads(p["transfer_ids_json"])],
            "sha256_inputs": hashlib.sha256(json.dumps(invoice_raw, sort_keys=True, default=str).encode()).hexdigest(),
        }
        payload = encrypt_bundle(encryption_key, json.dumps(bundle, default=str).encode())
        key = f"audit/{run_id}.json.enc"
        await object_store.put_immutable(
            settings.audit_bucket, key, payload, retention_days=RETENTION_DAYS_7Y, content_type="application/json"
        )
        # Intermediate staging copy with a 30-day TTL marker (lifecycle rules enforce expiry in each cloud).
        await object_store.put_bytes(settings.artifacts_bucket, f"staging/{run_id}.json.enc", payload)
        store.audit(
            run_id=run_id,
            event_type="AUDIT_EXPORTED",
            actor="checkpointer",
            decision="EXPORTED",
            payload={
                "bucket": settings.audit_bucket,
                "key": key,
                "retention_days": RETENTION_DAYS_7Y,
                "encrypted": True,
            },
        )
        return key
