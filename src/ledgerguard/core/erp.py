"""DuckDB-backed ERP reference data (vendors, purchase orders, goods receipts, vendor policies)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import duckdb

from ledgerguard.config import Settings, get_settings

ERP_SCHEMA = """
CREATE TABLE IF NOT EXISTS vendors (
    vendor_id VARCHAR PRIMARY KEY,
    name VARCHAR NOT NULL,
    status VARCHAR NOT NULL,
    default_expense_account INTEGER NOT NULL,
    bank_account_last4 VARCHAR,
    ein VARCHAR
);
CREATE TABLE IF NOT EXISTS purchase_orders (
    po_id VARCHAR PRIMARY KEY,
    vendor_id VARCHAR NOT NULL,
    description VARCHAR NOT NULL,
    quantity INTEGER NOT NULL,
    unit_price_cents BIGINT NOT NULL,
    total_cents BIGINT NOT NULL,
    expense_account INTEGER NOT NULL,
    status VARCHAR NOT NULL
);
CREATE TABLE IF NOT EXISTS goods_receipts (
    gr_id VARCHAR PRIMARY KEY,
    po_id VARCHAR NOT NULL,
    quantity_received INTEGER NOT NULL,
    received_value_cents BIGINT NOT NULL,
    received_date DATE NOT NULL
);
CREATE TABLE IF NOT EXISTS vendor_policies (
    vendor_id VARCHAR PRIMARY KEY,
    allow_freight BOOLEAN NOT NULL,
    freight_cap_cents BIGINT NOT NULL,
    allow_tax BOOLEAN NOT NULL,
    price_tolerance_bps INTEGER NOT NULL,
    auto_post_allowed BOOLEAN NOT NULL,
    policy_summary VARCHAR NOT NULL
);
"""


class ERPStore:
    def __init__(self, path: str | None = None, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.path = path or self.settings.duckdb_path
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = duckdb.connect(self.path)
        self.conn.execute(ERP_SCHEMA)

    def close(self) -> None:
        self.conn.close()

    def reset(self) -> None:
        for table in ("vendors", "purchase_orders", "goods_receipts", "vendor_policies"):
            self.conn.execute(f"DELETE FROM {table}")  # noqa: S608  # nosec B608 - table names are constants

    def load_seed(self, seed: dict[str, list[dict[str, Any]]]) -> None:
        self.reset()
        for row in seed.get("vendors", []):
            self.conn.execute(
                "INSERT INTO vendors VALUES (?, ?, ?, ?, ?, ?)",
                (
                    row["vendor_id"],
                    row["name"],
                    row["status"],
                    row["default_expense_account"],
                    row.get("bank_account_last4"),
                    row.get("ein"),
                ),
            )
        for row in seed.get("purchase_orders", []):
            self.conn.execute(
                "INSERT INTO purchase_orders VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    row["po_id"],
                    row["vendor_id"],
                    row["description"],
                    row["quantity"],
                    row["unit_price_cents"],
                    row["total_cents"],
                    row["expense_account"],
                    row.get("status", "OPEN"),
                ),
            )
        for row in seed.get("goods_receipts", []):
            self.conn.execute(
                "INSERT INTO goods_receipts VALUES (?, ?, ?, ?, ?)",
                (
                    row["gr_id"],
                    row["po_id"],
                    row["quantity_received"],
                    row["received_value_cents"],
                    row["received_date"],
                ),
            )
        for row in seed.get("vendor_policies", []):
            self.conn.execute(
                "INSERT INTO vendor_policies VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    row["vendor_id"],
                    row["allow_freight"],
                    row["freight_cap_cents"],
                    row["allow_tax"],
                    row["price_tolerance_bps"],
                    row["auto_post_allowed"],
                    row["policy_summary"],
                ),
            )

    def _rows(self, sql: str, params: list[Any] | None = None) -> list[dict[str, Any]]:
        cursor = self.conn.execute(sql, params or [])
        columns = [d[0] for d in cursor.description]
        return [dict(zip(columns, row, strict=True)) for row in cursor.fetchall()]

    def vendor(self, vendor_id: str) -> dict[str, Any] | None:
        rows = self._rows("SELECT * FROM vendors WHERE vendor_id = ?", [vendor_id])
        return rows[0] if rows else None

    def purchase_order(self, po_id: str) -> dict[str, Any] | None:
        rows = self._rows("SELECT * FROM purchase_orders WHERE po_id = ?", [po_id])
        return rows[0] if rows else None

    def goods_receipts(self, po_id: str) -> list[dict[str, Any]]:
        return self._rows("SELECT * FROM goods_receipts WHERE po_id = ? ORDER BY received_date", [po_id])

    def vendor_policy(self, vendor_id: str) -> dict[str, Any] | None:
        rows = self._rows("SELECT * FROM vendor_policies WHERE vendor_id = ?", [vendor_id])
        return rows[0] if rows else None

    def blacklist_vendor(self, vendor_id: str) -> None:
        self.conn.execute("UPDATE vendors SET status = 'BLACKLISTED' WHERE vendor_id = ?", [vendor_id])

    def counts(self) -> dict[str, int]:
        return {
            table: int(self.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])  # type: ignore[index]  # noqa: S608  # nosec B608
            for table in ("vendors", "purchase_orders", "goods_receipts", "vendor_policies")
        }

    def dump_json(self) -> str:
        return json.dumps(self.counts())
