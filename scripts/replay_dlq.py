#!/usr/bin/env python3
"""Inspect, filter, and redrive dead-lettered reconciliation jobs.

Examples:
    python scripts/replay_dlq.py --list
    python scripts/replay_dlq.py --list --error-type RuntimeError
    python scripts/replay_dlq.py --replay --error-type RuntimeError --limit 10
    python scripts/replay_dlq.py --replay --dry-run
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from ledgerguard.adapters.factory import build_adapters, prepare_resources  # noqa: E402
from ledgerguard.config import get_settings  # noqa: E402
from ledgerguard.domain.models import QueueMessage  # noqa: E402


async def collect(queue_name: str, limit: int) -> tuple[object, list[QueueMessage]]:
    settings = get_settings()
    adapters = build_adapters(settings)
    await prepare_resources(adapters, settings)
    messages = await adapters.queue.drain(queue_name, max_messages=limit)
    return adapters, messages


async def run(args: argparse.Namespace) -> int:
    settings = get_settings()
    adapters, messages = await collect(settings.dlq_queue, args.limit)
    selected: list[QueueMessage] = []
    for m in messages:
        reason = m.attributes.get("error_reason", "")
        if args.error_type and not reason.startswith(args.error_type):
            continue
        selected.append(m)
    for m in selected:
        print(
            json.dumps(
                {
                    "message_id": m.message_id,
                    "dedup_id": m.attributes.get("dedup_id"),
                    "error_reason": m.attributes.get("error_reason"),
                    "payload": m.payload,
                }
            )
        )
    if not args.replay:
        # Inspection only: return messages to the DLQ visibility window by requeueing them onto the DLQ.
        for m in messages:
            await adapters.queue.requeue(settings.dlq_queue, m)  # type: ignore[attr-defined]
        print(f"{len(selected)} of {len(messages)} DLQ messages matched the filter")
        await adapters.ledger.close()  # type: ignore[attr-defined]
        return 0
    redriven = 0
    for m in messages:
        if m in selected and not args.dry_run:
            dedup = m.attributes.get("dedup_id", m.message_id)
            payload = {k: v for k, v in m.payload.items() if k != "poison"}
            await adapters.queue.publish(settings.jobs_queue, payload, dedup_id=dedup)  # type: ignore[attr-defined]
            await adapters.queue.ack(settings.dlq_queue, m.receipt_handle)  # type: ignore[attr-defined]
            redriven += 1
        else:
            await adapters.queue.requeue(settings.dlq_queue, m)  # type: ignore[attr-defined]
    print(f"redrove {redriven} messages to {settings.jobs_queue}{' (dry run)' if args.dry_run else ''}")
    await adapters.ledger.close()  # type: ignore[attr-defined]
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="inspect DLQ payloads (default)")
    parser.add_argument("--replay", action="store_true", help="redrive matching messages to the jobs queue")
    parser.add_argument("--dry-run", action="store_true", help="show what would be redriven")
    parser.add_argument("--error-type", default="", help="filter by error type prefix, e.g. RuntimeError")
    parser.add_argument("--limit", type=int, default=100)
    sys.exit(asyncio.run(run(parser.parse_args())))


if __name__ == "__main__":
    main()
