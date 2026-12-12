from __future__ import annotations

import asyncio
import logging

from app.db.database import SessionLocal
from app.features.execution.approvals.services.claimed_call import settle_stuck_claims
from app.features.execution.approvals.services.expiration import expire_due
from app.features.webhooks.services.webhook_service import deliver_due

logger = logging.getLogger(__name__)

POLL_SECONDS = 5


async def webhook_pass() -> None:
    """One pass: expire due approvals, settle stuck claims, deliver due webhooks."""
    async with SessionLocal() as session:
        await expire_due(session)
        await settle_stuck_claims(session)
        await deliver_due(session)
        await session.commit()


async def status_pass() -> None:
    """One status sample, counted into the day's uptime."""
    from app.core import status

    found = await status.sample()
    async with SessionLocal() as session:
        await status.record(session, found)


async def run_tick() -> dict[str, str]:
    """Both passes once, for a scheduler that calls the worker instead of keeping it running.

    Each pass is tried even when the other fails, and the result says which ones did.
    """
    result: dict[str, str] = {}
    for name, work in (("webhooks", webhook_pass), ("status", status_pass)):
        try:
            await work()
            result[name] = "ok"
        except Exception:
            logger.exception("Worker tick %s pass failed", name)
            result[name] = "failed"
    return result


async def run_webhook_worker() -> None:
    while True:
        try:
            await webhook_pass()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Webhook worker failed")
        await asyncio.sleep(POLL_SECONDS)


async def run_status_sampler() -> None:
    """Once a minute, check each service and count the result into the day's uptime."""
    from app.core import status

    while True:
        try:
            await status_pass()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Status sampler failed")
        await asyncio.sleep(status.SAMPLE_SECONDS)
