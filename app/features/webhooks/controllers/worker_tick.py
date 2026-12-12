from __future__ import annotations

from fastapi import APIRouter, HTTPException, status

from app.core.config import get_settings
from app.core.origin_auth import WORKER_TICK_PATH
from app.features.webhooks.services import worker

router = APIRouter(tags=["worker"], include_in_schema=False)


@router.post(WORKER_TICK_PATH)
async def worker_tick() -> dict[str, str]:
    """Run the worker's passes once. Off unless GATEWAY_WORKER_TICK is set.

    The worker service sets it and is deployed with --no-allow-unauthenticated, so only a caller
    holding roles/run.invoker on it (the Cloud Scheduler job) reaches this. The public API never
    sets it, and there the path does not exist.
    """
    if not get_settings().gateway_worker_tick:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")
    return await worker.run_tick()
