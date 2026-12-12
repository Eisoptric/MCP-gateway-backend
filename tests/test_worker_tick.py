from app.core.config import get_settings
from app.core.origin_auth import WORKER_TICK_PATH, origin_allowed
from app.features.webhooks.services import worker


async def test_the_tick_does_not_exist_unless_turned_on(client, monkeypatch):
    monkeypatch.setattr(get_settings(), "gateway_worker_tick", False)
    assert (await client.post(WORKER_TICK_PATH)).status_code == 404


async def test_the_tick_runs_both_passes_once(client, monkeypatch):
    calls = []

    async def webhooks():
        calls.append("webhooks")

    async def status():
        calls.append("status")

    monkeypatch.setattr(get_settings(), "gateway_worker_tick", True)
    monkeypatch.setattr(worker, "webhook_pass", webhooks)
    monkeypatch.setattr(worker, "status_pass", status)
    response = await client.post(WORKER_TICK_PATH)
    assert response.status_code == 200
    assert response.json() == {"webhooks": "ok", "status": "ok"}
    assert calls == ["webhooks", "status"]


async def test_a_failed_pass_does_not_skip_the_other(monkeypatch):
    async def broken():
        raise RuntimeError("database away")

    ran = []

    async def status():
        ran.append("status")

    monkeypatch.setattr(worker, "webhook_pass", broken)
    monkeypatch.setattr(worker, "status_pass", status)
    assert await worker.run_tick() == {"webhooks": "failed", "status": "ok"}
    assert ran == ["status"]


def test_the_worker_takes_the_tick_without_the_origin_secret(monkeypatch):
    """Cloud Scheduler calls the worker's run.app address directly; Cloud Run IAM guards it."""
    monkeypatch.delenv("ORIGIN_AUTH_SECRET", raising=False)
    monkeypatch.setenv("K_SERVICE", "gateway-worker")
    monkeypatch.setattr(get_settings(), "gateway_worker_tick", True)
    assert origin_allowed(WORKER_TICK_PATH, {})
    assert not origin_allowed("/status", {})
    assert not origin_allowed(WORKER_TICK_PATH + "/", {})


def test_the_api_keeps_the_tick_path_behind_the_origin_secret(monkeypatch):
    monkeypatch.setenv("ORIGIN_AUTH_SECRET", "expected-value")
    monkeypatch.setenv("K_SERVICE", "gateway-backend")
    monkeypatch.setattr(get_settings(), "gateway_worker_tick", False)
    assert not origin_allowed(WORKER_TICK_PATH, {})
