import asyncio

import pytest

from app.features.mcp.gateway.services import mcp_sessions as hub


class FlakyRedis:
    def __init__(self, failures: int) -> None:
        self.failures = failures
        self.calls = 0

    async def ping(self) -> bool:
        self.calls += 1
        if self.calls <= self.failures:
            raise TimeoutError("not yet")
        return True


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(hub, "REDIS_RETRY_PAUSE", 0.0)
    monkeypatch.setattr(hub, "REDIS_PING_TIMEOUT", 1.0)


def test_cloud_run_keeps_trying_until_redis_answers(monkeypatch):
    monkeypatch.setenv("K_SERVICE", "gateway-backend")
    client = FlakyRedis(failures=3)
    asyncio.run(hub._wait_for_redis(client))
    assert client.calls == 4


def test_cloud_run_gives_up_after_the_wait(monkeypatch):
    monkeypatch.setenv("K_SERVICE", "gateway-backend")
    monkeypatch.setattr(hub, "REDIS_STARTUP_WAIT", 0.0)
    client = FlakyRedis(failures=10)
    with pytest.raises(TimeoutError):
        asyncio.run(hub._wait_for_redis(client))
    assert client.calls == 1


def test_outside_cloud_run_tries_once(monkeypatch):
    monkeypatch.delenv("K_SERVICE", raising=False)
    client = FlakyRedis(failures=1)
    with pytest.raises(TimeoutError):
        asyncio.run(hub._wait_for_redis(client))
    assert client.calls == 1


def test_a_ping_that_hangs_counts_as_a_failure(monkeypatch):
    monkeypatch.setenv("K_SERVICE", "gateway-backend")
    monkeypatch.setattr(hub, "REDIS_PING_TIMEOUT", 0.01)

    class Hanging(FlakyRedis):
        async def ping(self) -> bool:
            self.calls += 1
            if self.calls == 1:
                await asyncio.sleep(1)
            return True

    client = Hanging(failures=0)
    asyncio.run(hub._wait_for_redis(client))
    assert client.calls == 2
