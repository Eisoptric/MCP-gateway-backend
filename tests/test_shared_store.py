"""The shared store that replaced Redis: each operation as real SQL, on SQLite here.

PostgreSQL runs the same statements in production; only publish/listen differ (NOTIFY there).
"""

import asyncio
import os

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.core import shared_store as module
from app.core.shared_store import SharedStore
from app.shared.models.shared_key import SharedKey


@pytest.fixture
async def store():
    engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool)
    async with engine.begin() as connection:
        await connection.run_sync(SharedKey.__table__.create)
    yield SharedStore(async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession))
    await engine.dispose()


@pytest.fixture
def clock(monkeypatch):
    now = [1_000_000.0]
    monkeypatch.setattr(module.time, "time", lambda: now[0])
    return now


async def test_incr_counts_within_the_window_and_starts_over_after_it(store, clock):
    assert await store.incr("k", 60) == 1
    assert await store.incr("k", 60) == 2
    assert await store.count("k") == 2
    # The window is fixed from the first hit, as INCR then EXPIRE was.
    clock[0] += 59
    assert await store.incr("k", 60) == 3
    clock[0] += 2
    assert await store.count("k") == 0
    assert await store.incr("k", 60) == 1


async def test_decr_floor_never_goes_below_zero_or_creates_the_key(store):
    await store.decr_floor("missing")
    assert await store.count("missing") == 0
    await store.incr("k", 60)
    await store.decr_floor("k")
    await store.decr_floor("k")
    assert await store.count("k") == 0


async def test_set_nx_takes_a_key_only_while_it_is_absent_or_expired(store, clock):
    assert await store.set("lock", "a", ex=25, nx=True)
    assert not await store.set("lock", "b", ex=25, nx=True)
    assert await store.get("lock") == "a"
    clock[0] += 26
    assert await store.get("lock") is None
    assert await store.set("lock", "b", ex=25, nx=True)
    assert await store.get("lock") == "b"


async def test_set_xx_only_replaces_a_live_key(store, clock):
    assert not await store.set("s", "v1", ex=10, xx=True)
    assert await store.get("s") is None
    await store.set("s", "v1", ex=10)
    assert await store.set("s", "v2", ex=10, xx=True)
    assert await store.get("s") == "v2"
    clock[0] += 11
    assert not await store.set("s", "v3", ex=10, xx=True)


async def test_delete_if_releases_only_the_holders_lock(store):
    await store.set("lock", "owner-a", ex=25)
    assert not await store.delete_if("lock", "owner-b")
    assert await store.get("lock") == "owner-a"
    assert await store.delete_if("lock", "owner-a")
    assert await store.get("lock") is None


async def test_advance_accepts_each_step_once_and_never_an_older_one(store, clock):
    assert await store.advance("totp", 100, 90)
    assert not await store.advance("totp", 100, 90)
    assert not await store.advance("totp", 99, 90)
    assert await store.advance("totp", 101, 90)
    # Once the record expires, as the Redis key did, an older step counts again.
    clock[0] += 91
    assert await store.advance("totp", 50, 90)


async def test_expired_rows_are_purged(store, clock):
    await store.set("old", "x", ex=5)
    await store.set("new", "y", ex=50)
    clock[0] += 10
    await store.purge_expired()
    async with store._factory()() as session:
        keys = {row.key for row in (await session.execute(SharedKey.__table__.select())).all()}
    assert keys == {"new"}


async def test_a_message_reaches_every_listener_on_its_channel(store):
    received: list[str] = []

    async def listen():
        async for message in store.listen("events"):
            received.append(message)
            if len(received) == 2:
                return

    task = asyncio.create_task(listen())
    await asyncio.sleep(0.05)
    await store.publish("other", "ignored")
    await store.publish("events", "one")
    await store.publish("events", "two")
    await asyncio.wait_for(task, 1)
    assert received == ["one", "two"]


async def test_session_hub_shares_records_and_notices_through_the_store(store, monkeypatch):
    """Two hubs stand for two instances: a session opened on one is served by the other."""
    from app.features.mcp.gateway.services import mcp_sessions as hub_module
    from app.features.mcp.gateway.services.mcp_sessions import LIST_CHANGED, McpSessionHub

    monkeypatch.setattr("app.core.shared_store.use_shared_store", lambda: True)
    monkeypatch.setattr("app.core.shared_store.shared_store", lambda: store)
    first, second = McpSessionHub(), McpSessionHub()
    await first.start()
    await second.start()
    try:
        await asyncio.sleep(0.05)
        assert await first.open("s1", "user_1", "agent_1", "client_1") is not None
        served = await second.get("s1", "user_1", "client_1")
        assert served is not None and served.agent_id == "agent_1"
        assert await second.get("s1", "someone_else", "client_1") is None

        await first.notify(["agent_1"])
        assert await asyncio.wait_for(served.queue.get(), 1) == LIST_CHANGED

        # A newer session for the same agent and client closes the old one everywhere.
        assert await first.open("s2", "user_1", "agent_1", "client_1") is not None
        assert await asyncio.wait_for(served.queue.get(), 1) is None
        assert await second.get("s1", "user_1", "client_1") is None
        assert hub_module.CHANNEL == "gateway_mcp_events"
    finally:
        await first.stop()
        await second.stop()


# PostgreSQL only: the races and NOTIFY that SQLite cannot show. Set SHARED_STORE_POSTGRES_URL to a
# scratch database (postgresql+asyncpg://...) to run them; the table is made and dropped here.
POSTGRES_URL = os.environ.get("SHARED_STORE_POSTGRES_URL", "")
postgres_only = pytest.mark.skipif(not POSTGRES_URL, reason="SHARED_STORE_POSTGRES_URL is not set")


@pytest.fixture
async def postgres_store():
    engine = create_async_engine(POSTGRES_URL, pool_size=25)
    async with engine.begin() as connection:
        await connection.run_sync(SharedKey.__table__.drop, checkfirst=True)
        await connection.run_sync(SharedKey.__table__.create)
    yield SharedStore(async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession))
    async with engine.begin() as connection:
        await connection.run_sync(SharedKey.__table__.drop)
    await engine.dispose()


@postgres_only
async def test_postgres_racing_hits_on_one_counter_are_each_counted(postgres_store):
    counts = await asyncio.gather(*(postgres_store.incr("race", 60) for _ in range(20)))
    assert sorted(counts) == list(range(1, 21))


@postgres_only
async def test_postgres_racing_lock_takers_get_it_once(postgres_store):
    taken = await asyncio.gather(*(postgres_store.set("lock", f"o{i}", ex=25, nx=True) for i in range(20)))
    assert taken.count(True) == 1


@postgres_only
async def test_postgres_racing_totp_claims_accept_a_step_once(postgres_store):
    claimed = await asyncio.gather(*(postgres_store.advance("totp", 7, 90) for _ in range(20)))
    assert claimed.count(True) == 1


@postgres_only
async def test_postgres_notify_reaches_a_listener(postgres_store):
    received: list[str] = []

    async def listen():
        async for message in postgres_store.listen("gateway_mcp_events"):
            received.append(message)
            return

    task = asyncio.create_task(listen())
    await asyncio.sleep(0.3)
    await postgres_store.publish("gateway_mcp_events", '{"kind": "notify", "agent_ids": ["a"]}')
    await asyncio.wait_for(task, 5)
    assert received == ['{"kind": "notify", "agent_ids": ["a"]}']
