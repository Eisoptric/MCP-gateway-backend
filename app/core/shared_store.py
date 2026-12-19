"""Short-lived values every instance sees, kept in PostgreSQL. It took over from Redis.

Each value is a row of shared_keys with an expiry in Unix seconds; a row past it counts as
absent and is deleted now and then. Every write is a single statement, so two instances racing
for the same key see the result one at a time, as they did with Redis.

Notices between instances (publish and listen) go over PostgreSQL LISTEN/NOTIFY. Another
database (SQLite in tests) has no NOTIFY: there a notice reaches only listeners in this process.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import AsyncIterator
from contextlib import suppress

from sqlalchemy import case, delete, select, text, update

from app.core.config import get_settings

logger = logging.getLogger(__name__)

# Expired rows are deleted once every this many writes from one process.
_PURGE_EVERY = 500
# How long a listener waits for a notice before it checks that its connection still answers.
_LISTEN_CHECK_SECONDS = 30.0


def _table():
    from app.shared.models.shared_key import SharedKey

    return SharedKey.__table__


class SharedStore:
    """The Redis operations the gateway used, as statements on shared_keys."""

    def __init__(self, sessions=None) -> None:
        # A session factory. None means the application's own, looked up when first needed.
        self._sessions = sessions
        self._writes = 0
        self._local_listeners: dict[str, set[asyncio.Queue]] = {}

    def _factory(self):
        if self._sessions is None:
            from app.db.database import SessionLocal

            self._sessions = SessionLocal
        return self._sessions

    @staticmethod
    def _insert(session):
        if session.bind.dialect.name == "postgresql":
            from sqlalchemy.dialects.postgresql import insert
        else:
            from sqlalchemy.dialects.sqlite import insert
        return insert(_table())

    @staticmethod
    def _is_postgres(session) -> bool:
        return session.bind.dialect.name == "postgresql"

    async def _write(self, build):
        """Run the statement build(session) makes, commit, and return its result's rows."""
        async with self._factory()() as session:
            result = await session.execute(build(session))
            rows = result.all() if result.returns_rows else []
            await session.commit()
        self._writes += 1
        if self._writes % _PURGE_EVERY == 0:
            with suppress(Exception):
                await self.purge_expired()
        return rows

    async def ping(self) -> None:
        async with self._factory()() as session:
            await session.execute(text("SELECT 1"))

    async def incr(self, key: str, ttl: int) -> int:
        """Add one to key's count and return it. A new or expired count starts at one and lives ttl seconds."""
        now = time.time()
        expires = now + ttl
        table = _table()

        def build(session):
            statement = self._insert(session).values(key=key, value=None, count=1, expires_at=expires)
            expired = table.c.expires_at <= now
            return statement.on_conflict_do_update(
                index_elements=[table.c.key],
                set_={
                    "count": case((expired, 1), else_=table.c.count + 1),
                    "expires_at": case((expired, expires), else_=table.c.expires_at),
                },
            ).returning(table.c.count)

        rows = await self._write(build)
        return int(rows[0][0])

    async def decr_floor(self, key: str) -> None:
        """Give one back from key's count, never below zero and never creating the key."""
        table = _table()
        await self._write(
            lambda _session: update(table)
            .where(table.c.key == key, table.c.expires_at > time.time(), table.c.count > 0)
            .values(count=table.c.count - 1)
        )

    async def count(self, key: str) -> int:
        table = _table()
        async with self._factory()() as session:
            found = await session.scalar(
                select(table.c.count).where(table.c.key == key, table.c.expires_at > time.time())
            )
        return int(found or 0)

    async def get(self, key: str) -> str | None:
        table = _table()
        async with self._factory()() as session:
            return await session.scalar(
                select(table.c.value).where(table.c.key == key, table.c.expires_at > time.time())
            )

    async def set(self, key: str, value: str, *, ex: int, nx: bool = False, xx: bool = False) -> bool:
        """Store value for ex seconds. nx: only if key is absent. xx: only if it is present."""
        now = time.time()
        expires = now + ex
        table = _table()
        if xx:
            async with self._factory()() as session:
                result = await session.execute(
                    update(table)
                    .where(table.c.key == key, table.c.expires_at > now)
                    .values(value=value, count=0, expires_at=expires)
                )
                await session.commit()
            return bool(result.rowcount)

        def build(session):
            statement = self._insert(session).values(key=key, value=value, count=0, expires_at=expires)
            return statement.on_conflict_do_update(
                index_elements=[table.c.key],
                set_={"value": value, "count": 0, "expires_at": expires},
                where=(table.c.expires_at <= now) if nx else None,
            ).returning(table.c.key)

        return bool(await self._write(build))

    async def advance(self, key: str, step: int, ttl: int) -> bool:
        """Move key's count up to step, kept ttl seconds. False when it is already at step or past it."""
        now = time.time()
        expires = now + ttl
        table = _table()

        def build(session):
            statement = self._insert(session).values(key=key, value=None, count=step, expires_at=expires)
            return statement.on_conflict_do_update(
                index_elements=[table.c.key],
                set_={"count": step, "expires_at": expires},
                where=(table.c.count < step) | (table.c.expires_at <= now),
            ).returning(table.c.key)

        return bool(await self._write(build))

    async def delete(self, key: str) -> None:
        table = _table()
        await self._write(lambda _session: delete(table).where(table.c.key == key))

    async def delete_if(self, key: str, value: str) -> bool:
        """Delete key only while it still holds value: a lock released by the task that took it."""
        table = _table()
        async with self._factory()() as session:
            result = await session.execute(delete(table).where(table.c.key == key, table.c.value == value))
            await session.commit()
        return bool(result.rowcount)

    async def purge_expired(self) -> None:
        table = _table()
        async with self._factory()() as session:
            await session.execute(delete(table).where(table.c.expires_at <= time.time()))
            await session.commit()

    async def publish(self, channel: str, message: str) -> None:
        async with self._factory()() as session:
            if self._is_postgres(session):
                await session.execute(
                    text("SELECT pg_notify(:channel, :message)"), {"channel": channel, "message": message}
                )
                await session.commit()
                return
        for queue in list(self._local_listeners.get(channel, ())):
            queue.put_nowait(message)

    async def listen(self, channel: str) -> AsyncIterator[str]:
        """Every message published on channel from now on, from any instance.

        Holds one database connection for as long as it runs. Raises when that connection is
        lost; the caller starts listening again.
        """
        queue: asyncio.Queue[str] = asyncio.Queue()
        async with self._factory()() as session:
            postgres = self._is_postgres(session)
            if not postgres:
                listeners = self._local_listeners.setdefault(channel, set())
                listeners.add(queue)
                try:
                    while True:
                        yield await queue.get()
                finally:
                    listeners.discard(queue)
                return
            connection = await session.connection()
            raw = await connection.get_raw_connection()
            driver = raw.driver_connection

            def received(_connection, _pid, _channel, payload) -> None:
                queue.put_nowait(payload)

            await driver.add_listener(channel, received)
            try:
                while True:
                    try:
                        yield await asyncio.wait_for(queue.get(), _LISTEN_CHECK_SECONDS)
                    except TimeoutError:
                        # A connection that broke quietly delivers nothing; asking it something shows it.
                        await driver.fetchval("SELECT 1")
            finally:
                with suppress(Exception):
                    await driver.remove_listener(channel, received)


def use_shared_store() -> bool:
    """Whether limits, marks and sessions are shared between instances. Tests and a single local
    process keep them in memory instead."""
    return not get_settings().in_process_runtime


_store: SharedStore | None = None


def shared_store() -> SharedStore:
    global _store
    if _store is None:
        _store = SharedStore()
    return _store
