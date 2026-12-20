from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from sqlalchemy import event, inspect
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from app.core.config import get_settings


class Base(DeclarativeBase):
    pass


def engine_options(url: str, settings) -> dict:
    """Keyword arguments for create_async_engine. Separate from the engine so tests can read them."""
    kwargs: dict = {"echo": False}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
        return kwargs
    kwargs.update(
        pool_size=max(1, int(settings.db_pool_size)),
        max_overflow=max(0, int(settings.db_max_overflow)),
        pool_timeout=float(settings.db_pool_timeout),
        pool_recycle=int(settings.db_pool_recycle),
        # A connection the database or a proxy dropped is replaced instead of failing a request.
        pool_pre_ping=True,
    )
    if url.startswith("postgresql+asyncpg") and settings.db_command_timeout > 0:
        kwargs["connect_args"] = {"command_timeout": float(settings.db_command_timeout)}
    return kwargs


def _build_engine(url: str):
    return create_async_engine(url, **engine_options(url, get_settings()))


settings = get_settings()
engine = _build_engine(settings.database_url)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

if settings.database_url.startswith("sqlite"):

    @event.listens_for(engine.sync_engine, "connect")
    def _enable_sqlite_fk(dbapi_connection, _connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


async def _refresh_expired(session: AsyncSession) -> None:
    for obj in list(session.identity_map.values()):
        state = inspect(obj)
        if not state.persistent or not state.expired_attributes:
            continue
        cols = [attr.key for attr in state.mapper.column_attrs if attr.key in state.expired_attributes]
        if cols:
            await session.refresh(obj, attribute_names=cols)


@asynccontextmanager
async def error_side_effect(session: AsyncSession) -> AsyncGenerator[AsyncSession, None]:
    """Discard uncommitted partial business writes on `session`, then commit a terminal security
    state change (invalidation, lockout, revocation, audit) on the SAME connection before raising
    HTTPException.

    Using the same session after rollback() avoids opening a second pooled connection, preventing
    both PostgreSQL row-lock self-deadlocks and connection-pool starvation under burst load.
    """
    await session.rollback()
    await _refresh_expired(session)
    try:
        yield session
        await _refresh_expired(session)
        await session.commit()
    except Exception:
        await session.rollback()
        raise


@asynccontextmanager
async def standalone_counter(session: AsyncSession) -> AsyncGenerator[AsyncSession, None]:
    """Commit a standalone counter/throttle update immediately without holding row locks.

    Reuses `session` directly when it holds no uncommitted ORM state (1 connection), and only
    falls back to a short-lived side session on an untouched counter/throttle table when `session`
    already carries pending ORM objects.
    """
    if not session.new and not session.dirty and not session.deleted:
        try:
            yield session
            await _refresh_expired(session)
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        return
    factory = async_sessionmaker(session.bind, expire_on_commit=False, class_=AsyncSession)
    async with factory() as side_session:
        try:
            yield side_session
            await side_session.commit()
        except Exception:
            await side_session.rollback()
            raise


async def get_session() -> AsyncGenerator[AsyncSession, None]:
    async with SessionLocal() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise
        else:
            try:
                await session.commit()
            except Exception:
                await session.rollback()
                raise
