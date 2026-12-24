from __future__ import annotations

import json

from sqlalchemy.ext.asyncio import AsyncSession

from app.models import McpServer
from app.features.credentials.vault.services.secret_vault import delete_secret, get_secret, put_secret


class McpGrantGenerationMismatch(Exception):
    """The vault grant belongs to a different endpoint/connection generation."""


def grant_id(server_id: str) -> str:
    return f"mcp-{server_id}"


def _empty() -> dict[str, str]:
    return {"access_token": "", "refresh_token": "", "client_secret": ""}


async def read_grant(session: AsyncSession, server: McpServer, *, fresh: bool = False) -> dict[str, str]:
    if not server.credential_id:
        return _empty()
    raw = await get_secret(session, server.credential_id, server.organization_id, fresh=fresh)
    return _parse(raw, expected_generation=server.connection_generation)


async def write_grant(session: AsyncSession, server: McpServer, grant: dict[str, str]) -> None:
    secret_id = grant_id(server.id)
    body = _empty()
    body.update({key: str(grant.get(key) or "") for key in body})
    if not any(body.values()):
        await delete_secret(session, secret_id, server.organization_id)
        server.credential_id = ""
        return
    body["connection_generation"] = server.connection_generation
    await put_secret(session, secret_id, json.dumps(body), server.organization_id)
    server.credential_id = secret_id


def _parse(raw: str, *, expected_generation: str = "") -> dict[str, str]:
    if not raw:
        return _empty()
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return _empty()
    if not isinstance(data, dict):
        return _empty()
    stored_generation = str(data.get("connection_generation") or "")
    # Grants written before connection generations were introduced remain usable. Every new
    # write is stamped, so a replacement grant observed alongside the previous database row is
    # refused instead of being sent to that row's endpoint.
    if stored_generation and stored_generation != expected_generation:
        raise McpGrantGenerationMismatch()
    return {
        "access_token": str(data.get("access_token") or ""),
        "refresh_token": str(data.get("refresh_token") or ""),
        "client_secret": str(data.get("client_secret") or ""),
    }
