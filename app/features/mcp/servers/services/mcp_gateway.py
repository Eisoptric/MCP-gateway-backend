from __future__ import annotations

from collections.abc import Sequence

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.features.mcp.servers.services.mcp_remote import redact_url
from app.models import McpServer


def server_connected(server: McpServer) -> bool:
    """Stateless connection status derived directly from the stored MCP server row."""
    return server.status == "active" and bool(server.endpoint)


def organization_mcp_snapshot(servers: Sequence[McpServer]) -> dict:
    """Build an organization's MCP gateway status directly from DB rows (safe across Cloud Run instances)."""
    ordered = sorted(servers, key=lambda item: item.name)
    connected = sum(1 for server in ordered if server_connected(server))
    total = len(ordered)
    return {
        "status": "connected" if total and connected == total else ("degraded" if connected else "disconnected"),
        "connected": connected,
        "total": total,
        "servers": [
            {
                "id": server.id,
                "name": server.name,
                "endpoint": redact_url(server.endpoint),
                "connected": server_connected(server),
                "error": None,
            }
            for server in ordered
        ],
    }


async def load_org_mcp_snapshot(session: AsyncSession, organization_id: str) -> dict:
    rows = list(
        (
            await session.scalars(
                select(McpServer)
                .where(McpServer.organization_id == organization_id)
                .order_by(McpServer.name.asc())
            )
        ).all()
    )
    return organization_mcp_snapshot(rows)
