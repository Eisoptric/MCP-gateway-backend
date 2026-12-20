from __future__ import annotations

import hashlib
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Agent, User

# Agent-created MCP Gateway agents. One OAuth client can name several products, but not without bound.
MAX_AGENTS_PER_CLIENT = 5
MAX_AGENTS_PER_USER = 25


class ClientAgentMixin:
    """Provisioning, ownership, and lookup for OAuth-connected MCP Gateway client agents."""

    async def _client_for_call(
        self,
        session: AsyncSession,
        user: User,
        agent_id: str,
        profile_id: str,
        client_name: str,
        client_id: str,
    ) -> Agent | None:
        if agent_id:
            agent = await session.get(Agent, agent_id)
            return agent if self._owns(agent, user, client_id) else None
        if not profile_id or not client_name or not client_id:
            return None
        return await self._client_agent(session, user, profile_id, client_name, client_id)

    def _owns(self, agent: Agent | None, user: User, client_id: str) -> bool:
        if agent is None or agent.organization_id != user.organization_id or not client_id:
            return False
        settings = agent.settings or {}
        return (
            settings.get("origin") == "gateway_mcp"
            and settings.get("registered_user_id") == user.id
            and settings.get("client_id") == client_id
        )

    def _legacy_id(self, profile_id: str, name: str, client_id: str) -> str:
        digest = hashlib.sha256(f"{profile_id}\n{client_id}\n{name}".encode()).hexdigest()[:24]
        return f"mcp_{digest}"

    def _stable_id(self, profile_id: str, user_id: str, name: str) -> str:
        digest = hashlib.sha256(f"{profile_id}\n{user_id}\n{name}".encode()).hexdigest()[:24]
        return f"mcp_{digest}"

    def _product_name(self, params: dict[str, Any], client_name: str) -> str:
        info = params.get("clientInfo") if isinstance(params.get("clientInfo"), dict) else {}
        name = str(info.get("name") or client_name or "Agent").strip()
        return name[:255] or "Agent"

    async def _connect_client(
        self,
        session: AsyncSession,
        user: User,
        agent_id: str,
        profile_id: str,
        params: dict[str, Any],
        client_id: str = "",
        client_name: str = "",
    ) -> str:
        """Create or refresh the agent for this client. Returns an error message when refused."""
        from app.features.mcp.gateway.services import gateway_mcp as _gw

        if not client_id:
            return ""
        name = self._product_name(params, client_name)
        existing = await session.get(Agent, agent_id) if agent_id else None
        if existing is not None and not self._owns(existing, user, client_id):
            return ""
        agent = existing or await self._owned_client_agent(session, user, profile_id, name, client_id)
        locked = False
        if agent is None:
            await self._lock_user(session, user)
            locked = True
            agent = await self._owned_client_agent(session, user, profile_id, name, client_id)
        if agent is None:
            refused = await self._over_agent_limit(session, user, client_id)
            if refused:
                return refused
            agent = await self._new_client_agent(session, user, profile_id, name, client_id)
            if agent is None:
                return ""
        settings = dict(agent.settings or {})
        current_profile = str(settings.get("profile_id") or "")
        current_user = str(settings.get("registered_user_id") or "")
        if current_profile and current_profile != profile_id:
            return ""
        if current_user and current_user != user.id:
            return ""
        settings["origin"] = "gateway_mcp"
        settings["profile_id"] = current_profile or profile_id
        settings["registered_user_id"] = user.id
        settings["client_id"] = client_id
        settings["client_name"] = name
        agent.settings = settings
        agent.name = name
        agent.last_seen_at = _gw.utcnow()
        await session.flush()
        if locked:
            await session.commit()
        return ""

    async def _owned_client_agent(
        self,
        session: AsyncSession,
        user: User,
        profile_id: str,
        name: str,
        client_id: str,
    ) -> Agent | None:
        agent = await self._find_client_agent(session, user, profile_id, name, client_id)
        return agent if agent is not None and self._owns(agent, user, client_id) else None

    async def _lock_user(self, session: AsyncSession, user: User) -> None:
        await session.execute(select(User.id).where(User.id == user.id).with_for_update(key_share=True))

    async def _new_client_agent(
        self,
        session: AsyncSession,
        user: User,
        profile_id: str,
        name: str,
        client_id: str,
    ) -> Agent | None:
        """Insert this client's agent, or take the one a concurrent initialize just inserted."""
        for ident in (self._stable_id(profile_id, user.id, name), self._legacy_id(profile_id, name, client_id)):
            taken = await session.get(Agent, ident)
            if taken is None:
                return await self._insert_client_agent(session, user, ident, name, client_id)
            if self._owns(taken, user, client_id):
                return taken
        return None

    async def _insert_client_agent(
        self,
        session: AsyncSession,
        user: User,
        ident: str,
        name: str,
        client_id: str,
    ) -> Agent | None:
        agent = Agent(
            id=ident,
            organization_id=user.organization_id,
            name=name,
            description="",
            settings={"created_client_id": client_id},
        )
        try:
            async with session.begin_nested():
                session.add(agent)
                await session.flush()
        except IntegrityError:
            winner = await session.get(Agent, ident, populate_existing=True)
            if winner is None:
                raise
            return winner if self._owns(winner, user, client_id) else None
        return agent

    async def _over_agent_limit(self, session: AsyncSession, user: User, client_id: str) -> str:
        from app.features.mcp.gateway.services import gateway_mcp as _gw

        result = await session.execute(select(Agent).where(Agent.organization_id == user.organization_id))
        mine = [
            agent
            for agent in result.scalars().all()
            if (agent.settings or {}).get("origin") == "gateway_mcp"
            and (agent.settings or {}).get("registered_user_id") == user.id
        ]
        if len(mine) >= _gw.MAX_AGENTS_PER_USER:
            return "agent_limit. This account already has the maximum number of connected agents. Remove one in Eisoptric first."
        from_client = [
            agent
            for agent in mine
            if str((agent.settings or {}).get("created_client_id") or (agent.settings or {}).get("client_id") or "") == client_id
        ]
        if len(from_client) >= _gw.MAX_AGENTS_PER_CLIENT:
            return "agent_limit. This connection already created the maximum number of agents. Reuse an existing client name."
        return ""

    async def _find_client_agent(
        self,
        session: AsyncSession,
        user: User,
        profile_id: str,
        name: str,
        client_id: str,
    ) -> Agent | None:
        matches: list[Agent] = []
        for ident in (self._stable_id(profile_id, user.id, name), self._legacy_id(profile_id, name, client_id)):
            direct = await session.get(Agent, ident)
            if self._same_client(direct, user, profile_id, name) and direct not in matches:
                matches.append(direct)
        for agent in await self._profile_agents(session, user, profile_id):
            if self._same_client(agent, user, profile_id, name) and agent not in matches:
                matches.append(agent)
        if not matches:
            return None
        matches.sort(
            key=lambda agent: (
                (agent.settings or {}).get("client_id") != client_id,
                agent.tool_set_id is None,
                agent.created_at,
            )
        )
        return matches[0]

    def _same_client(self, agent: Agent | None, user: User, profile_id: str, name: str) -> bool:
        if agent is None or agent.organization_id != user.organization_id:
            return False
        settings = agent.settings or {}
        if settings.get("origin") != "gateway_mcp":
            return False
        if settings.get("registered_user_id") != user.id:
            return False
        if str(settings.get("profile_id") or "") not in {"", profile_id}:
            return False
        stored = str(settings.get("client_name") or agent.name or "")
        return stored == name

    async def _client_agent(
        self,
        session: AsyncSession,
        user: User,
        profile_id: str,
        client_name: str,
        client_id: str,
    ) -> Agent | None:
        name = client_name.strip()[:255] or "Agent"
        found = await self._find_client_agent(session, user, profile_id, name, client_id)
        if found is not None and self._owns(found, user, client_id):
            return found
        return None

    async def _profile_agents(self, session: AsyncSession, user: User, profile_id: str) -> list[Agent]:
        result = await session.execute(
            select(Agent)
            .where(Agent.organization_id == user.organization_id)
            .order_by(Agent.last_seen_at.desc())
        )
        matched: list[Agent] = []
        for agent in result.scalars().all():
            settings = agent.settings or {}
            if settings.get("origin") == "gateway_mcp" and settings.get("profile_id") == profile_id:
                matched.append(agent)
        return matched

    async def _bind_profile(
        self,
        session: AsyncSession,
        agent_id: str,
        user: User,
        profile_id: str,
        client_id: str,
    ) -> None:
        if not profile_id or not agent_id or not client_id:
            return
        agent = await session.get(Agent, agent_id)
        if not self._owns(agent, user, client_id):
            return
        settings = dict(agent.settings or {})
        if settings.get("profile_id"):
            return
        settings["profile_id"] = profile_id
        agent.settings = settings
        await session.flush()
