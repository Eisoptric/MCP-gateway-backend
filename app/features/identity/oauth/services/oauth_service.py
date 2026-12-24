from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta
from urllib.parse import urlparse

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.ids import as_utc, new_id, utcnow
from app.models import User
from app.features.identity.oauth.models.oauth import OAuthAccess, OAuthClient, OAuthGrant
from app.features.identity.auth.services.auth_service import hash_token

ACCESS_TTL = timedelta(hours=1)
REFRESH_TTL = timedelta(days=30)
# How long one sign-in lasts for an agent. Each refresh rotates the token and grants up to
# REFRESH_TTL more, but never past this from the authorization the family started with.
REFRESH_FAMILY_TTL = timedelta(days=90)
CODE_TTL = timedelta(minutes=5)
SCOPE = "eisoptric.mcp"

_aware = as_utc


def pkce_s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


_PKCE_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def challenge_valid(challenge: str) -> bool:
    """An S256 challenge is the 43-character base64url SHA-256 of the verifier."""
    value = challenge.rstrip("=")
    return len(value) == 43 and all(char in _PKCE_CHARS for char in value)


def verifier_valid(verifier: str) -> bool:
    return 43 <= len(verifier) <= 128 and all(char in _PKCE_CHARS for char in verifier)


# A native app registers its own scheme (cursor://...), so schemes cannot be an allowlist.
# These are the ones a browser would run or read as content instead of handing to an app.
_UNSAFE_REDIRECT_SCHEMES = frozenset({"javascript", "data", "file", "blob", "filesystem", "vbscript", "about", "view-source"})


def redirect_allowed(uri: str) -> bool:
    parsed = urlparse(uri)
    if parsed.fragment or not parsed.scheme or parsed.scheme.lower() in _UNSAFE_REDIRECT_SCHEMES:
        return False
    if parsed.scheme == "https":
        return bool(parsed.hostname)
    if parsed.scheme == "http":
        return (parsed.hostname or "").lower() in {"localhost", "127.0.0.1"}
    return bool(parsed.netloc or parsed.path)


class OAuthService:
    async def register(
        self,
        session: AsyncSession,
        *,
        name: str,
        redirect_uris: list[str],
    ) -> OAuthClient:
        label = name.strip()[:255]
        wanted = sorted({uri.strip() for uri in redirect_uris if uri.strip()})
        existing = await session.scalars(select(OAuthClient).where(OAuthClient.name == label))
        for client in existing:
            current = sorted({str(uri).strip() for uri in (client.redirect_uris or []) if str(uri).strip()})
            if current == wanted:
                return client
        client = OAuthClient(
            id="oac_" + secrets.token_urlsafe(16),
            name=label,
            redirect_uris=wanted,
        )
        session.add(client)
        await session.flush()
        return client

    async def client_for(self, session: AsyncSession, client_id: str) -> OAuthClient | None:
        if not client_id:
            return None
        return await session.get(OAuthClient, client_id)

    def matching_redirect(self, client: OAuthClient, redirect_uri: str) -> bool:
        return redirect_uri in list(client.redirect_uris or [])

    async def issue_code(
        self,
        session: AsyncSession,
        *,
        client: OAuthClient,
        user: User,
        redirect_uri: str,
        code_challenge: str,
    ) -> str:
        raw = "oacode_" + secrets.token_urlsafe(32)
        session.add(
            OAuthGrant(
                id=new_id("grant"),
                code_hash=hash_token(raw),
                client_id=client.id,
                user_id=user.id,
                redirect_uri=redirect_uri,
                code_challenge=code_challenge,
                expires_at=utcnow() + CODE_TTL,
            )
        )
        await session.flush()
        return raw

    async def exchange_code(
        self,
        session: AsyncSession,
        *,
        code: str,
        client_id: str,
        redirect_uri: str,
        code_verifier: str,
    ) -> tuple[str, str, int] | None:
        result = await session.execute(
            select(OAuthGrant).where(OAuthGrant.code_hash == hash_token(code))
        )
        grant = result.scalar_one_or_none()
        if grant is None:
            return None
        if grant.used_at is not None:
            # The code was used before: whoever presents it now may have stolen it. End every
            # token issued from it (RFC 6749 section 4.1.2).
            await self._revoke_grant_tokens(session, grant.id)
            return None
        if grant.client_id != client_id:
            return None
        if grant.redirect_uri != redirect_uri or _aware(grant.expires_at) <= utcnow():
            return None
        if not verifier_valid(code_verifier):
            return None
        expected = pkce_s256(code_verifier)
        presented = grant.code_challenge.strip().rstrip("=")
        if len(expected) != len(presented) or not hmac.compare_digest(expected, presented):
            return None
        # Claim the code in one conditional UPDATE so two concurrent exchanges cannot both succeed.
        claimed = await session.execute(
            update(OAuthGrant)
            .where(OAuthGrant.id == grant.id, OAuthGrant.used_at.is_(None))
            .values(used_at=utcnow())
            .execution_options(synchronize_session=False)
        )
        if claimed.rowcount != 1:
            # Another exchange of the same code won the race; this one is the replay.
            await self._revoke_grant_tokens(session, grant.id)
            return None
        return await self._issue_tokens(
            session,
            client_id=client_id,
            user_id=grant.user_id,
            grant_id=grant.id,
            family_started_at=utcnow(),
        )

    async def refresh(
        self,
        session: AsyncSession,
        *,
        refresh_token: str,
        client_id: str,
    ) -> tuple[str, str, int] | None:
        result = await session.execute(
            select(OAuthAccess).where(OAuthAccess.refresh_hash == hash_token(refresh_token))
        )
        current = result.scalar_one_or_none()
        if current is None or current.client_id != client_id:
            return None
        if current.revoked_at is not None:
            # A rotated refresh token came back: someone holds a stolen copy. End the whole family.
            await self._revoke_client_tokens(session, user_id=current.user_id, client_id=client_id)
            return None
        if _aware(current.refresh_expires_at) <= utcnow():
            return None
        started = _aware(current.family_started_at or current.created_at)
        if started + REFRESH_FAMILY_TTL <= utcnow():
            return None
        claimed = await session.execute(
            update(OAuthAccess)
            .where(OAuthAccess.id == current.id, OAuthAccess.revoked_at.is_(None))
            .values(revoked_at=utcnow())
            .execution_options(synchronize_session=False)
        )
        if claimed.rowcount != 1:
            return None
        # The access token may have been bound after this refresh request loaded it but before
        # the conditional revoke won the row lock. Carry the committed binding, not stale state.
        await session.refresh(current, attribute_names=["agent_id"])
        return await self._issue_tokens(
            session,
            client_id=client_id,
            user_id=current.user_id,
            grant_id=current.grant_id,
            family_started_at=started,
            agent_id=current.agent_id,
        )

    async def _revoke_grant_tokens(self, session: AsyncSession, grant_id: str) -> None:
        from app.db.database import error_side_effect

        async with error_side_effect(session) as target:
            await target.execute(
                update(OAuthAccess)
                .where(OAuthAccess.grant_id == grant_id, OAuthAccess.revoked_at.is_(None))
                .values(revoked_at=utcnow())
                .execution_options(synchronize_session=False)
            )

    async def _revoke_client_tokens(self, session: AsyncSession, *, user_id: str, client_id: str) -> None:
        from app.db.database import error_side_effect

        async with error_side_effect(session) as target:
            await target.execute(
                update(OAuthAccess)
                .where(
                    OAuthAccess.user_id == user_id,
                    OAuthAccess.client_id == client_id,
                    OAuthAccess.revoked_at.is_(None),
                )
                .values(revoked_at=utcnow())
                .execution_options(synchronize_session=False)
            )

    async def revoke_user_tokens(self, session: AsyncSession, user_id: str) -> None:
        now = utcnow()
        access = await session.execute(
            select(OAuthAccess).where(
                OAuthAccess.user_id == user_id,
                OAuthAccess.revoked_at.is_(None),
            )
        )
        for record in access.scalars():
            record.revoked_at = now
        grants = await session.execute(
            select(OAuthGrant).where(
                OAuthGrant.user_id == user_id,
                OAuthGrant.used_at.is_(None),
            )
        )
        for grant in grants.scalars():
            grant.used_at = now
        await session.flush()

    async def user_from_access_token(
        self,
        session: AsyncSession,
        token: str,
    ) -> tuple[User, str, str, str, str] | None:
        if not token.startswith("sat_oa_"):
            return None
        result = await session.execute(
            select(OAuthAccess).where(OAuthAccess.access_hash == hash_token(token))
        )
        record = result.scalar_one_or_none()
        if record is None or record.revoked_at is not None or _aware(record.expires_at) <= utcnow():
            return None
        user_result = await session.execute(
            select(User).options(selectinload(User.organization)).where(User.id == record.user_id)
        )
        user = user_result.scalar_one_or_none()
        if user is None or user.status != "active":
            return None
        client = await session.get(OAuthClient, record.client_id)
        return (
            user,
            client.name if client is not None else "Agent",
            record.client_id,
            record.id,
            record.agent_id or "",
        )

    async def bind_access_agent(self, session: AsyncSession, access_id: str, agent_id: str) -> bool:
        """Bind one active access-token family to its first agent, or confirm that binding."""
        if not access_id or not agent_id:
            return False
        claimed = await session.execute(
            update(OAuthAccess)
            .where(
                OAuthAccess.id == access_id,
                OAuthAccess.revoked_at.is_(None),
                OAuthAccess.agent_id.is_(None) | (OAuthAccess.agent_id == agent_id),
            )
            .values(agent_id=agent_id)
            .execution_options(synchronize_session=False)
        )
        return claimed.rowcount == 1

    async def _issue_tokens(
        self,
        session: AsyncSession,
        *,
        client_id: str,
        user_id: str,
        grant_id: str | None,
        family_started_at: datetime,
        agent_id: str | None = None,
    ) -> tuple[str, str, int]:
        access = "sat_oa_" + secrets.token_urlsafe(32)
        refresh = "sat_or_" + secrets.token_urlsafe(32)
        now = utcnow()
        family_ends = _aware(family_started_at) + REFRESH_FAMILY_TTL
        expires_at = min(now + ACCESS_TTL, family_ends)
        session.add(
            OAuthAccess(
                id=new_id("oat"),
                access_hash=hash_token(access),
                refresh_hash=hash_token(refresh),
                client_id=client_id,
                user_id=user_id,
                agent_id=agent_id,
                expires_at=expires_at,
                refresh_expires_at=min(now + REFRESH_TTL, family_ends),
                grant_id=grant_id,
                family_started_at=family_started_at,
            )
        )
        await session.flush()
        return access, refresh, max(0, int((expires_at - now).total_seconds()))


oauth_service = OAuthService()
