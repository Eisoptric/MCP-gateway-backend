from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager, suppress
import ipaddress
import json
import os
import re
import secrets
import weakref
from dataclasses import dataclass
from datetime import timedelta
from typing import Any
from urllib.parse import urlencode, urlparse

import httpx
from fastapi import HTTPException, status
from fastapi.responses import HTMLResponse
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.ids import as_utc, new_id, utcnow
from app.models import Employee, McpOAuthPending, McpServer, Organization, User
from app.features.identity.auth.services.auth_service import hash_token
from app.features.execution.activity.services.audit_service import audit_service
from app.features.credentials.vault.services.credential_service import open_secret, seal
from app.features.mcp.oauth.services.mcp_oauth_page import render_oauth_callback_page as _page
from app.features.mcp.servers.services.mcp_grant import McpGrantGenerationMismatch, read_grant, write_grant
from app.features.mcp.servers.services import mcp_endpoint as _endpoint_checks
from app.features.mcp.servers.services.mcp_endpoint import async_require_mcp_endpoint
from app.features.mcp.servers.services.mcp_remote import (
    McpUnauthorized,
    forget_remote_sessions,
    list_remote_tools,
)
from app.features.identity.oauth.services.oauth_service import pkce_s256
from app.features.organization.org.services.access import allows
from app.features.organization.org.services.accounts import suspended

PENDING_TTL = timedelta(minutes=15)
# How long a finished sign-in's outcome stays readable after its deadline.
OUTCOME_TTL = timedelta(minutes=10)
# What a refresh reads from the connection row, reloaded once the row is locked.
_GRANT_COLUMNS = (
    "connection_generation",
    "credential_id",
    "token_expires_at",
    "oauth_token_endpoint",
    "oauth_client_id",
    "oauth_resource",
)

_refresh_locks: weakref.WeakValueDictionary[str, asyncio.Lock] = weakref.WeakValueDictionary()


def _refresh_lock(server_id: str) -> asyncio.Lock:
    """One lock per connection in this process. Automatically reclaimed once no task holds or awaits it."""
    lock = _refresh_locks.get(server_id)
    if lock is None:
        lock = asyncio.Lock()
        _refresh_locks[server_id] = lock
    return lock


@asynccontextmanager
async def _distributed_refresh_lock(server_id: str):
    """Serialize token refreshes per server across tasks and (outside tests) instances, without
    holding a PostgreSQL FOR UPDATE lock or a connection across external HTTP calls: the lock is
    a shared_keys row that expires on its own if its holder dies."""
    async with _refresh_lock(server_id):
        from app.core.shared_store import shared_store, use_shared_store

        client = shared_store() if use_shared_store() else None
        if client is None:
            yield
            return
        key = f"gateway:mcp-refresh:{server_id}"
        owner = secrets.token_hex(16)
        acquired = False
        try:
            for _ in range(500):
                if await client.set(key, owner, nx=True, ex=25):
                    acquired = True
                    break
                await asyncio.sleep(0.05)
        except Exception:
            acquired = False
        try:
            yield
        finally:
            if acquired:
                with suppress(Exception):
                    await client.delete_if(key, owner)
MAX_OAUTH_RESPONSE_BYTES = 256 * 1024
BROWSER_COOKIE_PREFIX = "gateway_mcp_"
CALLBACK_PATH = "/mcp-servers/oauth/callback"


@dataclass(frozen=True)
class BrowserBinding:
    """A cookie the starting browser must present on the callback."""

    name: str
    value: str


def browser_cookie_name(pending_id: str) -> str:
    return f"{BROWSER_COOKIE_PREFIX}{pending_id}"


def browser_cookie_domain(console_origin: str, api_origin: str) -> str | None:
    """The cookie domain both the console and the API callback receive, or None for host-only.

    The console starts the sign-in on its own host (through /gateway-api), and the provider redirects
    to the API host. A cookie for their common parent domain reaches the callback; the same host
    needs no Domain at all.
    """
    override = (
        os.environ.get("MCP_OAUTH_COOKIE_DOMAIN") or get_settings().mcp_oauth_cookie_domain
    ).strip().lstrip(".").lower()
    if override:
        return override
    console = (urlparse(console_origin).hostname or "").lower().rstrip(".")
    api = (urlparse(api_origin).hostname or "").lower().rstrip(".")
    if not console or not api or console == api:
        return None
    try:
        ipaddress.ip_address(console)
        return None
    except ValueError:
        pass
    shared: list[str] = []
    # The two host names can have different numbers of labels; compare from the right as far as the shorter goes.
    for left, right in zip(reversed(console.split(".")), reversed(api.split(".")), strict=False):
        if left != right:
            break
        shared.insert(0, left)
    # Never a bare public suffix: a registrable name needs at least two labels.
    if len(shared) < 2:
        return None
    return ".".join(shared)
_NONCE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
_METADATA = re.compile(r'resource_metadata=(?:"([^"]+)"|([^\s,]+))', re.IGNORECASE)


@dataclass
class Discovery:
    authorization_endpoint: str
    token_endpoint: str
    registration_endpoint: str
    resource: str
    scope: str
    issuer: str
    endpoint: str = ""


_aware = as_utc


def url_allowed(url: str) -> bool:
    """Every URL an MCP server's metadata points us at gets the same checks as the endpoint itself.

    HTTPS on the default port, no credentials, no literal or metadata hosts, and every resolved
    address public. The authorization code and Eisoptric's client secret are posted to these URLs.
    """
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host or parsed.username or parsed.password or parsed.scheme != "https":
        return False
    if host in _endpoint_checks._METADATA_HOSTS or host.endswith(".internal") or host == "localhost":
        return False
    try:
        port = parsed.port or 443
    except ValueError:
        return False
    if port != 443:
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    try:
        found = _endpoint_checks.addresses_for(host, port)
    except HTTPException:
        return False
    return bool(found) and not any(_endpoint_checks.address_blocked(item) for item in found)


async def async_url_allowed(url: str) -> bool:
    return await asyncio.to_thread(url_allowed, url)


def metadata_url(header: str) -> str:
    match = _METADATA.search(header or "")
    if match is None:
        return ""
    return (match.group(1) or match.group(2) or "").strip()


def resource_candidates(endpoint: str) -> list[str]:
    parsed = urlparse(endpoint)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    path = parsed.path.strip("/")
    urls = []
    if path:
        urls.append(f"{origin}/.well-known/oauth-protected-resource/{path}")
    urls.append(f"{origin}/.well-known/oauth-protected-resource")
    return urls


def authorization_candidates(issuer: str) -> list[str]:
    url = issuer.rstrip("/")
    parsed = urlparse(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    path = parsed.path.rstrip("/")
    names = ("oauth-authorization-server", "openid-configuration")
    if not path:
        return [f"{url}/.well-known/{name}" for name in names]
    found = []
    for name in names:
        found.append(f"{origin}/.well-known/{name}{path}")
        found.append(f"{url}/.well-known/{name}")
    return found


async def _request(method: str, url: str, **kwargs: Any) -> httpx.Response:
    if not await async_url_allowed(url):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "MCP authorization URL is not allowed")
    from app.features.webhooks.services.destinations import pin_webhook_url

    # Connect to the address that was checked. Resolving again when connecting would let a
    # DNS answer change in between and send the code and client secret to an internal host.
    try:
        target = await asyncio.to_thread(pin_webhook_url, url)
    except HTTPException as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "MCP authorization URL is not allowed") from exc
    headers = dict(kwargs.pop("headers", None) or {})
    headers["Host"] = target.host
    try:
        async with httpx.AsyncClient(timeout=20, follow_redirects=False, trust_env=False) as client:
            request = client.build_request(
                method,
                target.url,
                headers=headers,
                extensions={"sni_hostname": target.host},
                **kwargs,
            )
            response = await client.send(request, stream=True)
            try:
                # Metadata, registration and token answers are small. A server (or a metadata URL
                # it points at) that streams more is cut off rather than buffered into memory.
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > MAX_OAUTH_RESPONSE_BYTES:
                        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "MCP authorization server response is too large")
            finally:
                await response.aclose()
            # The body was already decoded while it was read. Keeping content-encoding would make
            # httpx decode it a second time and fail on every server that compresses its answers.
            kept = {
                key: value
                for key, value in response.headers.items()
                if key.lower() not in {"content-encoding", "content-length", "transfer-encoding"}
            }
            return httpx.Response(
                response.status_code,
                headers=kept,
                content=bytes(body),
                request=request,
            )
    except httpx.HTTPError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "Could not reach the MCP authorization server") from exc


def _json(response: httpx.Response) -> dict[str, Any] | None:
    if response.status_code not in {200, 201}:
        return None
    try:
        body = response.json()
    except json.JSONDecodeError:
        return None
    return body if isinstance(body, dict) else None


async def _get_json(url: str) -> dict[str, Any] | None:
    if not await async_url_allowed(url):
        return None
    return _json(await _request("GET", url, headers={"accept": "application/json"}))


async def discover(endpoint: str, www_authenticate: str) -> Discovery:
    pointed = metadata_url(www_authenticate)
    candidates = ([pointed] if pointed else []) + resource_candidates(endpoint)
    resource_doc = None
    for url in candidates:
        resource_doc = await _get_json(url)
        if resource_doc and resource_doc.get("authorization_servers"):
            break
        resource_doc = None
    if resource_doc is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "This MCP server did not offer a sign-in page")
    issuers = resource_doc.get("authorization_servers")
    issuer = issuers[0] if isinstance(issuers, list) and issuers else ""
    if not isinstance(issuer, str) or not await async_url_allowed(issuer):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "This MCP server did not offer a sign-in page")
    auth_doc = None
    for url in authorization_candidates(issuer):
        auth_doc = await _get_json(url)
        if auth_doc and auth_doc.get("authorization_endpoint") and auth_doc.get("token_endpoint"):
            break
        auth_doc = None
    if auth_doc is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "This MCP server did not offer a sign-in page")
    registration = str(auth_doc.get("registration_endpoint") or "")
    scopes = resource_doc.get("scopes_supported")
    issuer_value = issuer.rstrip("/")
    scope = granted_scope(issuer_value, scopes if isinstance(scopes, list) else [], endpoint)
    resource = str(resource_doc.get("resource") or endpoint).strip()
    if not await async_url_allowed(str(auth_doc["authorization_endpoint"])) or not await async_url_allowed(
        str(auth_doc["token_endpoint"])
    ):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "This MCP server did not offer a sign-in page")
    if registration and not await async_url_allowed(registration):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "This MCP server did not offer a sign-in page")
    return Discovery(
        authorization_endpoint=str(auth_doc["authorization_endpoint"]),
        token_endpoint=str(auth_doc["token_endpoint"]),
        registration_endpoint=registration,
        resource=resource,
        scope=scope,
        issuer=issuer_value,
        endpoint=endpoint,
    )


def callback_origin(request_origin: str) -> str:
    """Use the configured public origin so both Cloud Run hostnames share one callback."""
    configured = (os.environ.get("PUBLIC_WS_URL") or get_settings().public_ws_url).strip()
    if configured.startswith("wss://"):
        configured = "https://" + configured.removeprefix("wss://")
    elif configured.startswith("ws://"):
        configured = "http://" + configured.removeprefix("ws://")
    parsed = urlparse(configured)
    if parsed.scheme in {"http", "https"} and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}"
    return request_origin.rstrip("/")


GOOGLE_ISSUER = "https://accounts.google.com"
GITHUB_ISSUER = "https://github.com/login/oauth"
# Eisoptric's own OAuth apps. Each one is used only for the MCP hosts it was registered for, so a server
# cannot borrow it just by naming that issuer in its metadata.
_PRESET_CLIENTS = (
    (
        GITHUB_ISSUER,
        "GATEWAY_GITHUB_OAUTH_CLIENT_ID",
        "gateway_github_oauth_client_id",
        "GATEWAY_GITHUB_OAUTH_CLIENT_SECRET",
        "gateway_github_oauth_client_secret",
        ("api.githubcopilot.com",),
    ),
    (
        GOOGLE_ISSUER,
        "GATEWAY_GOOGLE_OAUTH_CLIENT_ID",
        "gateway_google_oauth_client_id",
        "GATEWAY_GOOGLE_OAUTH_CLIENT_SECRET",
        "gateway_google_oauth_client_secret",
        (".googleapis.com",),
    ),
)
_G = "https://www.googleapis.com/auth/"
# The scopes Eisoptric's Google app asks for, per MCP host: the least each marketplace card needs.
# A Google server advertises far more (Drive offers full `drive`, Gmail offers `mail.google.com`),
# and one host's scopes are never requested for another. A Google host with no entry here,
# including one an organization approved itself, gets no scope and so no sign-in.
_GOOGLE_SCOPES: dict[str, frozenset[str]] = {
    # The Gmail server's tools read, draft, label, archive, trash and mark spam. gmail.modify covers
    # all of them and cannot delete permanently; full mail.google.com is never requested.
    "gmailmcp.googleapis.com": frozenset({_G + "gmail.modify"}),
    # The Calendar server creates, updates, deletes and responds to events. calendar.events covers
    # those and reading; full `calendar` (calendars, sharing, settings) has no tool and is not asked for.
    "calendarmcp.googleapis.com": frozenset(
        {_G + "calendar.calendarlist.readonly", _G + "calendar.events.freebusy", _G + "calendar.events"}
    ),
    "sheetsmcp.googleapis.com": frozenset({_G + "spreadsheets"}),
    "docsmcp.googleapis.com": frozenset({_G + "documents"}),
    "slidesmcp.googleapis.com": frozenset({_G + "presentations"}),
    # Search needs to see the files the member already has; upload and copy need drive.file.
    "drivemcp.googleapis.com": frozenset({_G + "drive.readonly", _G + "drive.file"}),
    # Cloud Run, Memorystore for Redis and Cloud SQL each advertise one scope for their whole server.
    "run.googleapis.com": frozenset({_G + "run"}),
    "redis.googleapis.com": frozenset({_G + "redis.read-write"}),
    "sqladmin.googleapis.com": frozenset({_G + "cloudsql"}),
}
# Never requested through Eisoptric's GitHub app, whatever the server advertises.
_GITHUB_DENIED_SCOPES = frozenset({"delete_repo", "delete:packages", "site_admin", "admin:enterprise"})


def _host_matches(endpoint: str, hosts: tuple[str, ...]) -> bool:
    host = (urlparse(endpoint).hostname or "").lower().rstrip(".")
    return any(host == item or (item.startswith(".") and host.endswith(item)) for item in hosts)


def preset_client(issuer: str, endpoint: str = "") -> dict[str, str] | None:
    normalized = issuer.rstrip("/")
    cfg = get_settings()
    for known, client_id_env, client_id_attr, client_secret_env, client_secret_attr, hosts in _PRESET_CLIENTS:
        if normalized != known:
            continue
        if not _host_matches(endpoint, hosts):
            return None
        client_id = (os.environ.get(client_id_env) or getattr(cfg, client_id_attr, "")).strip()
        if not client_id:
            return None
        client_secret = (os.environ.get(client_secret_env) or getattr(cfg, client_secret_attr, "")).strip()
        return {"client_id": client_id, "client_secret": client_secret}
    return None


def granted_scope(issuer: str, scopes: list[Any], endpoint: str = "") -> str:
    """The scopes to ask for: what the server advertises, narrowed for Eisoptric's own OAuth apps.

    `endpoint` is the MCP server's URL. For Google, it picks which scopes that host may have.
    """
    chosen = [str(item).strip() for item in scopes if str(item).strip()]
    normalized = issuer.rstrip("/")
    if normalized == GOOGLE_ISSUER:
        host = (urlparse(endpoint).hostname or "").lower().rstrip(".")
        allowed = _GOOGLE_SCOPES.get(host, frozenset())
        chosen = [item for item in chosen if item in allowed]
    elif normalized == GITHUB_ISSUER:
        chosen = [item for item in chosen if item not in _GITHUB_DENIED_SCOPES and not item.startswith("admin:")]
    return " ".join(chosen)


class McpOAuth:
    async def begin(
        self,
        session: AsyncSession,
        user: User,
        *,
        name: str,
        endpoint: str,
        origin: str,
        nonce: str,
    ) -> dict[str, Any]:
        label = name.strip()
        url = endpoint.strip()
        if not label or not url:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Name and endpoint are required")
        from app.features.mcp.servers.services.mcp_endpoint import split_url_credential

        if split_url_credential(url)[1]:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Put the API key in the authorization field, not the URL")
        from app.features.mcp.servers.services.mcp_hosts import organization_hosts

        approved = await organization_hosts(session, user.organization_id)
        url = await async_require_mcp_endpoint(url, approved)
        if not _NONCE.match(nonce):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Sign-in nonce is invalid")
        try:
            await list_remote_tools(url, "", extra_hosts=approved)
        except McpUnauthorized as denied:
            authorization_url, binding = await self._authorize(session, user, label, url, origin, nonce, denied)
            return {"authorization_url": authorization_url, "binding": binding}
        if await self._requires_preset_sign_in(url):
            authorization_url, binding = await self._authorize(
                session, user, label, url, origin, nonce, McpUnauthorized("", url)
            )
            return {"authorization_url": authorization_url, "binding": binding}
        from app.features.mcp.servers.services.mcp_connect import mcp_connect_service

        server = await mcp_connect_service.connect(session, user, name=label, endpoint=url, authorization="")
        return {"server": server}

    async def _authorize(
        self,
        session: AsyncSession,
        user: User,
        name: str,
        endpoint: str,
        origin: str,
        nonce: str,
        denied: McpUnauthorized,
    ) -> tuple[str, BrowserBinding]:
        found = await discover(endpoint, denied.www_authenticate)
        redirect_uri = f"{origin.rstrip('/')}/mcp-servers/oauth/callback"
        registered = await self._register(found, redirect_uri)
        verifier = secrets.token_urlsafe(48)
        state = secrets.token_urlsafe(32)
        browser_secret = secrets.token_urlsafe(32)
        pending_id = new_id("moa")
        await session.execute(delete(McpOAuthPending).where(McpOAuthPending.expires_at < utcnow() - OUTCOME_TTL))
        session.add(
            McpOAuthPending(
                id=pending_id,
                state_hash=hash_token(state),
                browser_hash=hash_token(browser_secret),
                user_id=user.id,
                organization_id=user.organization_id,
                name=name,
                endpoint=endpoint,
                nonce=nonce,
                verifier_ciphertext=await asyncio.to_thread(seal, verifier, user.organization_id, user.id),
                client_id=registered["client_id"],
                client_secret_ciphertext=(
                    await asyncio.to_thread(seal, registered["client_secret"], user.organization_id, user.id)
                    if registered["client_secret"]
                    else ""
                ),
                token_endpoint=found.token_endpoint,
                resource=found.resource,
                scope=found.scope,
                redirect_uri=redirect_uri,
                expires_at=utcnow() + PENDING_TTL,
            )
        )
        await session.flush()
        query = {
            "response_type": "code",
            "client_id": registered["client_id"],
            "redirect_uri": redirect_uri,
            "code_challenge": pkce_s256(verifier),
            "code_challenge_method": "S256",
            "state": state,
        }
        if found.resource:
            query["resource"] = found.resource
        if found.scope:
            query["scope"] = found.scope
        if found.issuer == GOOGLE_ISSUER:
            query["access_type"] = "offline"
        binding = BrowserBinding(name=browser_cookie_name(pending_id), value=browser_secret)
        return f"{found.authorization_endpoint}?{urlencode(query)}", binding

    async def _requires_preset_sign_in(self, endpoint: str) -> bool:
        """Google publishes its tool list before sign-in. A preset client still has to authorize."""
        try:
            found = await discover(endpoint, "")
        except HTTPException:
            return False
        if preset_client(found.issuer, found.endpoint or endpoint) is not None:
            return True
        if found.issuer == GOOGLE_ISSUER:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "This MCP server does not let Eisoptric start sign-in")
        return False

    async def _register(self, found: Discovery, redirect_uri: str) -> dict[str, str]:
        preset = preset_client(found.issuer, found.endpoint)
        if preset is not None:
            return preset
        if not found.registration_endpoint:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "This MCP server does not let Eisoptric start sign-in")
        body: dict[str, Any] = {
            "client_name": "Eisoptric",
            "redirect_uris": [redirect_uri],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        }
        if found.scope:
            body["scope"] = found.scope
        response = await _request(
            "POST",
            found.registration_endpoint,
            headers={"accept": "application/json", "content-type": "application/json"},
            json=body,
        )
        registered = _json(response)
        client_id = str((registered or {}).get("client_id") or "").strip()
        if not client_id:
            raise HTTPException(status.HTTP_502_BAD_GATEWAY, "MCP provider did not accept Eisoptric as a client")
        secret = str((registered or {}).get("client_secret") or "")
        return {"client_id": client_id, "client_secret": secret}

    async def attempt(self, session: AsyncSession, user: User, nonce: str) -> dict[str, Any]:
        """How the sign-in this member started with `nonce` stands. Nobody else can read it."""
        found = None
        if _NONCE.match(nonce or ""):
            found = await session.scalar(
                select(McpOAuthPending)
                .where(
                    McpOAuthPending.nonce == nonce,
                    McpOAuthPending.user_id == user.id,
                    McpOAuthPending.organization_id == user.organization_id,
                )
                .order_by(McpOAuthPending.created_at.desc())
                .limit(1)
            )
        if found is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Sign-in not found")
        state = found.status
        if state in {"pending", "claimed"}:
            # A claimed row is mid-exchange; the console only needs to keep waiting.
            state = "expired" if state == "pending" and _aware(found.expires_at) <= utcnow() else "pending"
        elif state not in {"connected", "failed"}:
            state = "failed"
        return {
            "status": state,
            "reason": found.reason or ("expired" if state == "expired" else None),
            "message": found.message or None,
            "expires_at": _aware(found.expires_at),
        }

    async def _cancel_pending(self, session: AsyncSession, *conditions) -> None:
        """End unfinished flows in the authority-changing transaction.

        Updating claimed rows also makes revocation wait for an in-flight callback's transaction,
        so revoked authority cannot commit while that callback can still mutate the connection.
        """
        await session.execute(
            update(McpOAuthPending)
            .where(*conditions, McpOAuthPending.status.in_(("pending", "claimed")))
            .values(
                status="failed",
                reason="access_revoked",
                message=_ACCESS_REVOKED,
                finished_at=utcnow(),
                verifier_ciphertext="",
                client_secret_ciphertext="",
            )
            .execution_options(synchronize_session=False)
        )

    async def cancel_pending_for_user(self, session: AsyncSession, user_id: str) -> None:
        await self._cancel_pending(session, McpOAuthPending.user_id == user_id)

    async def cancel_pending_for_organization(self, session: AsyncSession, organization_id: str) -> None:
        await self._cancel_pending(session, McpOAuthPending.organization_id == organization_id)

    async def _current_team_writer(self, session: AsyncSession, pending: McpOAuthPending) -> User | None:
        """Reload the initiating principal and require the same authority as OAuth start."""
        row = (
            await session.execute(
                select(User, Employee, Organization)
                .join(Employee, Employee.user_id == User.id)
                .join(Organization, Organization.id == User.organization_id)
                .where(
                    User.id == pending.user_id,
                    User.organization_id == pending.organization_id,
                    Employee.organization_id == pending.organization_id,
                )
                .execution_options(populate_existing=True)
            )
        ).one_or_none()
        if row is None:
            return None
        user, employee, organization = row
        if user.status != "active" or employee.status != "active":
            return None
        if suspended(organization) and not user.is_platform_admin:
            return None
        if not allows(employee.permissions, "team", "write"):
            return None
        return user

    async def _settle(self, session: AsyncSession, pending_id: str, outcome: str, reason: str = "", message: str = "") -> None:
        """Record how the sign-in ended and drop the secrets it no longer needs."""
        await session.execute(
            update(McpOAuthPending)
            .where(McpOAuthPending.id == pending_id)
            .values(
                status=outcome,
                reason=reason[:32],
                message=message[:255],
                finished_at=utcnow(),
                verifier_ciphertext="",
                client_secret_ciphertext="",
            )
            .execution_options(synchronize_session=False)
        )

    async def _fail(self, session: AsyncSession, pending_id: str, nonce: str, reason: str, message: str) -> HTMLResponse:
        await self._settle(session, pending_id, "failed", reason, message)
        return _page(False, nonce, message)

    async def finish(
        self,
        session: AsyncSession,
        *,
        code: str,
        state: str,
        error: str,
        cookies: dict[str, str] | None = None,
    ) -> HTMLResponse:
        pending = await session.scalar(select(McpOAuthPending).where(McpOAuthPending.state_hash == hash_token(state)))
        if pending is not None and pending.status != "pending":
            # Already used. A second load of the callback must not tell the console it failed.
            return _page(False, "", _EXPIRED, notify=False)
        if pending is None or _aware(pending.expires_at) <= utcnow():
            return _page(False, "", _EXPIRED)
        presented = (cookies or {}).get(browser_cookie_name(pending.id), "")
        if not pending.browser_hash or not secrets.compare_digest(hash_token(presented), pending.browser_hash):
            # Someone else's browser opened this sign-in link. Never store their account for the
            # person who started it; end the sign-in so the link cannot be retried.
            from app.core.enums import ActorType, AuditEvent

            ended = await session.execute(
                update(McpOAuthPending)
                .where(McpOAuthPending.id == pending.id, McpOAuthPending.status == "pending")
                .values(status="claimed")
                .execution_options(synchronize_session=False)
            )
            if ended.rowcount == 1:
                await self._settle(session, pending.id, "failed", "browser_mismatch", _ANOTHER_BROWSER)
            await audit_service.log(
                session,
                event=AuditEvent.MCP_OAUTH_REFUSED,
                actor_type=ActorType.SYSTEM,
                actor_id="gateway",
                organization_id=pending.organization_id,
                result="browser_mismatch",
                payload={"user_id": pending.user_id, "endpoint_host": urlparse(pending.endpoint).hostname or ""},
            )
            return _page(False, "", _ANOTHER_BROWSER, notify=False)
        # Claim the sign-in before using its code. A browser can load this callback twice; only
        # one load may exchange the code, and the other must not tell the console it failed.
        claimed = await session.execute(
            update(McpOAuthPending)
            .where(McpOAuthPending.id == pending.id, McpOAuthPending.status == "pending")
            .values(status="claimed")
            .execution_options(synchronize_session=False)
        )
        if claimed.rowcount != 1:
            return _page(False, "", "", notify=False)
        session.expunge(pending)
        nonce = pending.nonce
        if error:
            if error == "access_denied":
                return await self._fail(session, pending.id, nonce, "access_denied", "The MCP provider did not grant access.")
            # The provider's error code is a fixed OAuth word; anything else is not repeated.
            shown = f" ({error})" if _ERROR_CODE.match(error) else ""
            return await self._fail(session, pending.id, nonce, "provider_error", f"The MCP provider reported an error{shown}.")
        if not code:
            return await self._fail(
                session, pending.id, nonce, "no_code", "The MCP provider did not return an authorization code."
            )
        if await self._current_team_writer(session, pending) is None:
            return await self._fail(session, pending.id, nonce, "access_revoked", _ACCESS_REVOKED)
        from app.features.credentials.vault.services.pq_crypto import SecretNeedsReconnect

        try:
            verifier = await asyncio.to_thread(open_secret, pending.verifier_ciphertext, pending.organization_id, pending.user_id)
            secret = (
                await asyncio.to_thread(open_secret, pending.client_secret_ciphertext, pending.organization_id, pending.user_id)
                if pending.client_secret_ciphertext
                else ""
            )
        except SecretNeedsReconnect:
            return await self._fail(session, pending.id, nonce, "expired", _EXPIRED)
        try:
            token = await self._exchange(pending, code=code, verifier=verifier, client_secret=secret)
        except HTTPException as exc:
            return await self._fail(session, pending.id, nonce, "token_exchange_failed", _detail(exc))
        try:
            from app.features.mcp.servers.services.mcp_connect import mcp_connect_service

            user = await self._current_team_writer(session, pending)
            if user is None:
                return await self._fail(session, pending.id, nonce, "access_revoked", _ACCESS_REVOKED)
            server = await mcp_connect_service.connect(
                session,
                user,
                name=pending.name,
                endpoint=pending.endpoint,
                authorization=token["access_token"],
            )
            await self._remember(session, server, pending, token, secret)
            await session.flush()
        except HTTPException as exc:
            return await self._fail(session, pending.id, nonce, "connect_failed", _detail(exc))
        await self._settle(session, pending.id, "connected")
        return _page(True, nonce, "")

    async def _exchange(self, pending: McpOAuthPending, *, code: str, verifier: str, client_secret: str) -> dict[str, Any]:
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": pending.redirect_uri,
            "client_id": pending.client_id,
            "code_verifier": verifier,
        }
        if pending.resource:
            form["resource"] = pending.resource
        if client_secret:
            form["client_secret"] = client_secret
        return await _token(pending.token_endpoint, form)

    async def _remember(
        self,
        session: AsyncSession,
        server: McpServer,
        pending: McpOAuthPending,
        token: dict[str, Any],
        client_secret: str,
    ) -> None:
        server.oauth_client_id = pending.client_id
        server.oauth_token_endpoint = pending.token_endpoint
        server.oauth_resource = pending.resource
        server.oauth_scope = str(token.get("scope") or pending.scope or "")
        server.token_expires_at = _expires_at(token)
        await write_grant(
            session,
            server,
            {
                "access_token": str(token.get("access_token") or ""),
                "refresh_token": str(token.get("refresh_token") or ""),
                "client_secret": client_secret,
            },
        )

    async def authorization_for(
        self,
        session: AsyncSession,
        server: McpServer | None,
        *,
        expected_generation: str | None,
    ) -> str:
        if server is None:
            return ""
        from app.features.credentials.vault.services.pq_crypto import SecretNeedsReconnect

        try:
            grant = await read_grant(session, server)
        except SecretNeedsReconnect as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, "This connection needs to be signed in again") from exc
        except McpGrantGenerationMismatch as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, "MCP connection changed; try again") from exc
        secret = grant["access_token"]
        expires = server.token_expires_at
        if expires is not None and _aware(expires) <= utcnow() + timedelta(seconds=60):
            refreshed = await self._refresh(session, server, used=secret, expected_generation=expected_generation)
            if refreshed:
                return refreshed
        if secret:
            await self._audit_open(session, server, "upstream_mcp")
        return secret

    async def refresh_after_reject(
        self,
        session: AsyncSession,
        server: McpServer | None,
        rejected: str = "",
        *,
        expected_generation: str | None,
    ) -> str:
        """A new access token after the upstream refused `rejected`."""
        if server is None:
            return ""
        return await self._refresh(session, server, used=rejected, expected_generation=expected_generation)

    async def _refresh(
        self,
        session: AsyncSession,
        server: McpServer,
        *,
        used: str = "",
        expected_generation: str | None,
    ) -> str:
        """Exchange the refresh token, one caller at a time per connection.

        A provider that rotates refresh tokens revokes the grant when an old one is presented
        again, so two calls refreshing at once could leave the connection signed out. The second
        caller waits, then takes the token the first one stored. The new tokens are committed
        before this returns: the provider has already retired the old ones, and a request that
        failed afterwards would otherwise roll the only valid refresh token away.
        """
        from app.features.credentials.vault.services.pq_crypto import SecretNeedsReconnect

        async with _distributed_refresh_lock(server.id):
            await session.refresh(server, attribute_names=_GRANT_COLUMNS)
            if server.connection_generation != expected_generation:
                await session.commit()
                raise HTTPException(status.HTTP_409_CONFLICT, "MCP connection changed; try again")
            try:
                grant = await read_grant(session, server, fresh=True)
            except SecretNeedsReconnect as exc:
                await session.commit()
                raise HTTPException(status.HTTP_409_CONFLICT, "This connection needs to be signed in again") from exc
            except McpGrantGenerationMismatch as exc:
                await session.commit()
                raise HTTPException(status.HTTP_409_CONFLICT, "MCP connection changed; try again") from exc
            current = grant["access_token"]
            if used and current and current != used:
                await self._audit_open(session, server, "upstream_mcp")
                await session.commit()
                return current
            return await self._exchange_refresh(
                session, server, grant, expected_generation=expected_generation
            )

    async def _exchange_refresh(
        self,
        session: AsyncSession,
        server: McpServer,
        grant: dict[str, str],
        *,
        expected_generation: str | None,
    ) -> str:
        refresh = grant["refresh_token"]
        token_endpoint = server.oauth_token_endpoint
        client_id = server.oauth_client_id
        if not refresh or not token_endpoint or not client_id:
            await session.commit()
            return ""
        await self._audit_open(session, server, "refresh")
        form = {
            "grant_type": "refresh_token",
            "refresh_token": refresh,
            "client_id": client_id,
        }
        if server.oauth_resource:
            form["resource"] = server.oauth_resource
        if grant["client_secret"]:
            form["client_secret"] = grant["client_secret"]
        # Release the DB transaction and pooled connection BEFORE waiting on external HTTP.
        await session.commit()
        try:
            token = await _token(token_endpoint, form)
        except HTTPException:
            return ""
        access = str(token.get("access_token") or "")
        if not access:
            return ""
        await session.refresh(server, attribute_names=_GRANT_COLUMNS, with_for_update=True)
        if server.connection_generation != expected_generation:
            await session.commit()
            raise HTTPException(status.HTTP_409_CONFLICT, "MCP connection changed; try again")
        rotated = str(token.get("refresh_token") or "")
        if rotated:
            grant["refresh_token"] = rotated
        grant["access_token"] = access
        server.token_expires_at = _expires_at(token)
        await write_grant(session, server, grant)
        forget_remote_sessions(server.organization_id, server.id)
        await session.commit()
        return access

    async def _audit_open(self, session: AsyncSession, server: McpServer, purpose: str) -> None:
        from app.core.enums import ActorType, AuditEvent

        await audit_service.log(
            session,
            event=AuditEvent.CREDENTIAL_ACCESSED,
            actor_type=ActorType.SYSTEM,
            actor_id="gateway",
            organization_id=server.organization_id,
            result=server.name,
            payload={"credential_id": server.credential_id, "purpose": purpose},
        )


_EXPIRED = "This sign-in expired. Close the window and connect again."
_ANOTHER_BROWSER = "This sign-in was started in another browser. Start it again from the Eisoptric console."
_ACCESS_REVOKED = "Your access changed before this sign-in finished. Ask an administrator to start it again."
_ERROR_CODE = re.compile(r"^[a-z_]{1,48}$")


def _detail(exc: HTTPException) -> str:
    # Details raised on this path are Eisoptric's own sentences, never upstream bodies or tokens.
    return exc.detail if isinstance(exc.detail, str) else "Could not finish sign-in."


def _expires_at(token: dict[str, Any]):
    raw = token.get("expires_in")
    if isinstance(raw, bool) or raw is None:
        return None
    try:
        seconds = int(raw)
    except (TypeError, ValueError):
        return None
    if seconds <= 0:
        return None
    return utcnow() + timedelta(seconds=seconds)


async def _token(url: str, form: dict[str, str]) -> dict[str, Any]:
    response = await _request(
        "POST",
        url,
        headers={"accept": "application/json", "content-type": "application/x-www-form-urlencoded"},
        data=form,
    )
    body = _json(response)
    access = str((body or {}).get("access_token") or "")
    if not access:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "MCP provider did not return an access token")
    return body or {}


mcp_oauth = McpOAuth()
