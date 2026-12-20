from __future__ import annotations

import json
import secrets
from html import escape
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.core.enums import ActorType
from app.core.http_security import allow_form_redirect
from app.core.public_origin import public_origin
from app.core.rate_limit import registration_allowed
from app.features.execution.activity.services.audit_service import audit_service
from app.features.identity.auth.controllers.deps import SessionDep
from app.features.identity.auth.controllers.session_cookie import cookie_secure
from app.features.identity.auth.services.auth_service import OAUTH_SESSION_TTL, auth_service
from app.features.identity.auth.services.mailer import is_english, normalize_locale, send_login_code
from app.features.identity.auth.services.mfa import mfa_service
from app.features.identity.auth.services.passkeys import passkey_service
from app.features.identity.oauth.controllers.oauth_pages import (
    render_code_page as _code_page,
    render_consent_body as _consent_body,
    render_login_page,
    render_page as _page,
    render_passkey_page as _passkey_page,
)
from app.features.identity.oauth.services.oauth_service import (
    SCOPE,
    challenge_valid,
    oauth_service,
    redirect_allowed,
)
from app.features.organization.org.services.accounts import profile_identity, suspended
from app.models import Agent, Policy, ToolSet, ToolSetItem

router = APIRouter(tags=["oauth"])
COOKIE = "eisoptric_oauth"
_ARGON2 = Path(__file__).resolve().parents[1] / "static" / "argon2.umd.min.js"
_ARGON2_BYTES: bytes | None = None
_SESSION_PURPOSE = "oauth"
_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
MAX_REDIRECT_URI_LENGTH = 2048


def origin_of(request: Request) -> str:
    return public_origin(request)


def _request_ok(fields: dict[str, str]) -> bool:
    return (
        fields["response_type"] == "code"
        and fields["code_challenge_method"] == "S256"
        and challenge_valid(fields["code_challenge"])
    )


def metadata(origin: str) -> dict:
    return {
        "issuer": origin,
        "authorization_endpoint": f"{origin}/oauth/authorize",
        "token_endpoint": f"{origin}/oauth/token",
        "registration_endpoint": f"{origin}/oauth/register",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": [SCOPE],
    }


def protected_resource(origin: str) -> dict:
    return {
        "resource": f"{origin}/mcp",
        "authorization_servers": [origin],
        "bearer_methods_supported": ["header"],
        "scopes_supported": [SCOPE],
    }


async def _posted(request: Request) -> dict[str, str]:
    raw = (await request.body()).decode("utf-8", errors="replace")
    return dict(parse_qsl(raw, keep_blank_values=True))


def _fields(request: Request) -> dict[str, str]:
    source = request.query_params
    return {
        "client_id": source.get("client_id", ""),
        "redirect_uri": source.get("redirect_uri", ""),
        "state": source.get("state", ""),
        "code_challenge": source.get("code_challenge", ""),
        "code_challenge_method": source.get("code_challenge_method", ""),
        "response_type": source.get("response_type", ""),
    }


def _cookie_parts(request: Request) -> tuple[str, str]:
    raw = request.cookies.get(COOKIE, "")
    token, _, csrf = raw.partition(".")
    return token, csrf


def _set_cookie(response: Response, request: Request, token: str, csrf: str) -> None:
    response.set_cookie(
        COOKIE,
        f"{token}.{csrf}",
        httponly=True,
        samesite="lax",
        max_age=3600,
        path="/oauth",
        secure=cookie_secure(request),
    )


def _redirect(uri: str, **params: str) -> RedirectResponse:
    parsed = urlparse(uri)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    query.update({key: value for key, value in params.items() if value})
    target = urlunparse(parsed._replace(query=urlencode(query)))
    return RedirectResponse(target, status_code=303)


async def _consent_scope(session, user, client_id: str) -> dict:
    agents = await session.execute(select(Agent).where(Agent.organization_id == user.organization_id))
    agent = next(
        (
            item
            for item in agents.scalars()
            if (item.settings or {}).get("origin") == "gateway_mcp"
            and (item.settings or {}).get("client_id") == client_id
        ),
        None,
    )
    set_name = None
    approval_tools = False
    if agent is not None and agent.tool_set_id:
        tool_set = await session.get(ToolSet, agent.tool_set_id)
        if tool_set is not None and tool_set.organization_id == user.organization_id:
            set_name = tool_set.name
            items = await session.execute(select(ToolSetItem).where(ToolSetItem.tool_set_id == tool_set.id))
            approval_tools = any(item.approval for item in items.scalars())
    policies = await session.execute(
        select(Policy)
        .options(selectinload(Policy.agents))
        .where(Policy.organization_id == user.organization_id)
    )
    names: list[str] = []
    for policy in policies.scalars():
        if (policy.status or "active").lower() != "active":
            continue
        bound = list(policy.agents or [])
        if agent is None:
            applies = False
        elif not bound:
            applies = True
        else:
            applies = any(item.id == agent.id for item in bound)
        if applies:
            names.append(policy.name)
    return {
        "connected": agent is not None,
        "set_name": set_name,
        "policies": names,
        "approval_tools": approval_tools,
    }


def _cross_site(request: Request):
    """Refuse a sign-in form posted from another site."""
    from app.features.identity.auth.controllers.deps import _origin_of, _trusted_origins

    site = (request.headers.get("sec-fetch-site") or "").strip().lower()
    origin = (request.headers.get("origin") or "").strip()
    if site == "cross-site":
        foreign = True
    elif origin.lower() == "null":
        foreign = site != "same-origin"
    else:
        foreign = bool(origin) and _origin_of(origin) not in _trusted_origins(request)
    if not foreign:
        return None
    return _page("Eisoptric", "<h1>無法連線</h1><p>Start again from the agent to sign in.</p>", 403)


async def _consent_redirect(session, request: Request, user, fields: dict[str, str]) -> RedirectResponse:
    token, _user = await auth_service.issue_session(session, user, purpose=_SESSION_PURPOSE, ttl=OAUTH_SESSION_TTL)
    csrf = secrets.token_urlsafe(18)
    response = RedirectResponse("/oauth/authorize?" + urlencode(fields), status_code=303)
    _set_cookie(response, request, token, csrf)
    return response


def _posted_fields(form: dict[str, str]) -> dict[str, str]:
    return {
        key: form.get(key, "")
        for key in ("client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method", "response_type")
    }


@router.get("/.well-known/oauth-protected-resource")
@router.get("/.well-known/oauth-protected-resource/mcp")
async def protected_resource_metadata(request: Request) -> dict:
    return protected_resource(origin_of(request))


@router.get("/.well-known/oauth-authorization-server")
async def authorization_server_metadata(request: Request) -> dict:
    return metadata(origin_of(request))


@router.post("/oauth/register", status_code=201)
async def register_client(request: Request, session: SessionDep) -> dict:
    if not await registration_allowed(request):
        raise HTTPException(status_code=429, detail="Too many registrations", headers={"Retry-After": "600"})
    try:
        body = await request.json()
    except HTTPException:
        raise
    except Exception:
        body = {}
    if not isinstance(body, dict):
        body = {}
    name = str(body.get("client_name") or "Agent").strip()[:255] or "Agent"
    uris = body.get("redirect_uris")
    if not isinstance(uris, list) or not uris or len(uris) > 8:
        raise HTTPException(400, "redirect_uris are required")
    cleaned = []
    for item in uris:
        uri = str(item or "").strip()
        if len(uri) > MAX_REDIRECT_URI_LENGTH:
            raise HTTPException(400, "redirect_uri is too long")
        if not redirect_allowed(uri):
            raise HTTPException(400, "redirect_uri must be https, localhost, or an app callback")
        cleaned.append(uri)
    client = await oauth_service.register(session, name=name, redirect_uris=cleaned)
    origin = origin_of(request)
    return {
        "client_id": client.id,
        "client_name": client.name,
        "redirect_uris": cleaned,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "scope": SCOPE,
        "client_id_issued_at": int(client.created_at.timestamp()),
        "authorization_endpoint": f"{origin}/oauth/authorize",
        "token_endpoint": f"{origin}/oauth/token",
    }


@router.get("/oauth/argon2.js")
async def argon2_script() -> Response:
    global _ARGON2_BYTES
    if _ARGON2_BYTES is None:
        _ARGON2_BYTES = _ARGON2.read_bytes()
    return Response(
        _ARGON2_BYTES,
        media_type="text/javascript",
        headers={"Cache-Control": "public, max-age=86400"},
    )


@router.get("/oauth/authorize")
async def authorize(request: Request, session: SessionDep):
    fields = _fields(request)
    client = await oauth_service.client_for(session, fields["client_id"])
    if client is None or not oauth_service.matching_redirect(client, fields["redirect_uri"]):
        return _page("Eisoptric", "<h1>無法連線</h1><p>This agent is not registered, or the redirect URL does not match.</p>", 400)
    if not _request_ok(fields):
        return _page("Eisoptric", "<h1>無法連線</h1><p>This sign-in request is invalid. Start again from the agent.</p>", 400)
    token, _csrf = _cookie_parts(request)
    user = await auth_service.user_from_token(session, token, purpose=_SESSION_PURPOSE) if token else None
    if user is not None and suspended(user.organization):
        return _page("Eisoptric", "<h1>無法連線</h1><p>This organization is suspended. Agents cannot connect to it.</p>", 403)
    if user is None or user.organization is None:
        return render_login_page(client.name, fields)
    identity = profile_identity(user.id, user.organization_id, user.organization.kind)
    csrf = secrets.token_urlsafe(18)
    scope = await _consent_scope(session, user, client.id)
    locale = normalize_locale(user.locale)
    allow_form_redirect(fields["redirect_uri"])
    page = _page(
        "Authorize agent" if is_english(locale) else "授權代理人",
        _consent_body(locale, client.name, client.id, identity, scope, fields, csrf),
        wide=True,
        lang=locale,
    )
    _set_cookie(page, request, token, csrf)
    return page


@router.post("/oauth/login")
async def oauth_login(request: Request, session: SessionDep):
    from app.core.rate_limit import login_allowed, login_succeeded

    refused = _cross_site(request)
    if refused is not None:
        return refused
    form = await _posted(request)
    if not await login_allowed(request, form.get("email", "")):
        return _page("Connect Agents", "<h1>請稍後再試</h1><p>Too many sign-in attempts.</p>", 429)
    fields = _posted_fields(form)
    try:
        user = await auth_service.authenticate(
            session,
            form.get("email", ""),
            form.get("password", ""),
            legacy_password=form.get("legacy_password") or None,
            legacy_v1=form.get("legacy_v1") or None,
        )
    except HTTPException:
        return _page("Connect Agents", "<h1>登入失敗</h1><p>Email or password is incorrect.</p>", 401)
    await login_succeeded(request, form.get("email", ""))
    try:
        pending = await mfa_service.start_login(session, user)
    except HTTPException as exc:
        return _page("Connect Agents", f"<h1>請稍後再試</h1><p>{escape(str(exc.detail))}</p>", exc.status_code)
    if pending is None:
        return await _consent_redirect(session, request, user, fields)
    challenge, methods, code = pending
    passkey = "passkey" in methods
    if "totp" in methods:
        return _code_page(fields, challenge, "totp", passkey=passkey)
    if "email" in methods and code is not None:
        try:
            await send_login_code(user.email, code, user.locale)
        except HTTPException as exc:
            await mfa_service.discard_login(session, challenge)
            return _page("Connect Agents", f"<h1>無法寄信</h1><p>{escape(str(exc.detail))}</p>", exc.status_code)
        return _code_page(fields, challenge, "email", passkey=passkey)
    return _passkey_page(fields, challenge)


@router.post("/oauth/login/code")
async def oauth_login_code(request: Request, session: SessionDep):
    from app.core.rate_limit import code_check_allowed

    refused = _cross_site(request)
    if refused is not None:
        return refused
    form = await _posted(request)
    fields = _posted_fields(form)
    if not await code_check_allowed(request):
        return _page("Connect Agents", "<h1>請稍後再試</h1><p>Too many sign-in attempts.</p>", 429)
    challenge = form.get("challenge", "")
    further: list[str] = []
    try:
        if form.get("method", "") == "totp":
            user = await mfa_service.finish_totp(session, challenge, form.get("code", ""))
        else:
            user, further = await mfa_service.finish_email(session, challenge, form.get("code", ""))
    except HTTPException as exc:
        method = "totp" if form.get("method", "") == "totp" else "email"
        if await mfa_service.challenge_open(session, challenge):
            if exc.status_code == 429:
                message = "Too many incorrect codes. Wait a few minutes, or use another sign-in method."
            else:
                message = "That code is incorrect. Check it and try again."
            return _code_page(fields, challenge, method, passkey=form.get("passkey") == "1", error=message, status_code=400)
        return _page(
            "Connect Agents",
            "<h1>驗證失敗</h1><p>That code is incorrect or expired, and this sign-in has ended. Start again from the agent to get a new code.</p>",
            400,
        )
    if "totp" in further:
        return _code_page(fields, challenge, "totp", passkey="passkey" in further)
    if further:
        return _passkey_page(fields, challenge, after_email=True)
    return await _consent_redirect(session, request, user, fields)


@router.post("/oauth/login/passkey")
async def oauth_login_passkey(request: Request, session: SessionDep):
    from app.core.rate_limit import code_check_allowed

    form = await _posted(request)
    fields = _posted_fields(form)
    if not await code_check_allowed(request):
        return _page("Connect Agents", "<h1>請稍後再試</h1><p>Too many sign-in attempts.</p>", 429)
    try:
        credential = json.loads(form.get("credential", ""))
    except ValueError:
        credential = None
    try:
        if not isinstance(credential, dict):
            raise HTTPException(400, "Passkey could not be verified")
        user = await passkey_service.authenticate(session, request, form.get("challenge", ""), credential)
    except HTTPException:
        return _page(
            "Connect Agents",
            "<h1>驗證失敗</h1><p>The passkey could not be verified. Start again from the agent.</p>",
            400,
        )
    return await _consent_redirect(session, request, user, fields)


@router.post("/oauth/consent")
async def oauth_consent(request: Request, session: SessionDep):
    form = await _posted(request)
    fields = _posted_fields(form)
    token, csrf = _cookie_parts(request)
    posted_csrf = form.get("csrf", "")
    if not csrf or len(csrf) != len(posted_csrf) or not secrets.compare_digest(csrf, posted_csrf):
        return _page("Eisoptric", "<h1>無法連線</h1><p>Sign in again to connect this agent.</p>", 400)
    user = await auth_service.user_from_token(session, token, purpose=_SESSION_PURPOSE) if token else None
    client = await oauth_service.client_for(session, fields["client_id"]) if user is not None else None
    if (
        user is None
        or user.organization is None
        or client is None
        or not oauth_service.matching_redirect(client, fields["redirect_uri"])
        or not _request_ok(fields)
    ):
        return _page("Eisoptric", "<h1>無法連線</h1><p>Sign in again to connect this agent.</p>", 400)
    await auth_service.logout(session, token)
    if form.get("decision", "") != "allow":
        denied = _redirect(fields["redirect_uri"], error="access_denied", state=fields["state"])
        denied.delete_cookie(COOKIE, path="/oauth")
        return denied
    scope = await _consent_scope(session, user, client.id)
    identity = profile_identity(user.id, user.organization_id, user.organization.kind)
    await audit_service.log(
        session,
        event="agent_authorized",
        actor_type=ActorType.USER,
        actor_id=user.id,
        organization_id=user.organization_id,
        result="allow",
        payload={
            "client_id": client.id,
            "client_name": client.name,
            "tool_set": scope["set_name"],
            "policies": scope["policies"],
            "profile_id": identity,
        },
    )
    code = await oauth_service.issue_code(
        session,
        client=client,
        user=user,
        redirect_uri=fields["redirect_uri"],
        code_challenge=fields["code_challenge"],
    )
    granted = _redirect(fields["redirect_uri"], code=code, state=fields["state"])
    granted.delete_cookie(COOKIE, path="/oauth")
    return granted


@router.post("/oauth/token")
async def oauth_token(request: Request, session: SessionDep) -> JSONResponse:
    form = await _posted(request)
    grant = form.get("grant_type", "")
    client_id = form.get("client_id", "")
    client = await oauth_service.client_for(session, client_id)
    if client is None:
        raise HTTPException(400, "invalid_client", headers=_NO_STORE)
    if grant == "authorization_code":
        issued = await oauth_service.exchange_code(
            session,
            code=form.get("code", ""),
            client_id=client_id,
            redirect_uri=form.get("redirect_uri", ""),
            code_verifier=form.get("code_verifier", ""),
        )
    elif grant == "refresh_token":
        issued = await oauth_service.refresh(
            session,
            refresh_token=form.get("refresh_token", ""),
            client_id=client_id,
        )
    else:
        raise HTTPException(400, "unsupported_grant_type", headers=_NO_STORE)
    if issued is None:
        raise HTTPException(400, "invalid_grant", headers=_NO_STORE)
    access, refresh, expires_in = issued
    return JSONResponse(
        {
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": expires_in,
            "refresh_token": refresh,
            "scope": SCOPE,
        },
        headers=_NO_STORE,
    )
