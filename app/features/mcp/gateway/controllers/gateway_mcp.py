
import asyncio
import json
import secrets

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import JSONResponse, StreamingResponse

from app.core.public_origin import public_origin
from app.features.identity.auth.controllers.deps import SessionDep
from app.models import Organization, User
from app.features.identity.oauth.services.oauth_service import oauth_service
from app.features.organization.org.services.accounts import profile_identity, suspended
from app.features.mcp.gateway.services.mcp_sessions import mcp_sessions
from app.features.mcp.gateway.services.gateway_mcp import agent_mismatch, rpc_error, gateway_mcp

router = APIRouter(tags=["gateway-mcp"])


def _unauthorized(origin: str) -> HTTPException:
    return HTTPException(
        status.HTTP_401_UNAUTHORIZED,
        "Not authenticated",
        headers={"WWW-Authenticate": f'Bearer resource_metadata="{origin}/.well-known/oauth-protected-resource"'},
    )


def _http_origin(request: Request) -> str:
    # PUBLIC_WS_URL, not the Host header: a client must not choose where metadata points.
    origin = public_origin(request)
    if origin.startswith("wss://"):
        return "https://" + origin.removeprefix("wss://")
    if origin.startswith("ws://"):
        return "http://" + origin.removeprefix("ws://")
    return origin


async def _caller(request: Request, session: SessionDep) -> tuple[User, str, str, str, str]:
    origin = _http_origin(request)
    header = request.headers.get("authorization", "")
    token = header[7:].strip() if header.lower().startswith("bearer ") else ""
    if not token:
        raise _unauthorized(origin)
    oauth_user = await oauth_service.user_from_access_token(session, token)
    if oauth_user is None:
        raise _unauthorized(origin)
    user, client_name, client_id, access_id, agent_id = oauth_user
    if not client_id:
        raise _unauthorized(origin)
    org = user.organization or await session.get(Organization, user.organization_id)
    if org is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "MCP Gateway is unavailable")
    if suspended(org):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Organization is suspended")
    return user, client_name, client_id, access_id, agent_id


MAX_MCP_BODY_BYTES = 256 * 1024
MCP_CALLS_PER_MINUTE = 600
# How often a silent event stream sends a comment line, so no proxy takes it for dead.
STREAM_PING_SECONDS = 25.0


async def _read_capped(request: Request) -> bytes | None:
    """The request body, or None once it passes MAX_MCP_BODY_BYTES. Never buffers more than that."""
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > MAX_MCP_BODY_BYTES:
        return None
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > MAX_MCP_BODY_BYTES:
            return None
    return bytes(body)


@router.post("/mcp")
async def gateway_mcp_endpoint(request: Request, session: SessionDep) -> JSONResponse:
    try:
        user, client_name, client_id, access_id, bound_agent_id = await _caller(request, session)
    except HTTPException:
        raise
    org = user.organization or await session.get(Organization, user.organization_id)
    from app.core.rate_limit import allow
    from app.features.credentials.vault.services.pq_crypto import warm_content_key

    await warm_content_key(user.organization_id)

    if not await allow(f"mcp:{user.id}:{client_id}", limit=MCP_CALLS_PER_MINUTE, window=60):
        return JSONResponse(
            rpc_error(None, -32029, "Too many requests"),
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": "60"},
        )
    raw = await _read_capped(request)
    if raw is None:
        return JSONResponse(
            rpc_error(None, -32600, "Request is too large"),
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
        )
    try:
        message = json.loads(raw) if raw else {}
    except Exception:
        message = {}
    if not isinstance(message, dict):
        message = {}
    expected = profile_identity(user.id, org.id, org.kind) if org is not None else ""
    presented = (request.headers.get("x-eisoptric-profile") or "").strip()
    if presented and expected and presented != expected:
        return JSONResponse(rpc_error(message.get("id", 1), -32000, "Profile does not match"))
    method = str(message.get("method") or "")
    incoming = (request.headers.get("mcp-session-id") or "").strip()
    mcp_record = None
    if method == "initialize":
        # Session ids are issued here only. A client cannot pick one, or reuse another caller's.
        session_id = secrets.token_urlsafe(18)
    elif incoming:
        mcp_record = await mcp_sessions.get(incoming, user.id, client_id)
        if mcp_record is None:
            return JSONResponse(
                rpc_error(message.get("id", 1), -32000, "Session not found. Send initialize to start a new session."),
                status_code=status.HTTP_404_NOT_FOUND,
            )
        session_id = incoming
    else:
        session_id = ""
    requested_agent_id = (request.headers.get("x-eisoptric-agent-id") or "").strip()
    session_agent_id = mcp_record.agent_id if mcp_record is not None else ""
    if bound_agent_id and session_agent_id and bound_agent_id != session_agent_id:
        return JSONResponse(agent_mismatch(message.get("id", 1)))
    authorized_agent_id = bound_agent_id or session_agent_id
    if requested_agent_id and authorized_agent_id and requested_agent_id != authorized_agent_id:
        return JSONResponse(agent_mismatch(message.get("id", 1)))
    body = await gateway_mcp.handle(
        session,
        user,
        access_id=access_id,
        agent_id=authorized_agent_id or requested_agent_id,
        bound_agent_id=bound_agent_id,
        profile_id=presented or expected,
        client_name=client_name,
        client_id=client_id,
        mcp_session_id=session_id,
        message=message,
    )
    issued = bool(session_id) and (method != "initialize" or "result" in body)
    headers = {"Mcp-Session-Id": session_id} if issued else {}
    return JSONResponse(body, headers=headers)


@router.get("/mcp")
async def gateway_mcp_listen(request: Request, session: SessionDep) -> StreamingResponse:
    user, _client_name, client_id, access_id, bound_agent_id = await _caller(request, session)
    session_id = (request.headers.get("mcp-session-id") or "").strip()
    record = await mcp_sessions.get(session_id, user.id, client_id)
    if record is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "MCP session not found")
    if record.agent_id:
        if bound_agent_id and bound_agent_id != record.agent_id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "MCP session not found")
        if not bound_agent_id and not await oauth_service.bind_access_agent(session, access_id, record.agent_id):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "MCP session not found")
    stream, queue = mcp_sessions.listen(record)
    # The stream can stay open for minutes and never touches the database again. Give the
    # connection back now; otherwise a handful of listening agents would hold the whole pool.
    await session.commit()
    await session.close()

    async def events():
        try:
            yield ": connected\n\n"
            while True:
                try:
                    # Its own queue, not record.queue: a newer stream for this session gets another.
                    note = await asyncio.wait_for(queue.get(), STREAM_PING_SECONDS)
                except asyncio.TimeoutError:
                    # A comment line. Proxies end a stream that stays silent (Cloudflare after 100 s).
                    yield ": ping\n\n"
                    continue
                if note is None:
                    return
                yield f"event: message\ndata: {json.dumps(note, separators=(',', ':'))}\n\n"
        finally:
            # Only the stream ends here. The platform cuts every request off at its time limit,
            # and ending the session with it made each client initialize again that often.
            await mcp_sessions.detach(record, stream)

    return StreamingResponse(
        events(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Mcp-Session-Id": session_id},
    )
