import hashlib
import hmac
import os

from starlette.datastructures import Headers, MutableHeaders
from starlette.requests import Request
from starlette.types import ASGIApp, Receive, Scope, Send

from app.core.config import get_settings
from app.core.http_security import apply_security_headers
from app.shared.runtime import is_cloud_run

# Reachable without the origin secret, so a probe can tell the service is up. Each answers
# only {"status": "ok"}. Everything else, GET /status and /docs included, needs the secret.
EXEMPT_PATHS = {"/health", "/healthz"}
DEFAULT_HEADER = "X-Eisoptric-Origin-Auth"
# Cloud Scheduler calls the worker on its run.app address, not through Cloudflare, so it has no
# origin secret. Cloud Run IAM guards that call. Exempt only where the tick is turned on.
WORKER_TICK_PATH = "/internal/worker/tick"


def _worker_tick_on() -> bool:
    from app.core.config import get_settings

    return get_settings().gateway_worker_tick


def request_path(request: Request) -> str:
    """The routed path. request.url is rebuilt from the Host header, which a client controls."""
    return request.scope.get("path") or "/"


def origin_allowed(path: str, headers) -> bool:
    if path in EXEMPT_PATHS:
        return True
    if path == WORKER_TICK_PATH and _worker_tick_on():
        return True
    settings = get_settings()
    expected = os.environ.get("ORIGIN_AUTH_SECRET") or settings.origin_auth_secret or ""
    if not expected:
        # Local and tests leave the secret unset. Cloud Run must fail closed.
        return not is_cloud_run()
    name = os.environ.get("ORIGIN_AUTH_HEADER") or settings.origin_auth_header or DEFAULT_HEADER
    presented = hashlib.sha256(headers.get(name, "").encode()).digest()
    # During a rotation the previous secret is still accepted, so Cloudflare and Cloud Run
    # can be updated one after the other without a window of 403s.
    accepted = [expected, os.environ.get("ORIGIN_AUTH_SECRET_PREVIOUS") or settings.origin_auth_secret_previous or ""]
    matches = [hmac.compare_digest(presented, hashlib.sha256(value.encode()).digest()) for value in accepted if value]
    return any(matches)


class OriginAuthMiddleware:
    """Pure ASGI origin-auth gate. Runs outside HttpSecurityMiddleware so every unauthenticated path
    (including closed /docs) returns a uniform 403 with full security headers attached."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path") or "/"
        if not origin_allowed(path, Headers(scope=scope)):
            body = b'{"detail":"Forbidden"}'
            resp_headers = MutableHeaders()
            resp_headers["content-type"] = "application/json"
            resp_headers["content-length"] = str(len(body))
            apply_security_headers(resp_headers, scope, path)
            await send({"type": "http.response.start", "status": 403, "headers": resp_headers.raw})
            await send({"type": "http.response.body", "body": body})
            return
        await self.app(scope, receive, send)
