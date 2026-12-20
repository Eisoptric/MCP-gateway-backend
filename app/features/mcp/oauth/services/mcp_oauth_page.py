from __future__ import annotations

import json
from html import escape

from fastapi.responses import HTMLResponse

from app.core.config import get_settings
from app.core.http_security import current_csp_nonce


def render_oauth_callback_page(ok: bool, nonce: str, error: str, *, notify: bool = True) -> HTMLResponse:
    """Render the popup window HTML returned at the end of an MCP OAuth callback."""
    # Escape "<" so text from an upstream error can never close the script element.
    payload = json.dumps({"type": "gateway-mcp-oauth", "ok": ok, "nonce": nonce, "error": error}).replace("<", "\\u003c")
    # Only the console that opened this window may read the result. postMessage takes one target
    # origin, so it is sent once per allowed console origin and the others are dropped by the browser.
    origins = [item.strip() for item in get_settings().cors_origins.split(",") if item.strip() and item.strip() != "*"]
    targets = json.dumps(origins).replace("<", "\\u003c")
    script_nonce = escape(current_csp_nonce())
    title = "Connected" if ok else "Not connected"
    note = "已連線，可以關閉這個視窗。" if ok else escape(error)
    lead = "You can close this window." if ok else ""
    return HTMLResponse(
        f"""<!doctype html>
<html><head><meta charset="utf-8"><title>{title}</title></head>
<body style="margin:0;background:#f7f7f5;color:#111110;font:14px/1.5 -apple-system,BlinkMacSystemFont,sans-serif">
<main style="max-width:360px;margin:48px auto;padding:0 24px">
<h1 style="font-size:18px;font-weight:600">{title}</h1>
<p>{lead}</p>
<p>{note}</p>
</main>
<script nonce="{script_nonce}">if ({"true" if notify else "false"} && window.opener) {{ for (const origin of {targets}) {{ try {{ window.opener.postMessage({payload}, origin); }} catch (e) {{}} }} }} window.close();</script>
</body></html>"""
    )
