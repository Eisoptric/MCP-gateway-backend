from __future__ import annotations

from html import escape
from urllib.parse import urlencode, urlparse

from fastapi.responses import HTMLResponse

from app.core.http_security import current_csp_nonce
from app.features.identity.auth.services.mailer import console_origin, is_english
from app.features.identity.oauth.services.oauth_service import ACCESS_TTL, REFRESH_TTL

# One submit per form. iOS submits a one-time-code field when it autofills it, and a tap on the
# button then sends a second request; the first one's redirect is dropped and the second fails
# because its challenge or consent session is already used. Captured first, so a form's own
# submit handler never runs for the repeat. Back/forward cache restores reset it.
_ONE_SUBMIT = (
    "document.addEventListener('submit',function(e){var f=e.target;"
    "if(f.dataset.busy==='1'){e.preventDefault();e.stopImmediatePropagation();return;}"
    "f.dataset.busy='1';},true);"
    "window.addEventListener('pageshow',function(e){if(e.persisted){"
    "document.querySelectorAll('form').forEach(function(f){f.dataset.busy='0';});}});"
)


def render_page(
    title: str,
    body: str,
    status_code: int = 200,
    *,
    wide: bool = False,
    lang: str = "zh-Hant",
) -> HTMLResponse:
    width = "520px" if wide else "420px"
    nonce = escape(current_csp_nonce())
    style_open = f'<style nonce="{nonce}">' if nonce else "<style>"
    html = f"""<!doctype html>
<html lang="{escape(lang)}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{escape(title)}</title>
  {style_open}
    body {{ margin: 0; background: #f7f7f5; color: #111110; font: 14px/1.5 ui-sans-serif, system-ui, sans-serif; }}
    main {{ max-width: {width}; margin: 48px auto; padding: 0 20px 48px; }}
    h1 {{ margin: 8px 0 0; font-size: 22px; font-weight: 600; letter-spacing: -0.02em; }}
    h2 {{ margin: 22px 0 0; font-size: 11px; font-weight: 600; letter-spacing: 0.08em; text-transform: uppercase; color: #8a8a84; }}
    p {{ color: #5c5c57; }}
    .kicker {{ margin: 0; font-size: 12px; letter-spacing: 0.06em; text-transform: uppercase; color: #8a8a84; }}
    .card {{ margin-top: 8px; padding: 12px 14px; border: 1px solid #e6e6e1; border-radius: 10px; background: #fff; }}
    .card strong {{ display: block; color: #111110; font-size: 14px; }}
    .card p, .note {{ margin: 4px 0 0; }}
    label {{ display: block; margin-top: 14px; font-size: 12px; color: #5c5c57; }}
    /* 16px: iOS Safari zooms into any field with smaller text and stays zoomed. */
    input {{ width: 100%; box-sizing: border-box; margin-top: 6px; height: 40px; border: 1px solid #e6e6e1; border-radius: 8px; background: #fff; padding: 0 10px; font: inherit; font-size: 16px; }}
    .legal {{ margin-top: 22px; font-size: 12px; line-height: 1.6; }}
    .error {{ margin: 12px 0 0; padding: 8px 10px; border-radius: 8px; background: #fdecea; color: #a4271b; font-size: 13px; }}
    .legal a {{ color: #111110; }}
    .row {{ display: flex; gap: 8px; margin-top: 18px; }}
    .row button {{ flex: 1; }}
    button {{ height: 36px; border: 0; border-radius: 8px; padding: 0 14px; background: #171716; color: #f7f7f5; cursor: pointer; }}
    button.secondary {{ background: #efefe9; color: #111110; }}
    a.button {{ flex: 1; display: block; box-sizing: border-box; height: 36px; line-height: 36px; border-radius: 8px; padding: 0 14px; background: #171716; color: #f7f7f5; text-align: center; text-decoration: none; }}
    a.button.secondary {{ background: #efefe9; color: #111110; }}
    code {{ display: block; margin-top: 8px; padding: 8px 10px; border: 1px solid #e6e6e1; border-radius: 8px; background: #fff; word-break: break-all; color: #111110; }}
  </style>
</head>
<body><main>{body}</main>
<script nonce="{nonce}">{_ONE_SUBMIT}</script></body>
</html>"""
    # Sign-in and consent pages carry per-request tokens and must not be kept by a cache or
    # shown again from the browser's back button after sign-out.
    return HTMLResponse(html, status_code=status_code, headers={"Cache-Control": "no-store"})


def hidden_inputs(fields: dict[str, str]) -> str:
    return "".join(
        f'<input type="hidden" name="{escape(key)}" value="{escape(value)}">'
        for key, value in fields.items()
        if value
    )


def legal_links(locale: str) -> tuple[str, str]:
    if is_english(locale):
        return "https://eisoptric.com/terms", "https://eisoptric.com/privacy"
    return "https://eisoptric.com/zh/terms", "https://eisoptric.com/zh/privacy"


def destination_label(redirect_uri: str) -> str:
    parsed = urlparse(redirect_uri)
    if parsed.scheme in {"http", "https"}:
        return parsed.netloc.rsplit("@", 1)[-1]
    return f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else f"{parsed.scheme}:"


def render_login_page(client_name: str, fields: dict[str, str]) -> HTMLResponse:
    nonce = escape(current_csp_nonce())
    return render_page(
        "Connect Agents",
        f"""<h1>連接代理人</h1>
        <p>{escape(client_name)} wants to connect to MCP Gateway. Sign in to bind it to your profile.</p>
        <form method="post" action="/oauth/login">
          {hidden_inputs(fields)}
          <label>電子郵件 Email<input name="email" type="email" autocomplete="username" required></label>
          <label>密碼 Password<input name="password" type="password" autocomplete="current-password" required></label>
          <input type="hidden" name="legacy_v1" value="">
          <input type="hidden" name="legacy_password" value="">
          <div class="row"><button type="submit">登入 Sign in</button></div>
          <p id="login-error" role="alert"></p>
        </form>
        <script nonce="{nonce}" src="/oauth/argon2.js"></script>
        <script nonce="{nonce}">
          document.querySelector('form[action="/oauth/login"]').addEventListener('submit', async (event) => {{
            const form = event.currentTarget;
            const input = form.querySelector('input[name="password"]');
            const legacyV1 = form.querySelector('input[name="legacy_v1"]');
            const legacyPassword = form.querySelector('input[name="legacy_password"]');
            if (!input || input.dataset.sealed === '1') return;
            event.preventDefault();
            const raw = input.value;
            const email = String(form.querySelector('input[name="email"]').value || '').trim().toLowerCase();
            const hex = (bytes) => [...bytes].map((item) => item.toString(16).padStart(2, '0')).join('');
            const v1Bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('eisoptric-login-v1\\n' + raw)));
            const v1 = 'v1.' + hex(v1Bytes);
            let verifier = '';
            try {{
              if (!window.hashwasm || typeof window.hashwasm.argon2id !== 'function') throw new Error('argon2');
              const salt = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('eisoptric-argon2-salt-v1\\n' + email)));
              const master = new Uint8Array(await window.hashwasm.argon2id({{
                password: raw,
                salt,
                parallelism: 1,
                iterations: 2,
                memorySize: 19456,
                hashLength: 64,
                outputType: 'binary',
              }}));
              const key = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveBits']);
              const bits = new Uint8Array(await crypto.subtle.deriveBits({{
                name: 'HKDF',
                hash: 'SHA-256',
                salt: new Uint8Array(32),
                info: new TextEncoder().encode('eisoptric-login-v2'),
              }}, key, 256));
              verifier = 'v2.' + hex(bits);
            }} catch (_) {{
              event.preventDefault();
              const note = document.getElementById('login-error');
              if (note) note.textContent = '無法完成登入。請重新整理後再試。 Sign-in could not finish. Reload the page and try again.';
              form.dataset.busy = '0';
              return;
            }}
            const response = await fetch('/auth/login/migration', {{
              method: 'POST',
              headers: {{'content-type': 'application/json'}},
              body: JSON.stringify({{email, password: verifier}}),
            }});
            const body = response.ok ? await response.json() : {{}};
            // Every address gets this hint when the verifier did not sign in, so it says
            // nothing about the account. Older accounts need the legacy proofs to sign in.
            if (body.migration === 'v1' || body.migration === 'password') {{
              if (legacyV1) legacyV1.value = v1;
              if (legacyPassword) legacyPassword.value = raw;
            }}
            input.value = verifier;
            input.dataset.sealed = '1';
            form.submit();
          }});
        </script>""",
    )


def render_consent_body(
    locale: str,
    client_name: str,
    client_id: str,
    identity: str,
    scope: dict,
    fields: dict[str, str],
    csrf: str,
) -> str:
    terms, privacy = legal_links(locale)
    # The name is whatever the client registered; where the code goes is what identifies it.
    destination = destination_label(fields["redirect_uri"])
    hours = max(1, int(ACCESS_TTL.total_seconds() // 3600))
    days = REFRESH_TTL.days
    set_name = scope["set_name"]
    policy_name = "、".join(scope["policies"]) if scope["policies"] else ""
    if is_english(locale):
        if scope["connected"]:
            set_label = set_name or "Not assigned"
            set_detail = (
                "This agent can use the tools and operations explicitly allowed in this set."
                if set_name
                else "No set is assigned. This agent cannot call tools until one is."
            )
            policy_label = policy_name or "None applied"
            approval_detail = "A call runs only when the rules allow it. Anything that needs approval waits for that decision."
            if scope["approval_tools"]:
                approval_detail += " Some tools in this set are marked as requiring approval."
            access = f"""<div class="card"><strong>Set: {escape(set_label)}</strong><p>{escape(set_detail)}</p></div>
        <div class="card"><strong>Policy: {escape(policy_label)}</strong><p>Eisoptric checks permission rules, denials, and approval requirements before a tool runs.</p></div>
        <div class="card"><strong>Approval required</strong><p>{escape(approval_detail)}</p></div>"""
        else:
            access = """<div class="card"><strong>Connection only</strong><p>This first authorization does not include a set or a policy. After the agent appears in the console, assign the tools it may use and the policy that applies. Until a set is assigned, this agent cannot call tools.</p></div>"""
        return f"""<p class="kicker">Connect to Eisoptric</p>
        <h1>Agent authorization request</h1>
        <h2>Requesting agent</h2>
        <div class="card"><strong>{escape(client_name)}</strong><p>Name supplied by the agent developer. Client {escape(client_id)}</p><p>After you decide, you return to <code>{escape(destination)}</code>. If you do not recognize it, deny.</p></div>
        <h2>Access requested</h2>
        {access}
        <h2>Before you connect</h2>
        <p class="note">Connecting does not grant unlimited access. Eisoptric checks each tool call against the granted set, the active policy, and the approval rules, and writes the call to the audit log. You can revoke this connection from the console.</p>
        <p class="note">Access lasts {hours} hour for the access token and {days} days for the refresh token, or until you revoke it.</p>
        <label>Connecting as</label>
        <code>{escape(identity)}</code>
        <p class="legal">By continuing, you acknowledge the <a href="{terms}" target="_blank" rel="noopener">Terms of Service</a> and <a href="{privacy}" target="_blank" rel="noopener">Privacy Policy</a>.</p>
        <form method="post" action="/oauth/consent">
          {hidden_inputs(fields)}
          <input type="hidden" name="csrf" value="{escape(csrf)}">
          <div class="row">
            <button class="secondary" type="submit" name="decision" value="deny">Deny</button>
            <button type="submit" name="decision" value="allow">Authorize agent</button>
          </div>
        </form>"""
    if scope["connected"]:
        set_label = set_name or "尚未指定"
        set_detail = (
            "可使用此 Set 中明確允許的工具與操作。"
            if set_name
            else "尚未指定 Set。在指定之前，這個代理人不能呼叫工具。"
        )
        policy_label = policy_name or "尚未套用"
        approval_detail = "符合規則時才執行。需要核准的操作必須先經過核准。"
        if scope["approval_tools"]:
            approval_detail += "這個 Set 裡有工具被標成需要核准。"
        access = f"""<div class="card"><strong>Set：{escape(set_label)}</strong><p>{escape(set_detail)}</p></div>
    <div class="card"><strong>Policy：{escape(policy_label)}</strong><p>受 Eisoptric 的權限規則、拒絕條件與核准要求約束。</p></div>
    <div class="card"><strong>需要核准</strong><p>{escape(approval_detail)}</p></div>"""
    else:
        access = """<div class="card"><strong>僅建立連線</strong><p>首次授權還沒有 Set，也還沒有套用 Policy。代理人出現在控制台後，再指定可以使用的工具與要套用的政策。在指定 Set 之前，這個代理人不能呼叫工具。</p></div>"""
    return f"""<p class="kicker">連接 Eisoptric</p>
    <h1>代理人授權請求</h1>
    <h2>申請連線的代理人</h2>
    <div class="card"><strong>{escape(client_name)}</strong><p>由代理人開發者提供的名稱。識別碼 {escape(client_id)}</p><p>按下後會回到 <code>{escape(destination)}</code>。如果你不認得這個網址，請拒絕。</p></div>
    <h2>要求的存取</h2>
    {access}
    <h2>連線之前</h2>
    <p class="note">連線不代表授予無限制存取權。Eisoptric 會依照已授予的 Set、有效 Policy 與審批規則檢查每次工具呼叫，並寫入稽核紀錄。你可以在控制台撤銷這次連線。</p>
    <p class="note">存取權杖 {hours} 小時，重新整理權杖 {days} 天，或直到撤銷。</p>
    <label>以此身分連線</label>
    <code>{escape(identity)}</code>
    <p class="legal">繼續即表示你知悉 <a href="{terms}" target="_blank" rel="noopener">服務條款</a> 與 <a href="{privacy}" target="_blank" rel="noopener">隱私權政策</a>。</p>
    <form method="post" action="/oauth/consent">
      {hidden_inputs(fields)}
      <input type="hidden" name="csrf" value="{escape(csrf)}">
      <div class="row">
        <button class="secondary" type="submit" name="decision" value="deny">拒絕</button>
        <button type="submit" name="decision" value="allow">授權代理人</button>
      </div>
    </form>"""


def passkey_link(fields: dict[str, str], challenge: str, *, secondary: bool = False) -> str:
    """A link to the console page that asks for the passkey.

    A passkey is bound to the console's origin, so the browser will not offer it on this page.
    The console checks it and posts the result to /oauth/login/passkey. The sign-in challenge
    travels in the fragment, which is not sent to a server or written to its logs.
    """
    target = f"{console_origin()}/connect-passkey#{urlencode({**fields, 'challenge': challenge})}"
    kind = "button secondary" if secondary else "button"
    return f'<div class="row"><a class="{kind}" href="{escape(target)}">使用 Passkey Use a passkey</a></div>'


def render_passkey_page(fields: dict[str, str], challenge: str, *, after_email: bool = False) -> HTMLResponse:
    lead = (
        "Your email code is confirmed. This account also needs its passkey to sign in."
        if after_email
        else "This account signs in with a passkey."
    )
    return render_page(
        "Verify sign-in",
        f"""<h1>驗證登入</h1>
            <p>{escape(lead)} Continue in the Eisoptric console to use it, then you return here.</p>
            {passkey_link(fields, challenge)}""",
    )


def render_code_page(
    fields: dict[str, str],
    challenge: str,
    method: str,
    *,
    passkey: bool = False,
    error: str = "",
    status_code: int = 200,
) -> HTMLResponse:
    if method == "totp":
        lead = "Enter the 6-digit code from your authenticator app, or a backup code."
        label = "驗證器代碼 Authenticator code"
    else:
        lead = "We emailed a sign-in code. Enter it to continue."
        label = "驗證碼 Code"
    alert = f'<p class="error" role="alert">{escape(error)}</p>' if error else ""
    return render_page(
        "Verify sign-in",
        f"""<h1>驗證登入</h1>
            <p>{escape(lead)}</p>
            {alert}
            <form method="post" action="/oauth/login/code">
              {hidden_inputs(fields)}
              <input type="hidden" name="challenge" value="{escape(challenge)}">
              <input type="hidden" name="method" value="{escape(method)}">
              <input type="hidden" name="passkey" value="{"1" if passkey else ""}">
              <label>{escape(label)}<input name="code" inputmode="numeric" autocomplete="one-time-code" required autofocus></label>
              <div class="row"><button type="submit">繼續 Continue</button></div>
            </form>
            {passkey_link(fields, challenge, secondary=True) if passkey else ""}""",
        status_code,
    )
