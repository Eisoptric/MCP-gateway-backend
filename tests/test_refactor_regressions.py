"""Regression tests for the P0/P1/P2 architecture, dead-code, and readability refactor."""

from __future__ import annotations

import json

import pytest


@pytest.mark.asyncio
async def test_update_me_rolls_back_name_when_email_change_fails(client):
    before = (await client.get("/auth/me")).json()
    original_name = before["name"]

    # Invalid new email raises 400; name mutation must NOT be committed on HTTPException.
    resp = await client.patch("/auth/me", json={"name": "Should Rollback", "email": "not-an-email"})
    assert resp.status_code == 400

    after = (await client.get("/auth/me")).json()
    assert after["name"] == original_name


@pytest.mark.asyncio
async def test_origin_auth_403_includes_security_headers(client, monkeypatch):
    monkeypatch.setenv("ORIGIN_AUTH_SECRET", "top-secret-origin")
    resp = await client.get("/auth/me")
    assert resp.status_code == 403
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("x-frame-options") == "DENY"
    assert "content-security-policy" in resp.headers


@pytest.mark.asyncio
async def test_policy_llm_stream_chat_yields_think_deltas_before_result(monkeypatch):
    from app.features.policy.policies.services import policy_llm

    async def fake_deltas(_messages):
        yield "reasoning", "Evaluating tool risk... "
        yield "reasoning", "needs approval."
        yield "content", '{"rules": [{"tool": "pay.send", "decision": "approval"}]}'

    monkeypatch.setattr(policy_llm, "_iter_deltas", fake_deltas)
    events = [item async for item in policy_llm.stream_chat([{"role": "user", "content": "test"}])]
    thinks = [payload for kind, payload in events if kind == "think"]
    results = [payload for kind, payload in events if kind == "result"]
    assert "".join(thinks) == "Evaluating tool risk... needs approval."
    assert results == [{"rules": [{"tool": "pay.send", "decision": "approval"}]}]


@pytest.mark.asyncio
async def test_policy_llm_stream_chat_splits_content_thinking_before_json(monkeypatch):
    from app.features.policy.policies.services import policy_llm

    async def fake_deltas(_messages):
        yield "content", "First check amount.\nJSON\n"
        yield "content", '{"ok": true}'

    monkeypatch.setattr(policy_llm, "_iter_deltas", fake_deltas)
    events = [item async for item in policy_llm.stream_chat([{"role": "user", "content": "test"}])]
    thinks = [payload for kind, payload in events if kind == "think"]
    results = [payload for kind, payload in events if kind == "result"]
    assert "First check amount." in "".join(thinks)
    assert results == [{"ok": True}]


def test_policy_graph_not_gate_satisfies_validation_probe():
    from app.features.policy.policies.services.policy_graph import _satisfy
    from app.features.policy.policies.services.policy_engine import expr_truth

    expr = {"op": "not", "args": [{"op": "cmp", "field": "amount", "operator": "gt", "value": 100}]}
    sample = _satisfy(expr)
    assert sample is not None and "amount" in sample
    assert expr_truth(expr, sample) is True


@pytest.mark.asyncio
async def test_mcp_session_hub_bind_propagates_across_instances():
    from app.features.mcp.gateway.services.mcp_sessions import McpSessionHub

    hub = McpSessionHub()
    record = hub._attach("sess_1", "user_1", "", "client_1")
    assert record.agent_id == ""
    hub._bind_local("sess_1", "user_1", "agent_42", "client_1")
    assert record.agent_id == "agent_42"

    hub._notify_local(["agent_42"])
    notice = record.queue.get_nowait()
    assert notice["method"] == "notifications/tools/list_changed"


@pytest.mark.asyncio
async def test_mcp_session_hub_bind_publishes_shared_event():
    from app.features.mcp.gateway.services.mcp_sessions import CHANNEL, McpSessionHub

    published: list[tuple[str, str]] = []

    class FakeStore:
        async def set(self, *args, **kwargs):
            return True

        async def get(self, *args, **kwargs):
            return None

        async def publish(self, channel, message):
            published.append((channel, message))

    hub = McpSessionHub()
    hub._store = FakeStore()
    hub._attach("sess_2", "user_1", "", "client_1")
    await hub.bind("sess_2", "user_1", "agent_99", "client_1")

    bind_events = [json.loads(msg) for ch, msg in published if ch == CHANNEL and json.loads(msg).get("kind") == "bind"]
    assert len(bind_events) == 1
    assert bind_events[0]["agent_id"] == "agent_99"
    assert bind_events[0]["session_id"] == "sess_2"


@pytest.mark.asyncio
async def test_origin_auth_returns_uniform_403_on_closed_docs_in_cloud_run(client, monkeypatch):
    monkeypatch.setenv("K_SERVICE", "gateway")
    monkeypatch.setenv("ORIGIN_AUTH_SECRET", "top-secret-origin")
    # Unauthenticated direct hits must see uniform 403 (not 404 route enumeration) with security headers.
    resp = await client.get("/docs")
    assert resp.status_code == 403
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("x-frame-options") == "DENY"


@pytest.mark.asyncio
async def test_error_side_effect_rolls_back_dirty_writes_on_same_session(client):
    from app.core.config import get_settings
    from app.db.database import error_side_effect, get_session
    from app.main import app
    from app.models import User

    gen = app.dependency_overrides[get_session]()
    session = await anext(gen)
    try:
        actor_id = get_settings().default_actor_id
        user = await session.get(User, actor_id)
        original_name = user.name
        original_locale = user.locale

        # Stage an uncommitted business mutation that must be discarded.
        user.name = "Uncommitted Dirty Mutation"
        await session.flush()

        async with error_side_effect(session) as target:
            assert target is session
            fresh = await target.get(User, actor_id)
            assert fresh.name == original_name
            fresh.locale = "en"

        reloaded = await session.get(User, actor_id)
        assert reloaded.name == original_name
        assert reloaded.locale == "en"
        reloaded.locale = original_locale
        await session.commit()
    finally:
        await gen.aclose()


@pytest.mark.asyncio
async def test_mcp_oauth_refresh_releases_transaction_during_http_exchange(client, monkeypatch):
    from datetime import timedelta

    from app.core.ids import utcnow
    from app.db.database import get_session
    from app.features.mcp.oauth.services import mcp_oauth as oauth_mod
    from app.features.mcp.servers.services.mcp_grant import write_grant
    from app.main import app
    from app.models import McpServer

    seen: dict[str, bool] = {}
    gen = app.dependency_overrides[get_session]()
    session = await anext(gen)
    try:
        server = await session.get(McpServer, "mcp_email")
        server.oauth_client_id = "gw-client"
        server.oauth_token_endpoint = "https://auth.example/token"
        server.token_expires_at = utcnow() - timedelta(minutes=1)
        await write_grant(session, server, {"access_token": "old-tok", "refresh_token": "ref-1", "client_secret": ""})
        await session.commit()

        async def fake_token(_url, _form):
            seen["in_transaction_during_http"] = session.in_transaction()
            return {"access_token": "new-tok", "refresh_token": "ref-2", "expires_in": 3600}

        monkeypatch.setattr(oauth_mod, "_token", fake_token)
        refreshed = await oauth_mod.mcp_oauth.authorization_for(
            session, server, expected_generation=server.connection_generation
        )
        assert refreshed == "new-tok"
        assert seen["in_transaction_during_http"] is False
    finally:
        await gen.aclose()
