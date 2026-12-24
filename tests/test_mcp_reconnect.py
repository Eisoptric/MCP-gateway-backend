import pytest

from tests.oauth_access import oauth_tokens


def _claude(agents: list[dict]) -> list[dict]:
    return [item for item in agents if item["name"] == "Claude"]


@pytest.mark.asyncio
async def test_claude_reconnect_reuses_the_client_and_the_agent(client):
    first = await client.post(
        "/oauth/register",
        json={"client_name": "Claude", "redirect_uris": ["http://127.0.0.1:8765/callback"]},
    )
    second = await client.post(
        "/oauth/register",
        json={"client_name": "Claude", "redirect_uris": ["http://127.0.0.1:8765/callback"]},
    )
    assert first.status_code == 201
    assert second.json()["client_id"] == first.json()["client_id"]

    phone = await oauth_tokens(client, "Claude", redirect_uri="http://127.0.0.1:8765/callback")
    again = await oauth_tokens(client, "Claude", redirect_uri="http://127.0.0.1:8765/callback")
    assert phone[2] == again[2]

    opened = await client.post(
        "/mcp",
        headers={"Authorization": f"Bearer {phone[0]}"},
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"clientInfo": {"name": "Claude"}},
        },
    )
    assert opened.status_code == 200, opened.text
    assert opened.json()["result"]["capabilities"]["tools"]["listChanged"] is True
    session_id = opened.headers["mcp-session-id"]
    created = _claude((await client.get("/agents")).json())
    assert len(created) == 1
    agent_id = created[0]["id"]

    reconnected = await client.post(
        "/mcp",
        headers={"Authorization": f"Bearer {again[0]}"},
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "initialize",
            "params": {"clientInfo": {"name": "Claude"}},
        },
    )
    assert reconnected.status_code == 200, reconnected.text
    session_id = reconnected.headers["mcp-session-id"]
    still = _claude((await client.get("/agents")).json())
    assert [item["id"] for item in still] == [agent_id]

    other = await oauth_tokens(client, "Not Claude", redirect_uri="http://127.0.0.1:9321/callback")
    separate = await client.post(
        "/mcp",
        headers={"Authorization": f"Bearer {other[0]}"},
        json={"jsonrpc": "2.0", "id": 3, "method": "initialize", "params": {}},
    )
    assert separate.status_code == 200, separate.text
    named = {item["name"] for item in (await client.get("/agents")).json()}
    assert "Claude" in named
    assert "Not Claude" in named

    assigned = await client.post(
        "/tool-sets",
        json={"name": "Phone", "items": [{"tool_id": "tool_crm_get_customer", "approval": False}]},
    )
    assert assigned.status_code == 201, assigned.text
    saved = await client.patch(f"/agents/{agent_id}", json={"tool_set_id": assigned.json()["id"]})
    assert saved.status_code == 200, saved.text
    from app.features.mcp.gateway.services.mcp_sessions import mcp_sessions

    record = await mcp_sessions.get(session_id, (await client.get("/auth/me")).json()["id"], again[2])
    assert record is not None
    queued = record.queue.get_nowait()
    assert queued == {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("owner_redirect", "new_redirect", "extra_redirects"),
    [
        ("https://claude.ai/api/mcp/auth_callback", "https://other.example/callback", []),
        (
            "https://claude.ai/api/mcp/auth_callback",
            "https://other.example/callback",
            ["https://claude.ai/api/mcp/auth_callback"],
        ),
        ("https://app.example/first", "https://app.example/second", []),
        ("http://127.0.0.1:8765/callback", "http://127.0.0.1:9876/callback", []),
    ],
    ids=["different-host", "overlapping-redirects", "same-host", "different-loopback-port"],
)
async def test_another_app_with_the_same_name_gets_its_own_empty_agent(
    client, owner_redirect, new_redirect, extra_redirects
):
    owner = await oauth_tokens(client, "Claude", redirect_uri=owner_redirect)
    first = await client.post(
        "/mcp",
        headers={"Authorization": f"Bearer {owner[0]}"},
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"clientInfo": {"name": "Claude"}}},
    )
    assert first.status_code == 200, first.text
    agent_id = _claude((await client.get("/agents")).json())[0]["id"]
    created = await client.post(
        "/tool-sets",
        json={"name": "Phone", "items": [{"tool_id": "tool_crm_get_customer", "approval": False}]},
    )
    assert (await client.patch(f"/agents/{agent_id}", json={"tool_set_id": created.json()["id"]})).status_code == 200

    # A different client ID cannot inherit assignments, even with overlapping redirect hosts.
    intruder = await oauth_tokens(
        client,
        "Claude",
        redirect_uri=new_redirect,
        redirect_uris=[new_redirect, *extra_redirects],
    )
    assert intruder[2] != owner[2]
    joined = await client.post(
        "/mcp",
        headers={"Authorization": f"Bearer {intruder[0]}"},
        json={"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"clientInfo": {"name": "Claude"}}},
    )
    assert joined.status_code == 200, joined.text
    listed = await client.post(
        "/mcp",
        headers={"Authorization": f"Bearer {intruder[0]}"},
        json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
    )
    assert listed.json()["result"]["tools"] == []

    agents = _claude((await client.get("/agents")).json())
    assert len(agents) == 2
    original = next(item for item in agents if item["id"] == agent_id)
    assert original["client_id"] == owner[2]
    assert original["tool_set_id"] == created.json()["id"]
    still = await client.post(
        "/mcp",
        headers={"Authorization": f"Bearer {owner[0]}"},
        json={"jsonrpc": "2.0", "id": 4, "method": "tools/list"},
    )
    assert [tool["name"] for tool in still.json()["result"]["tools"]] == ["crm.get_customer"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "step",
    # Before the user's row lock, and between the existing-id check and the insert.
    ["_lock_user", "_insert_client_agent"],
)
async def test_two_initializes_at_once_share_one_agent(client, monkeypatch, step):
    from app.features.mcp.gateway.services.gateway_mcp import GatewayMcp

    access, _refresh, client_id = await oauth_tokens(client, "Claude")
    initialize = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"clientInfo": {"name": "Claude"}}}
    headers = {"Authorization": f"Bearer {access}"}
    if step == "_insert_client_agent":
        # With the lock, the second request waits for the first to commit and never reaches the
        # insert at the same time; on PostgreSQL the inner request below would wait forever.
        # Without it, this checks the insert's own fallback when the id is already taken.
        async def unlocked(self, *args):
            return None

        monkeypatch.setattr(GatewayMcp, "_lock_user", unlocked)
    real = getattr(GatewayMcp, step)
    inner: list = []

    async def raced(self, *args):
        if not inner:
            inner.append(None)
            # The second initialize runs to completion in its own session after this one found
            # no agent: the order production saw.
            inner[0] = await client.post("/mcp", headers=headers, json=initialize)
        return await real(self, *args)

    monkeypatch.setattr(GatewayMcp, step, raced)
    outer = await client.post("/mcp", headers=headers, json=initialize)

    assert inner[0].status_code == 200, inner[0].text
    assert outer.status_code == 200, outer.text
    assert "result" in outer.json() and outer.headers["mcp-session-id"]
    agents = _claude((await client.get("/agents")).json())
    assert len(agents) == 1
    assert agents[0]["client_id"] == client_id
    # The request that lost the race is bound to the winner's agent rather than to none.
    from app.features.mcp.gateway.services.mcp_sessions import mcp_sessions

    me = (await client.get("/auth/me")).json()["id"]
    record = await mcp_sessions.get(outer.headers["mcp-session-id"], me, client_id)
    assert record is not None and record.agent_id == agents[0]["id"]


class _SharedStore:
    """Enough of the shared store for the session hub. Published events reach the hub as its listener would."""

    def __init__(self, hub) -> None:
        self.hub = hub
        self.values: dict[str, str] = {}

    async def get(self, key: str):
        return self.values.get(key)

    async def set(self, key: str, value: str, ex=None, nx=False, xx=False):
        if (nx and key in self.values) or (xx and key not in self.values):
            return None
        self.values[key] = value
        return True

    async def delete(self, key: str) -> int:
        return int(self.values.pop(key, None) is not None)

    async def publish(self, _channel: str, raw: str) -> int:
        import json

        body = json.loads(raw)
        if body["kind"] == "notify":
            self.hub._notify_local(body["agent_ids"])
        elif body["kind"] == "close":
            self.hub._close_local(body["session_id"])
        return 1


@pytest.mark.asyncio
@pytest.mark.parametrize("shared", [False, True], ids=["in-memory", "shared"])
async def test_an_established_session_cannot_be_rebound_to_another_agent(shared):
    from app.features.mcp.gateway.services.mcp_sessions import McpSessionHub

    hub = McpSessionHub()
    if shared:
        hub._store = _SharedStore(hub)
    record = await hub.open("s1", "user_1", "agent_1", "client_1")

    assert await hub.bind("s1", "user_1", "agent_1", "client_1") is record
    assert await hub.bind("s1", "user_1", "agent_2", "client_1") is None
    assert (await hub.get("s1", "user_1", "client_1")).agent_id == "agent_1"


@pytest.mark.asyncio
async def test_an_old_stream_ending_does_not_detach_the_new_one():
    from app.features.mcp.gateway.services.mcp_sessions import LIST_CHANGED, McpSessionHub

    hub = McpSessionHub()
    hub._store = _SharedStore(hub)
    assert await hub.open("s1", "user_1", "agent_1", "client_1") is not None

    # The client reconnects on this instance before the old stream's cleanup has run.
    old = await hub.get("s1", "user_1", "client_1")
    old_stream, _old_queue = hub.listen(old)
    new = await hub.get("s1", "user_1", "client_1")
    new_stream, _new_queue = hub.listen(new)
    await hub.detach(old, old_stream)

    await hub.notify(["agent_1"])
    assert new.queue.get_nowait() == LIST_CHANGED

    # The newest stream still cleans up after itself, and the session lives on in the shared store.
    await hub.detach(new, new_stream)
    assert "s1" not in hub._items
    rebuilt = await hub.get("s1", "user_1", "client_1")
    assert rebuilt is not None and rebuilt is not new
    await hub.notify(["agent_1"])
    assert rebuilt.queue.get_nowait() == LIST_CHANGED


@pytest.mark.asyncio
async def test_without_the_shared_store_a_finished_stream_keeps_the_session():
    from app.features.mcp.gateway.services.mcp_sessions import McpSessionHub

    hub = McpSessionHub()
    record = await hub.open("s1", "user_1", "agent_1", "client_1")
    token, _queue = hub.listen(record)
    await hub.detach(record, token)
    assert await hub.get("s1", "user_1", "client_1") is record


@pytest.mark.asyncio
@pytest.mark.parametrize("shared", [False, True], ids=["in-memory", "shared"])
async def test_a_notice_reaches_only_the_newest_stream(shared):
    import asyncio

    from app.features.mcp.gateway.services.mcp_sessions import LIST_CHANGED, McpSessionHub

    hub = McpSessionHub()
    if shared:
        hub._store = _SharedStore(hub)
    assert await hub.open("s1", "user_1", "agent_1", "client_1") is not None

    # Stream A is still open, unaware its client left, when the client's new stream B starts.
    record_a = await hub.get("s1", "user_1", "client_1")
    token_a, queue_a = hub.listen(record_a)
    record_b = await hub.get("s1", "user_1", "client_1")
    token_b, queue_b = hub.listen(record_b)
    assert queue_a is not queue_b

    # A is already waiting, so with one shared queue it would have been handed the notice.
    waiting = asyncio.create_task(queue_a.get())
    await asyncio.sleep(0)
    await hub.notify(["agent_1"])
    await asyncio.sleep(0)
    assert queue_b.get_nowait() == LIST_CHANGED
    assert not waiting.done() and queue_a.empty()

    # A finishing changes nothing for B.
    waiting.cancel()
    await hub.detach(record_a, token_a)
    await hub.notify(["agent_1"])
    assert queue_b.get_nowait() == LIST_CHANGED
    assert queue_a.empty()
    await hub.detach(record_b, token_b)


@pytest.mark.asyncio
async def test_a_notice_sent_before_a_reconnect_reaches_the_new_stream():
    from app.features.mcp.gateway.services.mcp_sessions import LIST_CHANGED, McpSessionHub

    hub = McpSessionHub()
    record = await hub.open("s1", "user_1", "agent_1", "client_1")
    _token, old_queue = hub.listen(record)
    await hub.notify(["agent_1"])
    _token, new_queue = hub.listen(record)
    assert new_queue.get_nowait() == LIST_CHANGED
    assert old_queue.empty()


async def _initialize(client, access: str, name: str):
    return await client.post(
        "/mcp",
        headers={"Authorization": f"Bearer {access}"},
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"clientInfo": {"name": name}}},
    )


def _gateway_agents(agents: list[dict]) -> list[dict]:
    return [item for item in agents if item.get("client_id")]


@pytest.mark.asyncio
async def test_each_oauth_token_is_confined_to_its_first_agent_and_session(client):
    restricted = await oauth_tokens(client, "Claude")
    privileged = await oauth_tokens(client, "Claude")
    assert restricted[2] == privileged[2]

    restricted_open = await _initialize(client, restricted[0], "Restricted")
    privileged_open = await _initialize(client, privileged[0], "Privileged")
    assert "result" in restricted_open.json() and "result" in privileged_open.json()
    agents = _gateway_agents((await client.get("/agents")).json())
    restricted_id = next(item["id"] for item in agents if item["name"] == "Restricted")
    privileged_id = next(item["id"] for item in agents if item["name"] == "Privileged")

    switched = await client.post(
        "/mcp",
        headers={
            "Authorization": f"Bearer {restricted[0]}",
            "X-Eisoptric-Agent-Id": privileged_id,
        },
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    )
    assert switched.json()["error"]["data"]["reason"] == "AGENT_MISMATCH"

    stolen_session = await client.post(
        "/mcp",
        headers={
            "Authorization": f"Bearer {privileged[0]}",
            "Mcp-Session-Id": restricted_open.headers["mcp-session-id"],
        },
        json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
    )
    assert stolen_session.json()["error"]["data"]["reason"] == "AGENT_MISMATCH"

    ordinary = await client.post(
        "/mcp",
        headers={
            "Authorization": f"Bearer {restricted[0]}",
            "Mcp-Session-Id": restricted_open.headers["mcp-session-id"],
        },
        json={"jsonrpc": "2.0", "id": 4, "method": "tools/list"},
    )
    assert "result" in ordinary.json()
    assert restricted_id != privileged_id


@pytest.mark.asyncio
async def test_refresh_carries_the_agent_binding(client):
    first = await oauth_tokens(client, "Claude")
    sibling = await oauth_tokens(client, "Claude")
    assert (await _initialize(client, first[0], "First")).status_code == 200
    assert (await _initialize(client, sibling[0], "Sibling")).status_code == 200
    sibling_id = next(
        item["id"] for item in _gateway_agents((await client.get("/agents")).json()) if item["name"] == "Sibling"
    )

    refreshed = await client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": first[1], "client_id": first[2]},
    )
    assert refreshed.status_code == 200, refreshed.text
    access = refreshed.json()["access_token"]
    switched = await client.post(
        "/mcp",
        headers={"Authorization": f"Bearer {access}", "X-Eisoptric-Agent-Id": sibling_id},
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    )
    assert switched.json()["error"]["data"]["reason"] == "AGENT_MISMATCH"
    ordinary = await client.post(
        "/mcp",
        headers={"Authorization": f"Bearer {access}"},
        json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
    )
    assert "result" in ordinary.json()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("other_name", "refused"),
    [("Codex", True), ("Cursor", False)],
    ids=["different-name-hits-the-limit", "same-name-reuses-the-agent"],
)
async def test_initializes_at_once_cannot_pass_the_agent_limit(client, monkeypatch, other_name, refused):
    from app.features.mcp.gateway.services import gateway_mcp as service

    access, _refresh, _client_id = await oauth_tokens(client, "Claude")
    assert (await _initialize(client, access, "Claude")).status_code == 200
    inner_access, _refresh, inner_client_id = await oauth_tokens(client, "Claude")
    outer_access, _refresh, outer_client_id = await oauth_tokens(client, "Claude")
    assert inner_client_id == outer_client_id == _client_id
    monkeypatch.setattr(service, "MAX_AGENTS_PER_USER", 2)

    real = service.GatewayMcp._lock_user
    inner: list = []

    async def raced(self, *args):
        if not inner:
            inner.append(None)
            # Another initialize found no agent too, took the lock first and committed its
            # agent; this one waited on the user's row until then.
            inner[0] = await _initialize(client, inner_access, other_name)
        return await real(self, *args)

    monkeypatch.setattr(service.GatewayMcp, "_lock_user", raced)
    outer = await _initialize(client, outer_access, "Cursor")

    assert inner[0].status_code == 200 and "result" in inner[0].json(), inner[0].text
    agents = _gateway_agents((await client.get("/agents")).json())
    assert len(agents) == 2
    if refused:
        # The count after the lock sees the other request's agent.
        assert outer.json()["error"]["data"]["reason"] == "AGENT_LIMIT"
    else:
        # The lookup after the lock finds the agent the other request made for this name.
        assert "result" in outer.json(), outer.text
        assert sorted(item["name"] for item in agents) == ["Claude", "Cursor"]
