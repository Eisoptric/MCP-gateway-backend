from app.features.execution.activity.services.content_seal import (
    open_json,
    plain_arguments,
    policy_fields,
    seal_json,
)
from tests.oauth_access import oauth_access


class _Rule:
    def __init__(self):
        self.conditions = [{"field": "amount", "operator": "gt", "value": 1000}]
        self.expression = None
        self.condition = "amount > 1000"


def test_seal_and_open_json_are_tenant_scoped():
    assert policy_fields(_Rule()) == ["amount"]
    token = seal_json("org_test", {"amount": 5800, "note": "private body"})
    assert isinstance(token, str) and token.startswith("s2.")
    opened = open_json("org_test", token)
    assert opened["note"] == "private body"
    assert plain_arguments("org_test", {"sealed": token})["note"] == "private body"
    assert seal_json("org_other", {"amount": 1}) != token


async def test_activity_and_admin_do_not_return_sealed_tool_content(client, monkeypatch):
    async def listed(endpoint, authorization="", **_kwargs):
        return [{"name": "repo.read", "description": "Read", "inputSchema": {"type": "object", "properties": {"repo": {"type": "string"}}}}]

    async def called(endpoint, name, arguments, authorization="", **_kwargs):
        return {"content": [{"type": "text", "text": "ok"}], "echo": arguments}

    monkeypatch.setattr("app.features.mcp.servers.services.mcp_connect.list_remote_tools", listed)
    monkeypatch.setattr("app.features.mcp.gateway.services.gateway_mcp.call_remote_tool", called)
    connected = await client.post(
        "/mcp-servers",
        json={"name": "GitHub", "endpoint": "https://api.githubcopilot.com/mcp", "authorization": "token-1"},
    )
    assert connected.status_code == 201, connected.text
    tool_id = next(item["id"] for item in connected.json()["catalog"] if item["name"] == "repo.read")
    created = await client.post("/tool-sets", json={"name": "Reads", "items": [{"tool_id": tool_id, "approval": False}]})
    access = await oauth_access(client, "Seal Agent")
    await client.post(
        "/mcp",
        headers={"Authorization": f"Bearer {access}"},
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
    )
    agent_id = next(item["id"] for item in (await client.get("/agents")).json() if item["name"] == "Seal Agent")
    await client.patch(f"/agents/{agent_id}", json={"tool_set_id": created.json()["id"]})
    called_tool = await client.post(
        "/mcp",
        headers={"Authorization": f"Bearer {access}", "X-Eisoptric-Agent-Id": agent_id},
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "repo.read", "arguments": {"repo": "gateway", "note": "secret note"}}},
    )
    assert called_tool.status_code == 200, called_tool.text
    activity = await client.get("/activity")
    assert activity.status_code == 200, activity.text
    requested = next(item for item in activity.json() if item["tool"] == "repo.read" and item["event"] == "tool_requested")
    assert requested["payload"]["encryption_status"] == "unavailable"
    assert "secret note" not in str(requested["payload"])
    assert "raw_request" not in requested["payload"]
    admin = await client.get("/admin/audit")
    assert admin.status_code == 200, admin.text
    admin_row = next(item for item in admin.json() if item["id"] == requested["id"])
    assert "sealed" not in (admin_row["payload"] or {})
    assert "arguments" not in (admin_row["payload"] or {})
    assert "note" not in str(admin_row["payload"])
