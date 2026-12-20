"""JSON-RPC framing and approval notice builders for MCP Gateway."""

from __future__ import annotations

from typing import Any

from app.models import Approval

GATEWAY_RUN_ARGUMENT = "gatewayRunId"


def rpc_result(request_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def rpc_error(request_id: Any, code: int, message: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if data:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": error}


def with_run_argument(schema: dict[str, Any] | None) -> dict[str, Any]:
    base = dict(schema) if isinstance(schema, dict) else {}
    if base.get("type") not in {None, "object"}:
        return base
    properties = dict(base.get("properties") or {})
    properties.setdefault(
        GATEWAY_RUN_ARGUMENT,
        {
            "type": "string",
            "description": (
                "Leave this out on the first call. If Eisoptric returns approval_required, wait for approval, "
                "then call this same tool again with the same arguments and set gatewayRunId to the value in that error. "
                "If Eisoptric returns approval_rejected for that id, leave gatewayRunId out to start a separate request."
            ),
        },
    )
    base["type"] = "object"
    base["properties"] = properties
    return base


def take_run_argument(arguments: dict[str, Any]) -> tuple[dict[str, Any], str]:
    clean = dict(arguments)
    raw = clean.pop(GATEWAY_RUN_ARGUMENT, None)
    return clean, raw.strip() if isinstance(raw, str) else ""


def approval_notice(
    request_id: Any,
    code: int,
    message: str,
    approval: Approval,
    tool_name: str,
    *,
    status: str,
    reason: str = "",
    phase: str = "",
    policy_id: str | None = None,
) -> dict[str, Any]:
    data = {
        "approval_id": approval.id,
        "run_id": approval.run_id,
        "action_id": approval.action_id,
        "tool": tool_name,
        "status": status,
        "gatewayRunId": approval.run_id,
        "argument": GATEWAY_RUN_ARGUMENT,
    }
    if reason:
        data["reason"] = reason
    if phase:
        data["phase"] = phase
    if status == "pending":
        from app.features.mcp.gateway.services.agent_messages import pending_fields

        data.update(pending_fields(message, approval.id, policy_id))
    return rpc_error(request_id, code, message, data)


def approval_required_message(tool_name: str, run_id: str) -> str:
    from app.features.mcp.gateway.services.agent_messages import approval_pending

    return approval_pending(tool_name, run_id)


def approval_rejected_message(run_id: str) -> str:
    return (
        f'approval_rejected. A person rejected gatewayRunId "{run_id}". '
        "Do not call this tool again with that gatewayRunId. "
        "To ask again, call it once more and leave gatewayRunId out."
    )


def approval_expired(request_id: Any, approval: Approval, phase: str, tool_name: str = "") -> dict[str, Any]:
    phase = phase or "pending"
    if phase == "resubmit":
        message = (
            f'approval_expired. The resubmit window for gatewayRunId "{approval.run_id}" has passed. '
            "Leave gatewayRunId out to start a separate request."
        )
    else:
        message = (
            f'approval_expired. gatewayRunId "{approval.run_id}" expired before anyone approved it. '
            "Leave gatewayRunId out to start a separate request."
        )
    return approval_notice(
        request_id,
        -32006,
        message,
        approval,
        tool_name,
        status="expired",
        reason="APPROVAL_EXPIRED",
        phase=phase,
    )


def unknown_run(request_id: Any) -> dict[str, Any]:
    return rpc_error(
        request_id,
        -32000,
        "unknown_run. This gatewayRunId was not issued to this agent. Leave gatewayRunId out to start a separate request.",
        {"argument": GATEWAY_RUN_ARGUMENT, "reason": "UNKNOWN_RUN"},
    )
