from __future__ import annotations

from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.ids import new_id, utcnow
from app.models import Action, Agent, Approval, Run, Tool, ToolSet, ToolSetItem, User
from app.core.enums import ActionStatus, ActorType, ApprovalStatus, AuditEvent, ExecutionState, PolicyDecision, RunStatus
from app.features.execution.activity.services.audit_service import audit_service
from app.features.execution.activity.services.zero_access import PAYLOAD_ENCRYPTION, action_digest, is_zero_access
from app.features.execution.activity.services.content_seal import policy_fields
from app.features.execution.approvals.services.approval_arguments import digest_matches, open_result, server_sealed
from app.features.mcp.gateway.services.client_agents import (
    MAX_AGENTS_PER_CLIENT as MAX_AGENTS_PER_CLIENT,
    MAX_AGENTS_PER_USER as MAX_AGENTS_PER_USER,
    ClientAgentMixin,
)
from app.features.mcp.gateway.services.mcp_sessions import mcp_sessions
from app.features.mcp.servers.services.mcp_remote import call_remote_tool, split_reply
from app.features.policy.policies.services.policy_engine import policy_engine


from app.features.mcp.gateway.services.jsonrpc import (
    approval_expired as _approval_expired,
    approval_notice as _approval_notice,
    approval_rejected_message as _approval_rejected_message,
    approval_required_message as _approval_required_message,
    rpc_error,
    rpc_result,
    take_run_argument as _take_run_argument,
    unknown_run as _unknown_run,
    with_run_argument as _with_run_argument,
)


def _same_arguments(organization_id: str, action: Action, approval: Approval, arguments: dict[str, Any]) -> bool:
    """The resubmitted arguments must be the ones people approved."""
    from app.features.execution.approvals.services.approval_arguments import ArgumentsUnavailable, stored_arguments

    digests = [value for value in (action_digest(action.arguments), approval.parameter_digest or "") if value]
    if digests:
        return all(digest_matches(organization_id, value, arguments) for value in digests)
    if is_zero_access(action.arguments):
        return False
    try:
        return stored_arguments(organization_id, action.arguments) == arguments
    except ArgumentsUnavailable:
        return False


MAX_PENDING_APPROVALS_PER_AGENT = 100


def lock_pending_approval_admission_statement(agent_id: str):
    return select(Agent.id).where(Agent.id == agent_id).with_for_update()


def _pending_limit_error(request_id: Any) -> dict[str, Any]:
    return rpc_error(
        request_id,
        -32004,
        f"too_many_pending_approvals: this agent already has {MAX_PENDING_APPROVALS_PER_AGENT} requests waiting for approval",
    )


# A person or a rule closed the request. Expiry has its own message.
_CLOSED_BY_DECISION = frozenset({ApprovalStatus.REJECTED, ApprovalStatus.CANCELLED, ApprovalStatus.INVALIDATED})
# What a second sender of an approved call is told once the first has started it.
_STARTED_REPLY = {
    ExecutionState.CLAIMED: "execution_in_progress",
    ExecutionState.UNCERTAIN: "execution_uncertain",
    ExecutionState.FAILED: "execution_failed",
}
LAST_SEEN_EVERY_SECONDS = 30


class GatewayMcp(ClientAgentMixin):
    async def handle(
        self,
        session: AsyncSession,
        user: User,
        *,
        agent_id: str,
        message: dict[str, Any],
        profile_id: str = "",
        client_name: str = "",
        client_id: str = "",
        mcp_session_id: str = "",
    ) -> dict[str, Any]:
        request_id = message.get("id", 1)
        method = str(message.get("method") or "")
        params = message.get("params") if isinstance(message.get("params"), dict) else {}
        await self._bind_profile(session, agent_id, user, profile_id, client_id)
        if method == "initialize" and profile_id:
            refused = await self._connect_client(session, user, agent_id, profile_id, params, client_id, client_name)
            if refused:
                return rpc_error(request_id, -32000, refused, {"reason": "AGENT_LIMIT"})
        agent = await self._client_for_call(session, user, agent_id, profile_id, client_name, client_id)
        if agent is None and profile_id and client_name and not agent_id:
            refused = await self._connect_client(
                session,
                user,
                "",
                profile_id,
                {"clientInfo": {"name": client_name}},
                client_id,
                client_name,
            )
            if refused:
                return rpc_error(request_id, -32000, refused, {"reason": "AGENT_LIMIT"})
            agent = await self._client_for_call(session, user, "", profile_id, client_name, client_id)
        if agent is not None and str((agent.settings or {}).get("origin") or "") == "gateway_mcp":
            # "Connected" in the console means seen in the last two minutes, so one write every
            # half minute is enough. Writing on every call made each call update the agent row.
            now = utcnow()
            seen = agent.last_seen_at
            if seen is not None and seen.tzinfo is None:
                seen = seen.replace(tzinfo=now.tzinfo)
            if seen is None or (now - seen).total_seconds() >= LAST_SEEN_EVERY_SECONDS:
                agent.last_seen_at = now
                await session.flush()
        owned = agent if agent is not None and self._owns(agent, user, client_id) else None
        if mcp_session_id and method == "initialize":
            # The controller issued this id for this initialize; nothing else creates a session record.
            await mcp_sessions.open(mcp_session_id, user.id, owned.id if owned is not None else "", client_id)
        elif mcp_session_id and owned is not None:
            await mcp_sessions.bind(mcp_session_id, user.id, owned.id, client_id)
        if method == "initialize":
            return rpc_result(
                request_id,
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {"listChanged": True}},
                    "serverInfo": {"name": "MCP Gateway", "version": "0.1.0"},
                },
            )
        if method in {"notifications/initialized", "ping"}:
            return rpc_result(request_id, {})
        if agent is None or agent.organization_id != user.organization_id:
            return rpc_error(request_id, -32000, "Unknown agent")
        if method == "tools/list":
            exposed = await self._exposed(session, agent)
            return rpc_result(
                request_id,
                {
                    "tools": [
                        {
                            "name": tool.name,
                            "description": tool.description or tool.name,
                            "inputSchema": _with_run_argument(tool.input_schema),
                        }
                        for tool, _item in exposed
                    ]
                },
            )
        if method == "tools/call":
            return await self._call(
                session,
                user,
                agent,
                request_id,
                name=str(params.get("name") or ""),
                arguments=params.get("arguments") if isinstance(params.get("arguments"), dict) else {},
                message=message,
            )
        return rpc_error(request_id, -32601, "Method not found")

    async def _pending_for(self, session: AsyncSession, agent: Agent) -> int:
        from sqlalchemy import func

        return int(
            await session.scalar(
                select(func.count())
                .select_from(Approval)
                .join(Run, Run.id == Approval.run_id)
                .where(Run.agent_id == agent.id, Approval.status == ApprovalStatus.PENDING.value)
            )
            or 0
        )

    async def _lock_pending_admission(self, session: AsyncSession, agent: Agent) -> None:
        """Serialize this agent's fresh approval requests until the request transaction commits."""
        await session.execute(lock_pending_approval_admission_statement(agent.id))

    async def _exposed(self, session: AsyncSession, agent: Agent) -> list[tuple[Tool, ToolSetItem]]:
        if not agent.tool_set_id:
            return []
        result = await session.execute(
            select(ToolSetItem)
            .options(selectinload(ToolSetItem.tool).selectinload(Tool.mcp_server))
            .join(ToolSet, ToolSet.id == ToolSetItem.tool_set_id)
            .where(
                ToolSetItem.tool_set_id == agent.tool_set_id,
                ToolSet.organization_id == agent.organization_id,
            )
        )
        rows: list[tuple[Tool, ToolSetItem]] = []
        for item in result.scalars().all():
            tool = item.tool
            if tool is None or tool.status != "active":
                continue
            rows.append((tool, item))
        rows.sort(key=lambda pair: pair[0].name)
        return rows

    async def _next_audit_no(self, session: AsyncSession, organization_id: str) -> int:
        """Increment and commit the org counter immediately so the row lock is never
        held across policy evaluation, ML-KEM wrapping, or upstream OAuth token refresh."""
        from app.db.database import standalone_counter

        event = AuditEvent.TOOL_REQUESTED.value
        async with standalone_counter(session) as target:
            # The counter row exists after an organization's first call, so this is the usual path.
            value = await target.scalar(
                text(
                    """
                    UPDATE audit_counters SET value = value + 1
                    WHERE organization_id = :org AND event = :event
                    RETURNING value
                    """
                ),
                {"org": organization_id, "event": event},
            )
            if value is not None:
                return int(value)
            # First call: start from the rows that already exist. This count ran on every call
            # before, against the largest table, even when the row was there.
            # Each parameter is used twice, so each use states its type. Left to itself PostgreSQL
            # reads one use as varchar and the other as text and refuses the statement
            # ("inconsistent types deduced for parameter $1"); SQLite never checks.
            value = await target.scalar(
                text(
                    """
                    INSERT INTO audit_counters (organization_id, event, value)
                    VALUES (
                        CAST(:org AS VARCHAR),
                        CAST(:event AS VARCHAR),
                        (SELECT COALESCE(COUNT(*), 0) + 1 FROM audit_logs
                         WHERE organization_id = CAST(:org AS VARCHAR) AND event = CAST(:event AS VARCHAR))
                    )
                    ON CONFLICT (organization_id, event)
                    DO UPDATE SET value = audit_counters.value + 1
                    RETURNING value
                    """
                ),
                {"org": organization_id, "event": event},
            )
            return int(value or 1)

    async def _audit(self, session: AsyncSession, **kwargs: Any) -> None:
        payload = kwargs.get("payload") if isinstance(kwargs.get("payload"), dict) else {}
        kwargs["payload"] = {**payload, "source": "gateway_mcp"}
        await audit_service.log(session, **kwargs)

    async def _call(
        self,
        session: AsyncSession,
        user: User,
        agent: Agent,
        request_id: Any,
        *,
        name: str,
        arguments: dict[str, Any],
        message: dict[str, Any],
    ) -> dict[str, Any]:
        arguments, run_id = _take_run_argument(arguments)
        match = next(((tool, item) for tool, item in await self._exposed(session, agent) if tool.name == name), None)
        if match is None:
            audit_no = await self._next_audit_no(session, agent.organization_id)
            await self._audit(
                session,
                event=AuditEvent.TOOL_REQUESTED,
                actor_type=ActorType.AGENT,
                actor_id=agent.id,
                organization_id=agent.organization_id,
                tool=name,
                result="denied",
                payload={
                    "audit_no": audit_no,
                    "run_id": run_id,
                    "action_id": "",
                    "arguments": arguments,
                    "raw_request": message,
                    "reason": "Agent is not allowed to call this tool",
                    "code": -32003,
                },
            )
            return rpc_error(request_id, -32003, "Agent is not allowed to call this tool")
        tool, item = match
        if run_id:
            owned = await session.get(Run, run_id)
            if owned is None or owned.organization_id != agent.organization_id or owned.agent_id != agent.id:
                return _unknown_run(request_id)
        audit_no = await self._next_audit_no(session, agent.organization_id)
        server_name = tool.mcp_server.name if tool.mcp_server is not None else ""
        stamp = {"audit_no": audit_no, "run_id": run_id, "action_id": "", "server_name": server_name}
        await self._audit(
            session,
            event=AuditEvent.TOOL_REQUESTED,
            actor_type=ActorType.AGENT,
            actor_id=agent.id,
            organization_id=agent.organization_id,
            tool=tool.name,
            result="requested",
            payload={**stamp, "arguments": arguments, "raw_request": message, "policy_fields": []},
        )
        decision = await policy_engine.evaluate_named(
            session,
            organization_id=agent.organization_id,
            agent=agent,
            tool_name=tool.name,
            arguments=arguments,
        )
        await self._audit(
            session,
            event=AuditEvent.POLICY_EVALUATED,
            actor_type=ActorType.SYSTEM,
            actor_id="policy_engine",
            organization_id=agent.organization_id,
            tool=tool.name,
            result=decision.decision.value,
            payload={
                "policy_id": decision.policy_id,
                "policy_name": decision.policy_name,
                "policy_version": decision.policy_version,
                "matched_rule_id": decision.matched_rule_id,
                "reason": decision.reason,
                "arguments": arguments,
                "policy_fields": policy_fields(decision.matched_rule),
                "agent_id": agent.id,
                "run_id": run_id,
                "action_id": "",
                "audit_no": audit_no,
                "server_name": server_name,
            },
        )
        if decision.decision == PolicyDecision.DENY:
            from app.features.mcp.gateway.services.agent_messages import deny_error

            return deny_error(
                request_id,
                reason=decision.reason,
                policy_id=decision.policy_id,
                reason_code=decision.reason_code,
            )
        if decision.decision == PolicyDecision.APPROVAL_REQUIRED or item.approval:
            return await self._approval_call(
                session,
                user,
                agent,
                tool,
                request_id,
                arguments=arguments,
                run_id=run_id,
                audit_no=audit_no,
                decision=decision,
            )
        try:
            raw_response = await self._proxy(session, tool, arguments)
        except Exception as exc:
            # The request record is already committed. Say how the call ended, so an attempt
            # that reached the upstream does not look like one that is still running.
            from app.db.database import error_side_effect
            from app.features.execution.approvals.services.claimed_call import is_uncertain

            outcome = "uncertain" if is_uncertain(exc) else "failed"
            detail = exc.detail if isinstance(exc, HTTPException) and isinstance(exc.detail, str) else type(exc).__name__
            agent_id = agent.id
            org_id = agent.organization_id
            tool_name = tool.name
            async with error_side_effect(session) as target:
                await self._audit(
                    target,
                    event=AuditEvent.TOOL_EXECUTED,
                    actor_type=ActorType.AGENT,
                    actor_id=agent_id,
                    organization_id=org_id,
                    tool=tool_name,
                    result=outcome,
                    payload={**stamp, "reason": detail[:300]},
                )
            raise
        raw_response, result = split_reply(raw_response)
        reply = rpc_result(request_id, result)
        # gatewayRunId is the only caller-supplied run id. Link the audit row when that run belongs to this agent.
        run = await session.get(Run, run_id) if run_id else None
        await self._audit(
            session,
            event=AuditEvent.TOOL_EXECUTED,
            actor_type=ActorType.AGENT,
            actor_id=agent.id,
            organization_id=agent.organization_id,
            run_id=run.id if run is not None and run.organization_id == agent.organization_id else None,
            action_id=None,
            tool=tool.name,
            result="completed",
            payload={
                **stamp,
                "arguments": arguments,
                "raw_response": raw_response,
                "server_result": result,
            },
        )
        return reply

    async def _approval_call(
        self,
        session: AsyncSession,
        user: User,
        agent: Agent,
        tool: Tool,
        request_id: Any,
        *,
        arguments: dict[str, Any],
        run_id: str,
        audit_no: int,
        decision=None,
    ) -> dict[str, Any]:
        """A call that needs approval: answer for the request it belongs to, or open a new one."""
        action = await self._latest_action(session, agent, tool, run_id) if run_id else None
        if action is not None:
            reply = await self._answer_for_request(
                session, agent, tool, request_id, action, arguments=arguments, audit_no=audit_no, decision=decision
            )
            if reply is not None:
                return reply
        return await self._open_request(
            session, user, agent, tool, request_id, action, arguments=arguments, run_id=run_id, audit_no=audit_no, decision=decision
        )

    async def _latest_action(self, session: AsyncSession, agent: Agent, tool: Tool, run_id: str) -> Action | None:
        """The call this agent last made with this tool in a run it owns."""
        owned = await session.get(Run, run_id)
        if owned is None or owned.organization_id != agent.organization_id or owned.agent_id != agent.id:
            return None
        return await session.scalar(
            select(Action).where(Action.run_id == owned.id, Action.tool == tool.name).order_by(Action.created_at.desc())
        )

    async def _answer_for_request(
        self,
        session: AsyncSession,
        agent: Agent,
        tool: Tool,
        request_id: Any,
        action: Action,
        *,
        arguments: dict[str, Any],
        audit_no: int,
        decision=None,
    ) -> dict[str, Any] | None:
        """What the agent is told about the approval this call already has. None: it has none to answer for."""
        from app.features.execution.approvals.services.expiration import expire_if_due

        approval = await session.scalar(select(Approval).where(Approval.action_id == action.id))
        if approval is None:
            return None
        phase = await expire_if_due(session, approval, utcnow())
        if phase:
            return _approval_expired(request_id, approval, phase, tool.name)
        policy_id = getattr(decision, "policy_id", None)
        if approval.state is ApprovalStatus.APPROVED:
            return await self._answer_approved(
                session, agent, tool, request_id, action, approval, arguments=arguments, audit_no=audit_no, policy_id=policy_id
            )
        if approval.is_pending:
            return await self._answer_pending(session, agent, tool, request_id, action, approval, arguments, policy_id)
        if approval.state in _CLOSED_BY_DECISION:
            closed = approval.state.value
            text = (
                _approval_rejected_message(approval.run_id)
                if approval.state is ApprovalStatus.REJECTED
                else f"approval_{closed}. gatewayRunId \"{approval.run_id}\" is closed. Leave gatewayRunId out to start a separate request."
            )
            return _approval_notice(request_id, -32002, text, approval, tool.name, status=closed)
        return None

    async def _answer_approved(
        self,
        session: AsyncSession,
        agent: Agent,
        tool: Tool,
        request_id: Any,
        action: Action,
        approval: Approval,
        *,
        arguments: dict[str, Any],
        audit_no: int,
        policy_id: str | None,
    ) -> dict[str, Any]:
        """Approved: run it once. A call that already started is answered from what was recorded."""
        if not _same_arguments(agent.organization_id, action, approval, arguments):
            from app.features.mcp.gateway.services.agent_messages import mismatch_error

            return mismatch_error(request_id, policy_id=policy_id)
        if approval.execution is ExecutionState.NONE:
            return await self._execute_approved(
                session, agent, tool, request_id, action, approval, arguments=arguments, audit_no=audit_no
            )
        if approval.execution is ExecutionState.EXECUTED:
            cached = open_result(agent.organization_id, action.result)
            if cached is None and action.result is not None:
                # It ran, but what it returned can no longer be opened. Do not answer with an empty success.
                return rpc_error(request_id, -32005, "execution_recorded: this call already ran and its result is no longer available")
            return rpc_result(request_id, cached or {})
        return rpc_error(request_id, -32005, _STARTED_REPLY[approval.execution])

    async def _answer_pending(
        self,
        session: AsyncSession,
        agent: Agent,
        tool: Tool,
        request_id: Any,
        action: Action,
        approval: Approval,
        arguments: dict[str, Any],
        policy_id: str | None,
    ) -> dict[str, Any]:
        """Still waiting for people. Sending different arguments under the same run closes the request."""
        from app.features.execution.approvals.models.transitions import INVALIDATE
        from app.features.execution.approvals.services.lifecycle import approval_lifecycle

        if approval.parameter_digest and not digest_matches(agent.organization_id, approval.parameter_digest, arguments):
            if await approval_lifecycle.move(session, approval, INVALIDATE[ApprovalStatus.PENDING], now=utcnow()):
                action.status = ActionStatus.DENIED.value
            from app.features.mcp.gateway.services.agent_messages import mismatch_error

            return mismatch_error(request_id, policy_id=policy_id)
        return _approval_notice(
            request_id,
            -32001,
            _approval_required_message(tool.name, action.run_id),
            approval,
            tool.name,
            status="pending",
            policy_id=policy_id,
        )

    async def _open_request(
        self,
        session: AsyncSession,
        user: User,
        agent: Agent,
        tool: Tool,
        request_id: Any,
        action: Action | None,
        *,
        arguments: dict[str, Any],
        run_id: str,
        audit_no: int,
        decision=None,
    ) -> dict[str, Any]:
        """Hold the call and ask people to approve it."""
        from app.features.execution.approvals.services.approval_service import approval_service

        action_ident = ""
        stored_arguments: dict[str, Any] = {}
        if action is None and await self._pending_for(session, agent) >= MAX_PENDING_APPROVALS_PER_AGENT:
            # Preserve the cheap, established refusal when the committed queue is already full.
            # This is only a fast path; the locked re-count below is the admission decision.
            return _pending_limit_error(request_id)
        if action is None:
            action_ident = new_id("act")
            from app.features.execution.activity.services.zero_access import protect_mapping
            from app.features.execution.approvals.services.approval_service import parameter_digest as digest_of

            # Payload preparation may commit isolated invalid-key cleanup, so it must finish before
            # the transaction takes the admission lock that protects the count and following insert.
            envelope = await protect_mapping(session, agent.organization_id, action_ident, "action", arguments)
            stored_arguments = {"digest": digest_of(agent.organization_id, arguments)}
            if envelope is None:
                # No payload key: keep the approved arguments sealed with the organization content key,
                # so execution sends the real arguments instead of this record.
                stored_arguments.update(server_sealed(agent.organization_id, arguments))
            else:
                stored_arguments["envelope"] = envelope
                stored_arguments["encryption"] = PAYLOAD_ENCRYPTION

            # Hold one stable row while counting and inserting. Concurrent fresh requests for this
            # agent then observe each earlier committed approval before deciding whether to admit.
            await self._lock_pending_admission(session, agent)
            if await self._pending_for(session, agent) >= MAX_PENDING_APPROVALS_PER_AGENT:
                # Each held call stores a run, an action, an approval and audit rows. An agent that keeps
                # asking cannot bury the review queue; it must wait for people to decide.
                return _pending_limit_error(request_id)

        # Run ids are always generated here. An agent-supplied gatewayRunId only refers to a run it already owns.
        if run_id:
            run = await session.get(Run, run_id)
            if run is None or run.organization_id != agent.organization_id or run.agent_id != agent.id:
                return _unknown_run(request_id)
            run.status = RunStatus.WAITING_APPROVAL.value
        else:
            run = Run(
                id=new_id("run"),
                organization_id=agent.organization_id,
                agent_id=agent.id,
                input=tool.name,
                status=RunStatus.WAITING_APPROVAL.value,
            )
            session.add(run)
            await session.flush()

        if action is None:
            action = Action(
                id=action_ident,
                run_id=run.id,
                tool=tool.name,
                arguments=stored_arguments,
                policy_decision="approval_required",
                policy_id=getattr(decision, "policy_id", None) if decision is not None else None,
                policy_version=getattr(decision, "policy_version", None) if decision is not None else None,
                policy_rule_id=getattr(decision, "matched_rule_id", None) if decision is not None else None,
                policy_reason="gateway_mcp",
                status=ActionStatus.WAITING_APPROVAL.value,
            )
            session.add(action)
            await session.flush()
        approval = Approval(
            id=new_id("approval"),
            run_id=run.id,
            action_id=action.id,
            status=ApprovalStatus.PENDING.value,
        )
        session.add(approval)
        await session.flush()
        if decision is not None:
            await approval_service.configure_request(
                session,
                approval,
                organization_id=agent.organization_id,
                decision=decision,
                arguments=arguments,
                requester_user_id=user.id,
            )
        else:
            from app.features.execution.approvals.services.expiration import arm_pending

            await arm_pending(session, approval, agent.organization_id)
        await self._audit(
            session,
            event=AuditEvent.APPROVAL_REQUESTED,
            actor_type=ActorType.AGENT,
            actor_id=agent.id,
            organization_id=agent.organization_id,
            run_id=run.id,
            action_id=action.id,
            tool=tool.name,
            result="pending",
            payload={
                "audit_no": audit_no,
                "server_name": tool.mcp_server.name if tool.mcp_server is not None else "",
                "approval_id": approval.id,
                "arguments": arguments,
                "policy_fields": policy_fields(getattr(decision, "matched_rule", None)),
                "user_id": user.id,
            },
        )
        return _approval_notice(
            request_id,
            -32001,
            _approval_required_message(tool.name, run.id),
            approval,
            tool.name,
            status="pending",
            policy_id=getattr(decision, "policy_id", None),
        )

    async def _execute_approved(
        self,
        session: AsyncSession,
        agent: Agent,
        tool: Tool,
        request_id: Any,
        action: Action,
        approval: Approval,
        *,
        arguments: dict[str, Any],
        audit_no: int,
    ) -> dict[str, Any]:
        from app.features.execution.approvals.models.transitions import CLAIM, INVALIDATE
        from app.features.execution.approvals.services.approval_service import approval_service
        from app.features.execution.approvals.services.claimed_call import ClaimedCall, Executed, OutcomeUncertain
        from app.features.execution.approvals.services.lifecycle import approval_lifecycle

        run = await session.get(Run, action.run_id)
        fresh = await policy_engine.evaluate_named(
            session,
            organization_id=agent.organization_id,
            agent=agent,
            tool_name=tool.name,
            arguments=arguments,
        )
        if fresh.decision == PolicyDecision.DENY:
            # Close the approval before anything is claimed, so it cannot stay claimed forever.
            if await approval_lifecycle.move(session, approval, INVALIDATE[ApprovalStatus.APPROVED]):
                action.status = ActionStatus.DENIED.value
                if run is not None:
                    run.status = RunStatus.FAILED.value
                    run.updated_at = utcnow()
                await self._audit(
                    session,
                    event=AuditEvent.APPROVAL_INVALIDATED,
                    actor_type=ActorType.SYSTEM,
                    actor_id="gateway",
                    organization_id=agent.organization_id,
                    run_id=action.run_id,
                    action_id=action.id,
                    tool=tool.name,
                    result="invalidated",
                    payload={"approval_id": approval.id, "reason": "policy denies on resubmit"},
                )
            from app.features.mcp.gateway.services.agent_messages import deny_error

            return deny_error(
                request_id,
                reason=fresh.reason,
                policy_id=fresh.policy_id,
                reason_code=fresh.reason_code,
            )
        try:
            # The same check a vote makes: the policy and approval policy people approved under
            # must still be the ones in force, so a rule tightened since then is not skipped.
            await approval_service._revalidate_versions(session, approval, action, fresh)
        except HTTPException:
            return _approval_notice(
                request_id,
                -32002,
                f'approval_invalidated. gatewayRunId "{approval.run_id}" is closed because the policy changed. '
                "Leave gatewayRunId out to start a separate request.",
                approval,
                tool.name,
                status=ApprovalStatus.INVALIDATED.value,
            )
        if not await approval_lifecycle.move(session, approval, CLAIM, now=utcnow()):
            if approval.is_expired:
                return _approval_expired(request_id, approval, approval.expired_phase or "resubmit", tool.name)
            return rpc_error(request_id, -32005, "execution_in_progress")
        # The claim must survive anything that fails after the upstream call.
        await session.commit()

        async def audit(executed: Executed) -> None:
            await self._audit(
                session,
                event=AuditEvent.TOOL_EXECUTED,
                actor_type=ActorType.AGENT,
                actor_id=agent.id,
                organization_id=agent.organization_id,
                run_id=action.run_id,
                action_id=action.id,
                tool=tool.name,
                result="completed",
                payload={
                    "audit_no": audit_no,
                    "server_name": tool.mcp_server.name if tool.mcp_server is not None else "",
                    "arguments": arguments,
                    "approval_id": approval.id,
                    "raw_response": executed.raw,
                    "server_result": executed.result,
                },
            )

        call = ClaimedCall(session, approval, action, run, organization_id=agent.organization_id)
        try:
            executed = await call.run(lambda: self._proxy(session, tool, arguments, claimed=True), audit)
        except OutcomeUncertain:
            return rpc_error(request_id, -32005, "execution_uncertain")
        return rpc_result(request_id, executed.result)

    async def _proxy(
        self,
        session: AsyncSession,
        tool: Tool,
        arguments: dict[str, Any],
        *,
        claimed: bool = False,
    ) -> dict[str, Any]:
        """Send the call upstream. `claimed`: for an approval's claimed call, a failure before
        anything is sent raises NotSent, so the approval is kept for a later attempt."""
        from app.features.execution.approvals.services.claimed_call import NotSent
        from app.features.mcp.oauth.services.mcp_oauth import mcp_oauth
        from app.features.mcp.servers.services.mcp_hosts import organization_hosts
        from app.features.mcp.servers.services.mcp_remote import McpNotSent, McpUnauthorized

        server = tool.mcp_server
        endpoint = (server.endpoint if server is not None else "") or tool.mcp_endpoint
        connection_generation = server.connection_generation if server is not None else None
        try:
            secret = await mcp_oauth.authorization_for(
                session, server, expected_generation=connection_generation
            )
        except Exception as exc:
            # The key service is down, or the connection needs signing in again.
            if claimed:
                raise NotSent() from exc
            raise
        upstream = tool.upstream_name or tool.name
        # Read on every call, so removing a host stops calls to it at once.
        approved = await organization_hosts(session, tool.organization_id)
        # End the transaction before waiting on the upstream, which can take a minute. It holds a
        # pooled connection and this organization's audit counter row, so a slow tool would stall
        # the organization's other calls and a few of them would use up the pool for everyone.
        # What is committed here is the record that the call was requested and a refreshed token.
        await session.commit()
        try:
            return await call_remote_tool(
                endpoint,
                upstream,
                arguments,
                secret,
                organization_id=tool.organization_id,
                server_id=server.id if server is not None else "",
                extra_hosts=approved,
            )
        except McpNotSent as exc:
            if claimed:
                raise NotSent() from exc
            raise
        except McpUnauthorized:
            secret = await mcp_oauth.refresh_after_reject(
                session, server, secret, expected_generation=connection_generation
            )
            if not secret:
                raise HTTPException(status.HTTP_502_BAD_GATEWAY, "MCP server returned HTTP 401") from None
            await session.commit()
            try:
                return await call_remote_tool(
                    endpoint,
                    upstream,
                    arguments,
                    secret,
                    organization_id=tool.organization_id,
                    server_id=server.id if server is not None else "",
                    extra_hosts=approved,
                )
            except McpNotSent as exc:
                if claimed:
                    raise NotSent() from exc
                raise
            except McpUnauthorized as exc:
                raise HTTPException(status.HTTP_502_BAD_GATEWAY, "MCP server returned HTTP 401") from exc


gateway_mcp = GatewayMcp()
