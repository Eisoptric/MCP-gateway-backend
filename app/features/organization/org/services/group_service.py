from __future__ import annotations

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.enums import ActorType, AuditEvent
from app.core.ids import new_id, utcnow
from app.features.execution.activity.services.audit_service import audit_service
from app.features.execution.approvals.models.approval import ApprovalPolicy, ApprovalRequirement
from app.features.organization.org.models.group import Group, GroupMember
from app.models import Employee


class GroupService:
    async def list_groups(self, session: AsyncSession, organization_id: str) -> list[Group]:
        result = await session.execute(
            select(Group)
            .options(selectinload(Group.members))
            .where(Group.organization_id == organization_id)
            .order_by(Group.created_at.desc())
        )
        return list(result.scalars().all())

    async def get_group(self, session: AsyncSession, organization_id: str, group_id: str) -> Group:
        result = await session.execute(
            select(Group).options(selectinload(Group.members)).where(Group.id == group_id)
        )
        group = result.scalar_one_or_none()
        if group is None or group.organization_id != organization_id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Group not found")
        return group

    async def create_group(
        self,
        session: AsyncSession,
        organization_id: str,
        *,
        actor_id: str,
        name: str,
        description: str = "",
    ) -> Group:
        cleaned = name.strip()
        if not cleaned:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Group name is required")
        group = Group(
            id=new_id("grp"),
            organization_id=organization_id,
            name=cleaned,
            description=description.strip(),
            status="active",
        )
        session.add(group)
        await session.flush()
        await audit_service.log(
            session,
            event=AuditEvent.GROUP_UPDATED,
            actor_type=ActorType.USER,
            actor_id=actor_id,
            organization_id=organization_id,
            result="created",
            payload={"group_id": group.id, "name": group.name},
        )
        return group

    async def update_group(
        self,
        session: AsyncSession,
        organization_id: str,
        group_id: str,
        *,
        actor_id: str,
        name: str | None = None,
        description: str | None = None,
        status_name: str | None = None,
    ) -> Group:
        group = await self.get_group(session, organization_id, group_id)
        if name is not None:
            cleaned = name.strip()
            if not cleaned:
                raise HTTPException(status.HTTP_400_BAD_REQUEST, "Group name is required")
            group.name = cleaned
        if description is not None:
            group.description = description.strip()
        if status_name is not None:
            cleaned_status = status_name.strip().lower()
            if cleaned_status not in {"active", "disabled"}:
                raise HTTPException(status.HTTP_400_BAD_REQUEST, "Status must be active or disabled")
            group.status = cleaned_status
        group.updated_at = utcnow()
        await session.flush()
        await audit_service.log(
            session,
            event=AuditEvent.GROUP_UPDATED,
            actor_type=ActorType.USER,
            actor_id=actor_id,
            organization_id=organization_id,
            result="updated",
            payload={"group_id": group.id, "status": group.status},
        )
        return group

    async def add_member(
        self,
        session: AsyncSession,
        organization_id: str,
        group_id: str,
        employee_id: str,
        *,
        actor_id: str,
    ) -> Group:
        group = await self.get_group(session, organization_id, group_id)
        employee = await session.get(Employee, employee_id)
        if employee is None or employee.organization_id != organization_id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Member not found")
        if employee.status != "active":
            raise HTTPException(status.HTTP_409_CONFLICT, "Member is not active")
        existing = await session.scalar(
            select(GroupMember).where(
                GroupMember.group_id == group.id,
                GroupMember.employee_id == employee.id,
            )
        )
        if existing is None:
            session.add(GroupMember(id=new_id("gmem"), group_id=group.id, employee_id=employee.id))
            await session.flush()
            await audit_service.log(
                session,
                event=AuditEvent.GROUP_UPDATED,
                actor_type=ActorType.USER,
                actor_id=actor_id,
                organization_id=organization_id,
                result="member_added",
                payload={"group_id": group.id, "employee_id": employee.id},
            )
        return await self.get_group(session, organization_id, group.id)

    async def remove_member(
        self,
        session: AsyncSession,
        organization_id: str,
        group_id: str,
        employee_id: str,
        *,
        actor_id: str,
    ) -> Group | None:
        group = await self.get_group(session, organization_id, group_id)
        member = await session.scalar(
            select(GroupMember).where(
                GroupMember.group_id == group.id,
                GroupMember.employee_id == employee_id,
            )
        )
        if member is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Member is not in this group")
        await session.delete(member)
        await session.flush()
        await audit_service.log(
            session,
            event=AuditEvent.GROUP_UPDATED,
            actor_type=ActorType.USER,
            actor_id=actor_id,
            organization_id=organization_id,
            result="member_removed",
            payload={"group_id": group.id, "employee_id": employee_id},
        )
        remaining = await session.scalar(
            select(func.count()).select_from(GroupMember).where(GroupMember.group_id == group.id)
        )
        if int(remaining or 0) == 0 and not await self._sole_group_of(session, organization_id, group.id):
            await self.delete_group(session, organization_id, group.id, actor_id=actor_id)
            return None
        # An empty group that an approval policy depends on stays. Requests under that policy
        # then wait for a member instead of being approved by anyone.
        return await self.get_group(session, organization_id, group.id)

    async def _sole_group_of(self, session: AsyncSession, organization_id: str, group_id: str) -> list[str]:
        """Names of active approval policies whose only group is this one."""
        policies = list(
            (
                await session.scalars(
                    select(ApprovalPolicy).where(
                        ApprovalPolicy.organization_id == organization_id,
                        ApprovalPolicy.status == "active",
                    )
                )
            ).all()
        )
        if not policies:
            return []
        policy_ids = [policy.id for policy in policies]
        req_rows = (
            await session.execute(
                select(ApprovalRequirement.approval_policy_id, ApprovalRequirement.group_id).where(
                    ApprovalRequirement.approval_policy_id.in_(policy_ids)
                )
            )
        ).all()
        reqs_by_policy: dict[str, set[str]] = {}
        for pid, gid in req_rows:
            reqs_by_policy.setdefault(pid, set()).add(gid)
        names: list[str] = []
        for policy in policies:
            groups = set(reqs_by_policy.get(policy.id, ())) | ({policy.group_id} if policy.group_id else set())
            if groups == {group_id}:
                names.append(policy.name)
        return names

    async def delete_group(
        self,
        session: AsyncSession,
        organization_id: str,
        group_id: str,
        *,
        actor_id: str,
    ) -> None:
        group = await self.get_group(session, organization_id, group_id)
        blocking = await self._sole_group_of(session, organization_id, group.id)
        if blocking:
            # Removing its last group would leave "one approval from anyone". Make that an explicit edit.
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                f"Approval policy \"{blocking[0]}\" requires this group. Change or disable that policy first.",
            )
        requirements = list(
            (
                await session.scalars(
                    select(ApprovalRequirement).where(ApprovalRequirement.group_id == group.id)
                )
            ).all()
        )
        policy_ids = {item.approval_policy_id for item in requirements}
        for item in requirements:
            await session.delete(item)
        linked = list(
            (
                await session.scalars(
                    select(ApprovalPolicy).where(
                        ApprovalPolicy.organization_id == organization_id,
                        ApprovalPolicy.group_id == group.id,
                    )
                )
            ).all()
        )
        for policy in linked:
            policy.group_id = None
            policy_ids.add(policy.id)
        await session.flush()
        if policy_ids:
            affected_policies = list(
                (await session.scalars(select(ApprovalPolicy).where(ApprovalPolicy.id.in_(policy_ids)))).all()
            )
            remaining_rows = list(
                (
                    await session.scalars(
                        select(ApprovalRequirement).where(ApprovalRequirement.approval_policy_id.in_(policy_ids))
                    )
                ).all()
            )
            totals: dict[str, int] = {}
            for item in remaining_rows:
                totals[item.approval_policy_id] = totals.get(item.approval_policy_id, 0) + int(item.required_count)
            now = utcnow()
            for policy in affected_policies:
                total = totals.get(policy.id, 0)
                policy.required_count = total if total > 0 else 1
                policy.version = (policy.version or 1) + 1
                policy.updated_at = now
        session.expire(group, ["members"])
        await session.refresh(group, attribute_names=["members"])
        await session.delete(group)
        await session.flush()
        await audit_service.log(
            session,
            event=AuditEvent.GROUP_UPDATED,
            actor_type=ActorType.USER,
            actor_id=actor_id,
            organization_id=organization_id,
            result="deleted",
            payload={"group_id": group_id, "name": group.name},
        )


group_service = GroupService()
