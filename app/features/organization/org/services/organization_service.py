from __future__ import annotations

from app.features.organization.org.models.organization import Organization
from app.features.organization.org.services.accounts import account_kind
from app.schemas import OrganizationRead, OrgUserRead


def serialize_organization(org: Organization) -> OrganizationRead:
    return OrganizationRead(
        id=org.id,
        name=org.name,
        kind=account_kind(org.kind),
        photo=org.photo or None,
    )


def serialize_org_user(employee) -> OrgUserRead:
    member = employee.user
    return OrgUserRead(
        id=employee.id,
        user_id=employee.user_id,
        email=member.email if member is not None else "",
        name=member.name if member is not None else "",
        title=employee.title,
        role=employee.role,
        status=employee.status,
    )
