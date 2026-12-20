from __future__ import annotations

import hashlib
import re
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.ids import new_id, utcnow
from app.features.execution.activity.models.payload_keys import (
    MemberKeyBackup,
    MemberKeyEnvelope,
    MemberPayloadKey,
    OrgKeyBackup,
    OrgPayloadKey,
)
from app.features.execution.activity.services.payload_rewrap import (
    EVENT_ROTATION_ACTIVATED,
    EVENT_ROTATION_REWRAPPED,
    EVENT_ROTATION_STARTED,
    EVENT_WRAPS_GRANTED,
    SCAN_DEFAULT_LIMIT as SCAN_DEFAULT_LIMIT,
    SCAN_MAX_LIMIT as SCAN_MAX_LIMIT,
    activate_rotation as activate_rotation,
    assist_requests as assist_requests,
    grant_recipient_wraps as grant_recipient_wraps,
    pending_wraps as pending_wraps,
    rewrap_batch as rewrap_batch,
    start_rotation as start_rotation,
    wraps_missing_for as wraps_missing_for,
)
from app.features.execution.activity.services.zero_access import (
    CLIENT_BACKUP_KDF,
    CLIENT_BACKUP_VERSION,
    MEMBER_KEY_APPROVED,
    MEMBER_KEY_PENDING,
    MEMBER_KEY_REJECTED,
    RECOVERY_FORMAT_VERSION,
    RECOVERY_ITERATIONS,
    RECOVERY_KDF,
    RECOVERY_KDF_V2,
    RECOVERY_MAX_ITERATIONS,
    WRAP_ALG,
    active_org_key,
    load_public_key,
)
from app.features.organization.org.services.access import allows
from app.models import AuditLog, Employee, User

KEY_AUDIT_SOURCE = "payload_keys"
EVENT_ORG_KEY_CREATED = "payload_org_key_created"
EVENT_MEMBER_KEY_REGISTERED = "payload_member_key_registered"
EVENT_MEMBER_KEY_APPROVED = "payload_member_key_approved"
EVENT_MEMBER_KEY_REJECTED = "payload_member_key_rejected"
EVENT_MEMBER_REVOKED = "payload_member_revoked"
EVENT_ENVELOPE_GRANTED = "payload_envelope_granted"
EVENT_OWNER_TRANSFERRED = "payload_owner_transferred"
EVENT_MEMBER_BACKUP_REPLACED = "payload_member_backup_replaced"
KEY_AUDIT_EVENTS = (
    EVENT_ORG_KEY_CREATED,
    EVENT_MEMBER_KEY_REGISTERED,
    EVENT_MEMBER_KEY_APPROVED,
    EVENT_MEMBER_KEY_REJECTED,
    EVENT_MEMBER_REVOKED,
    EVENT_WRAPS_GRANTED,
    EVENT_ENVELOPE_GRANTED,
    EVENT_ROTATION_REWRAPPED,
    EVENT_ROTATION_STARTED,
    EVENT_ROTATION_ACTIVATED,
    EVENT_OWNER_TRANSFERRED,
    EVENT_MEMBER_BACKUP_REPLACED,
)

_CLIENT_SCHEME = re.compile(r"^[A-Za-z0-9._-]{1,40}$")
_CLIENT_BLOB_MAX = 16384


def _encapsulation_key(value: str, label: str) -> str:
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"{label} is not hex") from exc
    try:
        load_public_key(raw)
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"{label} must be an ML-KEM-1024 public key") from exc
    return raw.hex()


def key_fingerprint(public_key_hex: str) -> str:
    """Short SHA-256 of the key so an admin can compare it with the member out of band."""
    try:
        raw = bytes.fromhex(public_key_hex)
    except ValueError:
        raw = public_key_hex.encode()
    return hashlib.sha256(raw).hexdigest()[:32]


async def _member(session: AsyncSession, user_id: str, organization_id: str) -> Employee:
    employee = await session.scalar(
        select(Employee).where(Employee.user_id == user_id, Employee.organization_id == organization_id, Employee.status == "active")
    )
    if employee is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Not an organization member")
    return employee


def _is_key_admin(employee: Employee) -> bool:
    return allows(employee.permissions, "team", "write")


async def _other_key_admin(session: AsyncSession, organization_id: str, user_id: str) -> bool:
    """Whether another team.write admin holds an approved key and so can approve this one."""
    rows = (
        await session.execute(
            select(Employee, MemberPayloadKey)
            .join(
                MemberPayloadKey,
                (MemberPayloadKey.user_id == Employee.user_id)
                & (MemberPayloadKey.organization_id == Employee.organization_id),
            )
            .where(
                Employee.organization_id == organization_id,
                Employee.user_id != user_id,
                Employee.status == "active",
                MemberPayloadKey.status == "active",
                MemberPayloadKey.approval == MEMBER_KEY_APPROVED,
            )
        )
    ).all()
    return any(_is_key_admin(employee) for employee, _key in rows)


async def _audit(
    session: AsyncSession,
    *,
    event: str,
    actor_id: str,
    organization_id: str,
    result: str = "",
    payload: dict[str, Any] | None = None,
) -> None:
    from app.core.enums import ActorType
    from app.features.execution.activity.services.audit_service import audit_service

    await audit_service.log(
        session,
        event=event,
        actor_type=ActorType.USER,
        actor_id=actor_id,
        organization_id=organization_id,
        result=result or None,
        payload={"source": KEY_AUDIT_SOURCE, **(payload or {})},
    )


active_key = active_org_key


async def create_org_key(
    session: AsyncSession,
    *,
    organization_id: str,
    owner_user_id: str,
    public_key: str,
    backup: dict,
) -> OrgPayloadKey:
    await _member(session, owner_user_id, organization_id)
    if await active_key(session, organization_id) is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Organization payload key already exists")
    version = 1
    # Validate everything first. The session commits on HTTPException, so a refused backup must not
    # leave an active key behind with no way to recover it.
    public_hex = _encapsulation_key(public_key, "public_key")
    backup_row = _backup(organization_id, version, backup)
    row = OrgPayloadKey(
        id=new_id("opk"),
        organization_id=organization_id,
        version=version,
        public_key=public_hex,
        algorithm=WRAP_ALG,
        status="active",
        owner_user_id=owner_user_id,
        created_at=utcnow(),
        activated_at=utcnow(),
    )
    session.add(row)
    session.add(backup_row)
    await session.flush()
    await _audit(
        session,
        event=EVENT_ORG_KEY_CREATED,
        actor_id=owner_user_id,
        organization_id=organization_id,
        payload={"org_key_version": version, "fingerprint": key_fingerprint(row.public_key)},
    )
    return row


def _backup(organization_id: str, version: int, backup: dict) -> OrgKeyBackup:
    format_version = int(backup.get("v") or 0)
    kdf = backup.get("kdf")
    iterations = int(backup.get("iterations") or 0)
    if format_version != RECOVERY_FORMAT_VERSION or kdf != RECOVERY_KDF_V2:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Unsupported recovery backup")
    if not RECOVERY_ITERATIONS <= iterations <= RECOVERY_MAX_ITERATIONS:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Unsupported recovery backup")
    for field in ("salt", "nonce", "ciphertext"):
        if not isinstance(backup.get(field), str) or not backup[field]:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Recovery backup is incomplete")
    return OrgKeyBackup(
        id=new_id("okb"),
        organization_id=organization_id,
        key_version=version,
        format_version=format_version,
        kdf=str(kdf),
        iterations=iterations,
        salt=backup["salt"],
        nonce=backup["nonce"],
        ciphertext=backup["ciphertext"],
        created_at=utcnow(),
    )


def recovery_backup_view(row: OrgKeyBackup) -> dict:
    body: dict[str, Any] = {
        "v": row.format_version,
        "kdf": row.kdf,
        "salt": row.salt,
        "nonce": row.nonce,
        "ciphertext": row.ciphertext,
        "org_key_version": row.key_version,
        "legacy": row.kdf == RECOVERY_KDF,
    }
    if row.iterations:
        body["iterations"] = row.iterations
    return body


async def own_member_key(session: AsyncSession, *, organization_id: str, user_id: str) -> MemberPayloadKey | None:
    return await session.scalar(
        select(MemberPayloadKey).where(
            MemberPayloadKey.organization_id == organization_id,
            MemberPayloadKey.user_id == user_id,
            MemberPayloadKey.status == "active",
        )
    )


async def register_member_key(
    session: AsyncSession,
    *,
    organization_id: str,
    user_id: str,
    public_key: str,
    backup: dict | None = None,
    needs_assist: bool = False,
) -> MemberPayloadKey:
    employee = await _member(session, user_id, organization_id)
    public_hex = _encapsulation_key(public_key, "public_key")
    key_id = new_id("mpk")
    # Validate the backup before touching the current key: the session commits on HTTPException,
    # so a refused registration must not leave the member without their working key.
    backup_row = _member_backup(organization_id, user_id, key_id, backup) if backup is not None else None
    current = await own_member_key(session, organization_id=organization_id, user_id=user_id)
    replaced = current is not None
    replaced_id = current.id if current is not None else ""
    if current is not None:
        current.status = "replaced"
        current.assist_requested = False
    # A key only receives DEK wraps once a team.write admin approves it. An admin's first key is
    # approved on registration, which also covers the owner bootstrapping the first key. A key that
    # replaces one needs a second admin when there is one: whoever holds a stolen session must not
    # be able to swap in their own key and have colleagues re-wrap every record to it.
    auto = _is_key_admin(employee) and not (
        replaced and await _other_key_admin(session, organization_id, user_id)
    )
    row = MemberPayloadKey(
        id=key_id,
        organization_id=organization_id,
        user_id=user_id,
        public_key=public_hex,
        status="active",
        approval=MEMBER_KEY_APPROVED if auto else MEMBER_KEY_PENDING,
        approved_by=user_id if auto else "",
        approved_at=utcnow() if auto else None,
        assist_requested=bool(needs_assist and replaced),
        created_at=utcnow(),
    )
    session.add(row)
    if backup_row is not None:
        session.add(backup_row)
    await session.flush()
    await _audit(
        session,
        event=EVENT_MEMBER_KEY_REGISTERED,
        actor_id=user_id,
        organization_id=organization_id,
        result=row.approval,
        payload={
            "member_key_id": row.id,
            "user_id": user_id,
            "fingerprint": key_fingerprint(public_hex),
            "approval": row.approval,
            "auto_approved": auto,
            "replaced_member_key_id": replaced_id,
            "backup_format": _backup_format(backup),
        },
    )
    return row


def _backup_format(backup: dict | None) -> str:
    if backup is None:
        return ""
    if int(backup.get("v") or 0) == CLIENT_BACKUP_VERSION and backup.get("kdf") == CLIENT_BACKUP_KDF:
        return "client-secret"
    return "legacy-password"


def _member_backup(organization_id: str, user_id: str, member_key_id: str, backup: dict) -> MemberKeyBackup:
    version = int(backup.get("v") or 0)
    if version == CLIENT_BACKUP_VERSION and backup.get("kdf") == CLIENT_BACKUP_KDF:
        # The client wrapped the private key under a secret the server never sees (not the
        # login password). The server stores the blob as-is and derives nothing from it.
        scheme = str(backup.get("scheme") or "")
        blob = backup.get("blob")
        if not _CLIENT_SCHEME.match(scheme):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Client backup scheme is invalid")
        if not isinstance(blob, str) or not blob or len(blob) > _CLIENT_BLOB_MAX:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Client backup is incomplete")
        return MemberKeyBackup(
            id=new_id("mkb"),
            organization_id=organization_id,
            user_id=user_id,
            member_key_id=member_key_id,
            format_version=CLIENT_BACKUP_VERSION,
            kdf=f"{CLIENT_BACKUP_KDF}:{scheme}",
            iterations=0,
            salt="",
            nonce="",
            ciphertext=blob,
            created_at=utcnow(),
        )
    raise HTTPException(status.HTTP_400_BAD_REQUEST, "Unsupported password backup")


def member_backup_view(key: MemberPayloadKey, backup: MemberKeyBackup) -> dict:
    body: dict[str, Any] = {
        "member_key_id": key.id,
        "public_key": key.public_key,
        "approval": key.approval,
        "v": backup.format_version,
    }
    if backup.kdf.startswith(f"{CLIENT_BACKUP_KDF}:"):
        body.update(
            {
                "kdf": CLIENT_BACKUP_KDF,
                "scheme": backup.kdf.split(":", 1)[1],
                "blob": backup.ciphertext,
                "legacy": False,
            }
        )
        return body
    body.update(
        {
            "kdf": backup.kdf,
            "iterations": backup.iterations,
            "salt": backup.salt,
            "nonce": backup.nonce,
            "ciphertext": backup.ciphertext,
            "legacy": True,
        }
    )
    return body


async def prepare_member_backup(
    session: AsyncSession, *, organization_id: str, user_id: str, backup: dict | None
) -> MemberKeyBackup | None:
    """Check a replacement backup for the member's current key. Changes nothing.

    Returns None when there is nothing to store: no backup was sent, or the member has no key.
    Call this before the password or email is changed, because a refused request is still
    committed and a late failure must not leave the new password in place with the old backup.
    """
    if backup is None:
        return None
    if _backup_format(backup) != "client-secret":
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Unsupported password backup")
    key = await own_member_key(session, organization_id=organization_id, user_id=user_id)
    if key is None:
        return None
    return _member_backup(organization_id, user_id, key.id, backup)


async def store_member_backup(session: AsyncSession, row: MemberKeyBackup | None) -> None:
    """Replace the stored backup of a member's key with one prepared above."""
    if row is None:
        return
    await session.execute(
        delete(MemberKeyBackup).where(
            MemberKeyBackup.member_key_id == row.member_key_id,
            MemberKeyBackup.user_id == row.user_id,
        )
    )
    session.add(row)
    await session.flush()
    await _audit(
        session,
        event=EVENT_MEMBER_BACKUP_REPLACED,
        actor_id=row.user_id,
        organization_id=row.organization_id,
        payload={"member_key_id": row.member_key_id, "user_id": row.user_id},
    )


async def own_password_backup(session: AsyncSession, *, organization_id: str, user_id: str) -> tuple[MemberPayloadKey, MemberKeyBackup] | None:
    key = await own_member_key(session, organization_id=organization_id, user_id=user_id)
    if key is None:
        return None
    backup = await session.scalar(
        select(MemberKeyBackup)
        .where(MemberKeyBackup.member_key_id == key.id, MemberKeyBackup.user_id == user_id)
        .order_by(MemberKeyBackup.created_at.desc())
    )
    if backup is None:
        return None
    return key, backup


async def _admin(session: AsyncSession, actor_user_id: str, organization_id: str) -> Employee:
    actor = await _member(session, actor_user_id, organization_id)
    if not _is_key_admin(actor):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Missing team.write access")
    return actor


async def pending_member_keys(session: AsyncSession, *, organization_id: str, actor_user_id: str) -> list[dict]:
    await _admin(session, actor_user_id, organization_id)
    rows = list(
        await session.scalars(
            select(MemberPayloadKey)
            .where(
                MemberPayloadKey.organization_id == organization_id,
                MemberPayloadKey.status == "active",
                MemberPayloadKey.approval == MEMBER_KEY_PENDING,
            )
            .order_by(MemberPayloadKey.created_at)
            .limit(SCAN_MAX_LIMIT)
        )
    )
    found = []
    for row in rows:
        person = await session.get(User, row.user_id)
        found.append(
            {
                "member_key_id": row.id,
                "user_id": row.user_id,
                "name": person.name if person is not None else row.user_id,
                "email": person.email if person is not None else "",
                "fingerprint": key_fingerprint(row.public_key),
                "public_key": row.public_key,
                "created_at": row.created_at.isoformat() if row.created_at else None,
                "approval": row.approval,
            }
        )
    return found


async def decide_member_key(
    session: AsyncSession,
    *,
    organization_id: str,
    actor_user_id: str,
    member_key_id: str,
    approve: bool,
    via: str = "approval",
) -> MemberPayloadKey:
    await _admin(session, actor_user_id, organization_id)
    row = await session.get(MemberPayloadKey, member_key_id)
    if row is None or row.organization_id != organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Member key not found")
    if row.status != "active":
        raise HTTPException(status.HTTP_409_CONFLICT, "Member key is not active")
    await _member(session, row.user_id, organization_id)
    wanted = MEMBER_KEY_APPROVED if approve else MEMBER_KEY_REJECTED
    if row.approval == wanted:
        return row
    if approve and row.approval == MEMBER_KEY_REJECTED and via != "envelope":
        raise HTTPException(status.HTTP_409_CONFLICT, "A rejected key must be registered again")
    if approve and row.user_id == actor_user_id and await _other_key_admin(session, organization_id, actor_user_id):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Another admin must approve your key")
    row.approval = wanted
    row.approved_by = actor_user_id
    row.approved_at = utcnow()
    if not approve:
        row.assist_requested = False
    await session.flush()
    await _audit(
        session,
        event=EVENT_MEMBER_KEY_APPROVED if approve else EVENT_MEMBER_KEY_REJECTED,
        actor_id=actor_user_id,
        organization_id=organization_id,
        result=wanted,
        payload={
            "member_key_id": row.id,
            "user_id": row.user_id,
            "fingerprint": key_fingerprint(row.public_key),
            "via": via,
        },
    )
    return row


async def add_envelope(
    session: AsyncSession,
    *,
    organization_id: str,
    actor_user_id: str,
    user_id: str,
    member_key_id: str,
    org_key_version: int,
    wrapped_private_key: str,
) -> MemberKeyEnvelope:
    actor = await _member(session, actor_user_id, organization_id)
    key = await active_key(session, organization_id)
    if key is None or actor.user_id != key.owner_user_id and not _is_key_admin(actor):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only an organization admin can grant payload access")
    recipient = await _member(session, user_id, organization_id)
    member_key = await session.get(MemberPayloadKey, member_key_id)
    if member_key is None or member_key.organization_id != organization_id or member_key.user_id != recipient.user_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Member key not found")
    if member_key.status != "active":
        raise HTTPException(status.HTTP_409_CONFLICT, "Member key is not active")
    if member_key.approval != MEMBER_KEY_APPROVED:
        # Handing a member the organization private key is a stronger grant than DEK wraps,
        # so an admin doing it approves the key as well, and that is recorded.
        await decide_member_key(
            session,
            organization_id=organization_id,
            actor_user_id=actor_user_id,
            member_key_id=member_key.id,
            approve=True,
            via="envelope",
        )
    row = MemberKeyEnvelope(
        id=new_id("mke"),
        organization_id=organization_id,
        user_id=recipient.user_id,
        member_key_id=member_key.id,
        org_key_version=org_key_version,
        wrapped_private_key=wrapped_private_key,
        created_at=utcnow(),
    )
    session.add(row)
    await session.flush()
    await _audit(
        session,
        event=EVENT_ENVELOPE_GRANTED,
        actor_id=actor_user_id,
        organization_id=organization_id,
        payload={"member_key_id": member_key.id, "user_id": recipient.user_id, "org_key_version": org_key_version},
    )
    return row


async def own_envelope(session: AsyncSession, *, organization_id: str, user_id: str) -> MemberKeyEnvelope | None:
    return await session.scalar(
        select(MemberKeyEnvelope)
        .where(
            MemberKeyEnvelope.organization_id == organization_id,
            MemberKeyEnvelope.user_id == user_id,
            MemberKeyEnvelope.revoked_at.is_(None),
        )
        .order_by(MemberKeyEnvelope.created_at.desc())
    )


async def revoke_member(session: AsyncSession, *, organization_id: str, actor_user_id: str, user_id: str) -> dict:
    actor = await _member(session, actor_user_id, organization_id)
    key = await active_key(session, organization_id)
    if key is None or not _is_key_admin(actor):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only an organization admin can revoke payload access")
    rows = list(
        await session.scalars(
            select(MemberKeyEnvelope).where(
                MemberKeyEnvelope.organization_id == organization_id,
                MemberKeyEnvelope.user_id == user_id,
                MemberKeyEnvelope.revoked_at.is_(None),
            )
        )
    )
    moment = utcnow()
    for row in rows:
        row.revoked_at = moment
    member_keys = list(
        await session.scalars(
            select(MemberPayloadKey).where(
                MemberPayloadKey.organization_id == organization_id,
                MemberPayloadKey.user_id == user_id,
                MemberPayloadKey.status == "active",
            )
        )
    )
    for item in member_keys:
        item.status = "revoked"
    await session.flush()
    await _audit(
        session,
        event=EVENT_MEMBER_REVOKED,
        actor_id=actor_user_id,
        organization_id=organization_id,
        payload={"user_id": user_id, "envelopes": len(rows), "member_keys": [item.id for item in member_keys]},
    )
    return {"revoked": len(rows), "historical_key_retained": True}


async def transfer_owner(session: AsyncSession, *, organization_id: str, actor_user_id: str, user_id: str) -> OrgPayloadKey:
    """Hand the organization key to another member who already holds an envelope for it.

    The owner does this. When the owner is no longer an active member, an admin who holds an
    envelope may take ownership themselves: otherwise nobody could ever rotate the key again.
    """
    actor = await _member(session, actor_user_id, organization_id)
    key = await active_key(session, organization_id)
    if key is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only the payload owner can transfer ownership")
    previous = key.owner_user_id
    if previous != actor.user_id:
        owner_active = await session.scalar(
            select(Employee.id).where(
                Employee.user_id == previous,
                Employee.organization_id == organization_id,
                Employee.status == "active",
            )
        )
        if owner_active is not None or user_id != actor.user_id or not _is_key_admin(actor):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Only the payload owner can transfer ownership")
    envelope = await own_envelope(session, organization_id=organization_id, user_id=user_id)
    if envelope is None or envelope.org_key_version != key.version:
        raise HTTPException(status.HTTP_409_CONFLICT, "The new owner has no envelope for the active key")
    await _member(session, user_id, organization_id)
    key.owner_user_id = user_id
    await session.flush()
    await _audit(
        session,
        event=EVENT_OWNER_TRANSFERRED,
        actor_id=actor_user_id,
        organization_id=organization_id,
        payload={"from_user_id": previous, "to_user_id": user_id, "version": key.version},
    )
    return key


async def key_audit(
    session: AsyncSession,
    *,
    organization_id: str,
    actor_user_id: str,
    limit: int,
    offset: int,
) -> list[AuditLog]:
    await _admin(session, actor_user_id, organization_id)
    return list(
        await session.scalars(
            select(AuditLog)
            .where(AuditLog.organization_id == organization_id, AuditLog.event.in_(KEY_AUDIT_EVENTS))
            .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
            .offset(offset)
            .limit(limit)
        )
    )
