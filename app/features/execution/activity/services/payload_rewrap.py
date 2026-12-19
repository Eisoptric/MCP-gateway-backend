from __future__ import annotations

import hmac
from typing import Any, Callable

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.ids import new_id, utcnow
from app.features.execution.activity.models.payload_keys import (
    MemberPayloadKey,
    OrgPayloadKey,
    PayloadRotation,
)
from app.features.execution.activity.services.zero_access import (
    MEMBER_KEY_APPROVED,
    WRAP_ALG,
    active_org_key,
    has_key_check,
    verify_dek_proof,
)
from app.models import Action, AuditLog, Run, User

SCAN_DEFAULT_LIMIT = 200
SCAN_MAX_LIMIT = 500
_SCAN_CHUNK = 200
_SCAN_BUDGET = 5000
_SCAN_PHASES = ("audit", "action")
_AUDIT_RECORD_IDS = 100

EVENT_WRAPS_GRANTED = "payload_wraps_granted"
EVENT_ROTATION_REWRAPPED = "payload_rotation_rewrapped"
EVENT_ROTATION_STARTED = "payload_rotation_started"
EVENT_ROTATION_ACTIVATED = "payload_rotation_activated"


def _same_wrap(envelope: dict, member_key_id: str, wrapped: str) -> bool | None:
    """None when the key has no wrap, otherwise whether the existing wrap equals `wrapped`."""
    for item in envelope.get("recipient_wraps") or []:
        if isinstance(item, dict) and item.get("member_key_id") == member_key_id:
            return hmac.compare_digest(str(item.get("wrapped_dek") or ""), wrapped)
    return None


def _append_wrap(envelope: dict, member_key_id: str, user_id: str, wrapped: str) -> dict:
    """Add a wrap for a key that has none. An existing wrap is never removed or replaced."""
    if _same_wrap(envelope, member_key_id, wrapped) is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "This member key already has a wrap for the record")
    wraps = [item for item in envelope.get("recipient_wraps") or [] if isinstance(item, dict)]
    wraps.append({"user_id": user_id, "member_key_id": member_key_id, "wrapped_dek": wrapped})
    return {**envelope, "recipient_wraps": wraps}


def _holds_wrap(envelope: dict, user_id: str) -> bool:
    return any(
        isinstance(item, dict) and item.get("user_id") == user_id
        for item in envelope.get("recipient_wraps") or []
    )


def _check_wrapped(wrapped: str) -> None:
    try:
        raw = bytes.fromhex(wrapped)
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "wrapped_dek is not hex") from exc
    # version byte + ML-KEM ciphertext + nonce + 32-byte DEK + GCM tag
    if len(raw) != 1 + 1568 + 12 + 32 + 16:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "wrapped_dek has the wrong size")


def _check_possession(envelope: dict, item: dict) -> None:
    """New envelopes need a DEK proof. Legacy ones (no key_check) fall back to the old digest match."""
    if has_key_check(envelope):
        if not verify_dek_proof(envelope, str(item.get("dek_proof") or "")):
            raise HTTPException(status.HTTP_409_CONFLICT, "DEK proof does not match")
        return
    digest = str(item.get("content_sha256") or "")
    legacy = envelope.get("content_sha256")
    if not isinstance(legacy, str) or not legacy or not hmac.compare_digest(legacy, digest):
        raise HTTPException(status.HTTP_409_CONFLICT, "Payload hash does not match")


def _envelope(value: object) -> dict | None:
    if isinstance(value, dict) and isinstance(value.get("envelope"), dict):
        return value["envelope"]
    return None


async def _encrypted_record(session: AsyncSession, organization_id: str, kind: str, record_id: str):
    if kind == "audit":
        row = await session.get(AuditLog, record_id)
        envelope = _envelope(row.payload) if row is not None else None
        if row is None or row.organization_id != organization_id or envelope is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Encrypted record not found")
        return row, envelope
    if kind == "action":
        row = await session.get(Action, record_id)
        envelope = _envelope(row.arguments) if row is not None else None
        if row is None or envelope is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Encrypted record not found")
        run = await session.get(Run, row.run_id)
        if run is None or run.organization_id != organization_id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Encrypted record not found")
        return row, envelope
    raise HTTPException(status.HTTP_400_BAD_REQUEST, "Unknown record type")


def _store_envelope(row: Any, kind: str, envelope: dict, extra: dict | None = None) -> None:
    if kind == "audit":
        row.payload = {**row.payload, "envelope": envelope, **(extra or {})}
    else:
        row.arguments = {**row.arguments, "envelope": envelope}


def _parse_cursor(cursor: str | None) -> tuple[str, str]:
    if not cursor:
        return _SCAN_PHASES[0], ""
    phase, _, after = cursor.partition(":")
    if phase not in _SCAN_PHASES:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid cursor")
    return phase, after


def _bounded(limit: int | None) -> int:
    if limit is None:
        return SCAN_DEFAULT_LIMIT
    return max(1, min(int(limit), SCAN_MAX_LIMIT))


async def _scan_chunk(session: AsyncSession, organization_id: str, kind: str, after: str, size: int, version: int | None):
    if kind == "audit":
        stmt = select(AuditLog).where(
            AuditLog.organization_id == organization_id,
            AuditLog.payload[("envelope", "ciphertext")].as_string().is_not(None),
        )
        if version is not None:
            stmt = stmt.where(AuditLog.payload[("envelope", "org_key_version")].as_integer() == version)
        if after:
            stmt = stmt.where(AuditLog.id > after)
        return list(await session.scalars(stmt.order_by(AuditLog.id).limit(size)))
    stmt = (
        select(Action)
        .join(Run, Action.run_id == Run.id)
        .where(
            Run.organization_id == organization_id,
            Action.arguments[("envelope", "ciphertext")].as_string().is_not(None),
        )
    )
    if version is not None:
        stmt = stmt.where(Action.arguments[("envelope", "org_key_version")].as_integer() == version)
    if after:
        stmt = stmt.where(Action.id > after)
    return list(await session.scalars(stmt.order_by(Action.id).limit(size)))


async def _scan(
    session: AsyncSession,
    organization_id: str,
    *,
    cursor: str | None,
    limit: int,
    version: int | None = None,
    keep: Callable[[dict], bool] | None = None,
) -> tuple[list[tuple[str, Any, dict]], str | None]:
    """Encrypted records of the organization in (type, id) order, filtered in SQL where possible."""
    phase, after = _parse_cursor(cursor)
    found: list[tuple[str, Any, dict]] = []
    scanned = 0
    for kind in _SCAN_PHASES[_SCAN_PHASES.index(phase) :]:
        last = after if kind == phase else ""
        while True:
            size = min(_SCAN_CHUNK, _SCAN_BUDGET - scanned)
            if size <= 0:
                return found, f"{kind}:{last}"
            rows = await _scan_chunk(session, organization_id, kind, last, size, version)
            for row in rows:
                scanned += 1
                last = row.id
                envelope = _envelope(row.payload if kind == "audit" else row.arguments)
                if envelope is None or (keep is not None and not keep(envelope)):
                    continue
                found.append((kind, row, envelope))
                if len(found) >= limit:
                    return found, f"{kind}:{last}"
            if len(rows) < size:
                break
    return found, None


def _has_wrap(envelope: dict, member_key_id: str) -> bool:
    return any(
        isinstance(item, dict) and item.get("member_key_id") == member_key_id
        for item in envelope.get("recipient_wraps") or []
    )


def _rewrap_source(record_id: str, kind: str, envelope: dict, actor_key_id: str) -> dict:
    own = ""
    for item in envelope.get("recipient_wraps") or []:
        if isinstance(item, dict) and item.get("member_key_id") == actor_key_id:
            own = str(item.get("wrapped_dek") or "")
    return {
        "id": record_id,
        "type": kind,
        "content_sha256": envelope.get("content_sha256"),
        "proof_required": has_key_check(envelope),
        "org_key_version": envelope.get("org_key_version"),
        "wrapped_dek": envelope.get("wrapped_dek") or "",
        "own_wrap": own,
    }


async def wraps_missing_for(
    session: AsyncSession,
    *,
    organization_id: str,
    actor_user_id: str,
    member_key_id: str,
    cursor: str | None = None,
    limit: int | None = None,
) -> dict:
    from app.features.execution.activity.services.payload_key_service import _member, own_member_key

    await _member(session, actor_user_id, organization_id)
    target = await session.get(MemberPayloadKey, member_key_id)
    if target is None or target.organization_id != organization_id or target.status != "active":
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Member key not found")
    if target.approval != MEMBER_KEY_APPROVED:
        raise HTTPException(status.HTTP_409_CONFLICT, "Member key is waiting for admin approval")
    actor_key = await own_member_key(session, organization_id=organization_id, user_id=actor_user_id)
    rows, next_cursor = await _scan(
        session,
        organization_id,
        cursor=cursor,
        limit=_bounded(limit),
        keep=lambda envelope: not _has_wrap(envelope, target.id),
    )
    items = [_rewrap_source(row.id, kind, envelope, actor_key.id if actor_key else "") for kind, row, envelope in rows]
    return {"records": items, "next_cursor": next_cursor}


async def grant_recipient_wraps(
    session: AsyncSession,
    *,
    organization_id: str,
    actor_user_id: str,
    member_key_id: str,
    records: list[dict],
) -> int:
    from app.features.execution.activity.services.payload_key_service import _audit, _is_key_admin, _member

    actor = await _member(session, actor_user_id, organization_id)
    target = await session.get(MemberPayloadKey, member_key_id)
    if target is None or target.organization_id != organization_id or target.status != "active":
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Member key not found")
    if target.approval != MEMBER_KEY_APPROVED:
        raise HTTPException(status.HTTP_409_CONFLICT, "Member key is waiting for admin approval")
    changed = 0
    granted: list[str] = []
    for item in records:
        record_id = str(item.get("id") or "")
        kind = str(item.get("type") or "")
        wrapped = str(item.get("wrapped_dek") or "")
        row, envelope = await _encrypted_record(session, organization_id, kind, record_id)
        if not has_key_check(envelope) and not (_is_key_admin(actor) or _holds_wrap(envelope, actor_user_id)):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Only a current recipient or an admin can share this record")
        _check_possession(envelope, item)
        _check_wrapped(wrapped)
        existing = _same_wrap(envelope, target.id, wrapped)
        if existing is True:
            continue
        _store_envelope(row, kind, _append_wrap(envelope, target.id, target.user_id, wrapped))
        granted.append(f"{kind}:{record_id}")
        changed += 1
    await session.flush()
    if changed:
        await _audit(
            session,
            event=EVENT_WRAPS_GRANTED,
            actor_id=actor_user_id,
            organization_id=organization_id,
            payload={
                "member_key_id": target.id,
                "user_id": target.user_id,
                "count": changed,
                "records": granted[:_AUDIT_RECORD_IDS],
            },
        )
    remaining = await wraps_missing_for(
        session,
        organization_id=organization_id,
        actor_user_id=actor_user_id,
        member_key_id=member_key_id,
        limit=1,
    )
    if not remaining["records"] and remaining["next_cursor"] is None:
        target.assist_requested = False
        await session.flush()
    return changed


async def assist_requests(session: AsyncSession, *, organization_id: str, actor_user_id: str) -> list[dict]:
    from app.features.execution.activity.services.payload_key_service import _member

    await _member(session, actor_user_id, organization_id)
    rows = list(
        await session.scalars(
            select(MemberPayloadKey).where(
                MemberPayloadKey.organization_id == organization_id,
                MemberPayloadKey.status == "active",
                MemberPayloadKey.approval == MEMBER_KEY_APPROVED,
                MemberPayloadKey.assist_requested.is_(True),
                MemberPayloadKey.user_id != actor_user_id,
            )
        )
    )
    if not rows:
        return []
    user_ids = {row.user_id for row in rows}
    users = {
        person.id: person.name
        for person in (await session.scalars(select(User).where(User.id.in_(user_ids)))).all()
    }
    return [
        {
            "user_id": row.user_id,
            "name": users.get(row.user_id) or row.user_id,
            "member_key_id": row.id,
            "public_key": row.public_key,
        }
        for row in rows
    ]


async def start_rotation(session: AsyncSession, *, organization_id: str, actor_user_id: str, public_key: str) -> PayloadRotation:
    from app.features.execution.activity.services.payload_key_service import _audit, _encapsulation_key, _member

    actor = await _member(session, actor_user_id, organization_id)
    current = await active_org_key(session, organization_id)
    if current is None or actor.user_id != current.owner_user_id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only the payload owner can rotate the organization key")
    pending = await session.scalar(
        select(OrgPayloadKey).where(OrgPayloadKey.organization_id == organization_id, OrgPayloadKey.status == "pending")
    )
    if pending is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "A rotation is already in progress")
    version = current.version + 1
    session.add(
        OrgPayloadKey(
            id=new_id("opk"),
            organization_id=organization_id,
            version=version,
            public_key=_encapsulation_key(public_key, "public_key"),
            algorithm=WRAP_ALG,
            status="pending",
            owner_user_id=actor.user_id,
            created_at=utcnow(),
        )
    )
    job = PayloadRotation(
        id=new_id("prot"),
        organization_id=organization_id,
        from_version=current.version,
        to_version=version,
        status="pending",
        migrated=0,
        error="",
        created_at=utcnow(),
    )
    session.add(job)
    await session.flush()
    await _audit(
        session,
        event=EVENT_ROTATION_STARTED,
        actor_id=actor_user_id,
        organization_id=organization_id,
        payload={"rotation_id": job.id, "from_version": job.from_version, "to_version": job.to_version},
    )
    return job


async def rewrap_batch(
    session: AsyncSession,
    *,
    organization_id: str,
    version: int,
    records: list[dict],
    actor_user_id: str,
) -> int:
    from app.features.execution.activity.services.payload_key_service import _audit, _member

    job = await session.scalar(
        select(PayloadRotation).where(
            PayloadRotation.organization_id == organization_id,
            PayloadRotation.to_version == version,
            PayloadRotation.status == "pending",
        )
    )
    if job is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Rotation not found")
    actor = await _member(session, actor_user_id, organization_id)
    current = await active_org_key(session, organization_id)
    if current is None or actor.user_id != current.owner_user_id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only the payload owner can rewrap payloads")
    changed = 0
    moved: list[str] = []
    for item in records:
        record_id = str(item.get("id") or "")
        kind = str(item.get("type") or "")
        wrapped = str(item.get("wrapped_dek") or "")
        row, envelope = await _encrypted_record(session, organization_id, kind, record_id)
        _check_possession(envelope, item)
        if int(envelope.get("org_key_version") or 0) == version and envelope.get("wrapped_dek") == wrapped:
            continue
        if int(envelope.get("org_key_version") or 0) != job.from_version:
            raise HTTPException(status.HTTP_409_CONFLICT, "Record is not wrapped to the key being rotated")
        _check_wrapped(wrapped)
        updated = {**envelope, "wrapped_dek": wrapped, "org_key_version": version}
        _store_envelope(row, kind, updated, {"org_key_version": version})
        moved.append(f"{kind}:{record_id}")
        changed += 1
    job.migrated += changed
    await session.flush()
    if changed:
        await _audit(
            session,
            event=EVENT_ROTATION_REWRAPPED,
            actor_id=actor_user_id,
            organization_id=organization_id,
            payload={"org_key_version": version, "count": changed, "records": moved[:_AUDIT_RECORD_IDS]},
        )
    return changed


def _wrap_item(record_id: str, kind: str, envelope: dict, version: int) -> dict | None:
    if int(envelope.get("org_key_version") or 0) != version:
        return None
    return {
        "id": record_id,
        "type": kind,
        "wrapped_dek": envelope.get("wrapped_dek"),
        "content_sha256": envelope.get("content_sha256"),
        "proof_required": has_key_check(envelope),
        "org_key_version": version,
    }


async def pending_wraps(
    session: AsyncSession,
    organization_id: str,
    version: int,
    *,
    cursor: str | None = None,
    limit: int | None = None,
) -> dict:
    rows, next_cursor = await _scan(session, organization_id, cursor=cursor, limit=_bounded(limit), version=version)
    items = []
    for kind, row, envelope in rows:
        item = _wrap_item(row.id, kind, envelope, version)
        if item is not None:
            items.append(item)
    return {"records": items, "next_cursor": next_cursor}


async def _any_wrapped_to(session: AsyncSession, organization_id: str, version: int) -> bool:
    cursor: str | None = None
    while True:
        found = await pending_wraps(session, organization_id, version, cursor=cursor, limit=1)
        if found["records"]:
            return True
        cursor = found["next_cursor"]
        if cursor is None:
            return False


async def activate_rotation(session: AsyncSession, *, organization_id: str, actor_user_id: str, backup: dict) -> OrgPayloadKey:
    from app.features.execution.activity.services.payload_key_service import _audit, _backup, _member

    actor = await _member(session, actor_user_id, organization_id)
    job = await session.scalar(
        select(PayloadRotation).where(PayloadRotation.organization_id == organization_id, PayloadRotation.status == "pending")
    )
    active = await active_org_key(session, organization_id)
    if job is None or active is None or actor.user_id != active.owner_user_id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only the payload owner can finish rotation")
    pending = await session.scalar(
        select(OrgPayloadKey).where(
            OrgPayloadKey.organization_id == organization_id,
            OrgPayloadKey.version == job.to_version,
            OrgPayloadKey.status == "pending",
        )
    )
    current = await session.scalar(
        select(OrgPayloadKey).where(
            OrgPayloadKey.organization_id == organization_id,
            OrgPayloadKey.version == job.from_version,
            OrgPayloadKey.status == "active",
        )
    )
    if pending is None or current is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Rotation is incomplete")
    if await _any_wrapped_to(session, organization_id, job.from_version):
        raise HTTPException(status.HTTP_409_CONFLICT, "Historical payloads are still wrapped to the previous key")
    backup_row = _backup(organization_id, pending.version, backup)
    current.status = "retired"
    current.retired_at = utcnow()
    pending.status = "active"
    pending.activated_at = utcnow()
    session.add(backup_row)
    job.status = "active"
    job.finished_at = utcnow()
    await session.flush()
    await _audit(
        session,
        event=EVENT_ROTATION_ACTIVATED,
        actor_id=actor_user_id,
        organization_id=organization_id,
        payload={"rotation_id": job.id, "from_version": job.from_version, "to_version": job.to_version},
    )
    return pending
