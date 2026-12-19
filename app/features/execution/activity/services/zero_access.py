"""Organization payload encryption.

The server encapsulates a data key to each ML-KEM-1024 public key, then discards it.
It never stores or accepts an organization private key, a member private key, or a recovery key.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.features.execution.activity.models.payload_keys import MemberPayloadKey, OrgPayloadKey
from app.features.organization.org.models.employee import Employee

logger = logging.getLogger(__name__)

MEMBER_KEY_PENDING = "pending"
MEMBER_KEY_APPROVED = "approved"
MEMBER_KEY_REJECTED = "rejected"
MEMBER_KEY_INVALID = "invalid"

FORMAT_VERSION = 1
WRAP_ALG = "ML-KEM-1024-HKDF-SHA384-AES-256-GCM"
PAYLOAD_ENCRYPTION = "org-mlkem1024-v1"
PAYLOAD_ALG = "AES-256-GCM"
# Legacy (v1) recovery backups: one unstretched HKDF over the recovery key. Still opened when
# downloading existing rows; new uploads require v2 (PBKDF2-HMAC-SHA256).
RECOVERY_KDF = "HKDF-SHA256"
# v2 recovery backups stretch the recovery key with PBKDF2-HMAC-SHA256 (WebCrypto has it natively).
RECOVERY_FORMAT_VERSION = 2
RECOVERY_KDF_V2 = "PBKDF2-HMAC-SHA256"
RECOVERY_ITERATIONS = 600_000
RECOVERY_MAX_ITERATIONS = 10_000_000
# Legacy member backup: the KEK comes from the login password, which the server receives at login.
PASSWORD_KDF = "PBKDF2-HMAC-SHA256"  # noqa: S105
PASSWORD_ITERATIONS = 600_000
# v2 member backup: an opaque blob the client wrapped under a secret that never reaches the server.
CLIENT_BACKUP_VERSION = 2
CLIENT_BACKUP_KDF = "CLIENT-SECRET"
# Envelope integrity for new envelopes: a MAC keyed by the DEK replaces the plaintext content_sha256,
# and key_check commits to a DEK proof so only DEK holders can add recipient wraps or rewrap.
ENVELOPE_INTEGRITY = "dek-hkdf-hmac-sha256-v1"
_CONTENT_MAC_INFO = b"eisoptric-payload-content-mac-v1"
_DEK_PROOF_INFO = b"eisoptric-payload-dek-proof-v1"
_KEY_CHECK_PREFIX = b"eisoptric-payload-key-check-v1\n"
PUBLIC_KEY_BYTES = 1568
PRIVATE_KEY_BYTES = 64  # FIPS 203 seed. The browser expands this into the decapsulation key.
KEM_CIPHERTEXT_BYTES = 1568
_WRAP_VERSION = 2
_WRAP_INFO = b"eisoptric-payload-mlkem1024-v1"
_RECOVERY_INFO = b"eisoptric-recovery-v1"
CONTENT_KEYS = ("arguments", "raw_request", "raw_response", "server_result", "agent_result")


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()


def aad_bytes(organization_id: str, record_id: str, payload_type: str, version: int) -> bytes:
    return f"{organization_id}\n{record_id}\n{payload_type}\n{version}".encode()


def _record_binding(organization_id: str, record_id: str, payload_type: str) -> bytes:
    return f"{organization_id}\n{record_id}\n{payload_type}".encode()


def _dek_subkey(dek: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(dek)


def content_mac(dek: bytes, organization_id: str, record_id: str, payload_type: str, content: Any) -> str:
    """Keyed digest of the content. Without the DEK it cannot confirm a guessed argument."""
    message = _record_binding(organization_id, record_id, payload_type) + b"\n" + canonical_json(content)
    return hmac.new(_dek_subkey(dek, _CONTENT_MAC_INFO), message, hashlib.sha256).hexdigest()


def dek_proof(dek: bytes, organization_id: str, record_id: str, payload_type: str) -> str:
    """What a client sends to show it holds the record's DEK. The server never stores it."""
    return hmac.new(
        _dek_subkey(dek, _DEK_PROOF_INFO),
        _record_binding(organization_id, record_id, payload_type),
        hashlib.sha256,
    ).hexdigest()


def key_check(proof_hex: str) -> str:
    """Public commitment to the DEK proof, stored in the envelope."""
    return hashlib.sha256(_KEY_CHECK_PREFIX + bytes.fromhex(proof_hex)).hexdigest()


def has_key_check(envelope: dict[str, Any]) -> bool:
    return isinstance(envelope.get("key_check"), str) and bool(envelope.get("key_check"))


def verify_dek_proof(envelope: dict[str, Any], proof_hex: str | None) -> bool:
    if not has_key_check(envelope) or not proof_hex:
        return False
    try:
        raw = bytes.fromhex(proof_hex)
    except ValueError:
        return False
    if len(raw) != 32:
        return False
    return hmac.compare_digest(key_check(proof_hex), str(envelope["key_check"]))


def load_public_key(raw: bytes) -> MLKEM1024PublicKey:
    """Parse and exercise an ML-KEM-1024 encapsulation key. Raises ValueError when it is unusable."""
    if len(raw) != PUBLIC_KEY_BYTES:
        raise ValueError("invalid ML-KEM public key")
    try:
        key = MLKEM1024PublicKey.from_public_bytes(raw)
        _shared, kem_ciphertext = key.encapsulate()
    except Exception as exc:
        raise ValueError("invalid ML-KEM public key") from exc
    if len(kem_ciphertext) != KEM_CIPHERTEXT_BYTES:
        raise ValueError("invalid ML-KEM public key")
    return key


def _wrap_key(shared: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA384(), length=32, salt=None, info=_WRAP_INFO).derive(shared)


def wrap_secret(recipient_public: bytes, secret: bytes, aad: bytes) -> bytes:
    if len(recipient_public) != PUBLIC_KEY_BYTES:
        raise ValueError("invalid ML-KEM public key")
    shared, kem_ciphertext = MLKEM1024PublicKey.from_public_bytes(recipient_public).encapsulate()
    if len(kem_ciphertext) != KEM_CIPHERTEXT_BYTES:
        raise RuntimeError("unexpected ML-KEM-1024 ciphertext size")
    nonce = os.urandom(12)
    ciphertext = AESGCM(_wrap_key(shared)).encrypt(nonce, secret, aad)
    return bytes((_WRAP_VERSION,)) + kem_ciphertext + nonce + ciphertext


def encrypt_payload(
    *,
    recipient_public: bytes | None,
    organization_id: str,
    record_id: str,
    payload_type: str,
    key_version: int,
    content: Any,
    member_keys: list[tuple[str, str, bytes]] | None = None,
) -> dict[str, Any]:
    dek = os.urandom(32)
    nonce = os.urandom(12)
    aad = aad_bytes(organization_id, record_id, payload_type, FORMAT_VERSION)
    ciphertext = AESGCM(dek).encrypt(nonce, canonical_json(content), aad)
    wrapped = ""
    if recipient_public:
        wrap_aad = f"dek\n{organization_id}\n{key_version}\n{record_id}\n{payload_type}".encode()
        wrapped = wrap_secret(recipient_public, dek, wrap_aad).hex()
    recipient_wraps = []
    proof = dek_proof(dek, organization_id, record_id, payload_type)
    mac = content_mac(dek, organization_id, record_id, payload_type, content)
    for user_id, key_id, public in member_keys or []:
        member_aad = f"dek\n{organization_id}\n{key_id}\n{record_id}\n{payload_type}".encode()
        recipient_wraps.append(
            {
                "user_id": user_id,
                "member_key_id": key_id,
                "wrapped_dek": wrap_secret(public, dek, member_aad).hex(),
            }
        )
    del dek
    return {
        "v": FORMAT_VERSION,
        "alg": PAYLOAD_ALG,
        "wrap": WRAP_ALG,
        "org_key_version": key_version,
        "nonce": nonce.hex(),
        "ciphertext": ciphertext.hex(),
        "wrapped_dek": wrapped,
        "recipient_wraps": recipient_wraps,
        "integrity": ENVELOPE_INTEGRITY,
        "content_mac": mac,
        "key_check": key_check(proof),
    }


def is_zero_access(stored: Any) -> bool:
    return isinstance(stored, dict) and isinstance(stored.get("envelope"), dict)


def action_digest(stored: Any) -> str:
    if isinstance(stored, dict):
        return str(stored.get("digest") or "")
    return ""


def _encapsulation_key(value: str) -> bytes | None:
    """The raw key if it parses and encapsulates; None for anything unusable."""
    try:
        raw = bytes.fromhex(value)
        load_public_key(raw)
    except ValueError:
        return None
    return raw


class OrgPayloadKeyInvalid(HTTPException):
    """The active organization key cannot be loaded.

    protect_mapping refuses to write instead of encrypting to members only: an envelope the
    organization key cannot open would silently lock admins and recovery out of that record.
    Registration validates the key, so this only happens for rows stored before that check.
    """

    def __init__(self) -> None:
        super().__init__(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "The organization payload key cannot be used. The payload owner must rotate it.",
        )


async def active_org_key(session: AsyncSession, organization_id: str) -> OrgPayloadKey | None:
    return await session.scalar(
        select(OrgPayloadKey)
        .where(OrgPayloadKey.organization_id == organization_id, OrgPayloadKey.status == "active")
        .order_by(OrgPayloadKey.version.desc())
    )


async def protect_mapping(
    session: AsyncSession,
    organization_id: str | None,
    record_id: str,
    payload_type: str,
    content: Any,
) -> dict[str, Any] | None:
    if not organization_id or content in (None, {}, []):
        return None
    key = await active_org_key(session, organization_id)
    # Only people who are still active members. A disabled member's key stays on file so their
    # access can come back, but nothing new is wrapped to it while they are out.
    members = list(
        await session.scalars(
            select(MemberPayloadKey).where(
                MemberPayloadKey.organization_id == organization_id,
                MemberPayloadKey.status == "active",
                MemberPayloadKey.approval == MEMBER_KEY_APPROVED,
                MemberPayloadKey.user_id.in_(
                    select(Employee.user_id).where(
                        Employee.organization_id == organization_id,
                        Employee.status == "active",
                    )
                ),
            )
        )
    )
    recipient = None
    if key is not None:
        recipient = _encapsulation_key(key.public_key)
        if recipient is None:
            logger.error("organization payload key %s for %s cannot be loaded", key.id, organization_id)
            raise OrgPayloadKeyInvalid()
    member_keys = []
    for item in members:
        public = _encapsulation_key(item.public_key)
        if public is None:
            # One bad member key must not break every audit write for the organization.
            # Skip it and flag it, so the member sees no active key and registers again.
            logger.warning("member payload key %s cannot be loaded; marking it invalid", item.id)
            from sqlalchemy import update

            from app.db.database import standalone_counter

            item_id = item.id
            async with standalone_counter(session) as target:
                await target.execute(
                    update(MemberPayloadKey)
                    .where(MemberPayloadKey.id == item_id)
                    .values(status=MEMBER_KEY_INVALID)
                )
            item.status = MEMBER_KEY_INVALID
            continue
        member_keys.append((item.user_id, item.id, public))
    if recipient is None and not member_keys:
        return None
    return encrypt_payload(
        recipient_public=recipient,
        organization_id=organization_id,
        record_id=record_id,
        payload_type=payload_type,
        key_version=key.version if key is not None and recipient is not None else 0,
        content=content,
        member_keys=member_keys,
    )


def public_audit_payload(payload: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(payload, dict):
        return payload
    hidden = set(CONTENT_KEYS) | {"sealed", "shown"}
    visible = {key: value for key, value in payload.items() if key not in hidden}
    if isinstance(payload.get("envelope"), dict):
        visible["sealed"] = True
        visible["envelope"] = payload["envelope"]
        visible["arguments"] = {}
    elif isinstance(payload.get("sealed"), str):
        visible["sealed"] = True
        visible["encryption_status"] = "legacy"
        visible["arguments"] = payload.get("shown") if isinstance(payload.get("shown"), dict) else {}
    return visible


def admin_audit_payload(payload: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(payload, dict):
        return payload
    hidden = set(CONTENT_KEYS) | {"sealed", "shown", "envelope"}
    return {key: value for key, value in payload.items() if key not in hidden}
