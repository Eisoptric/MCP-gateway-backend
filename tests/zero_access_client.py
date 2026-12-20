"""Client-side ML-KEM-1024 / backup reference helpers used exclusively by tests.

The backend server never holds or uses private keys; these functions simulate
the browser console when testing zero-access envelopes and backups.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey, MLKEM1024PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from app.features.execution.activity.services.zero_access import (
    FORMAT_VERSION,
    KEM_CIPHERTEXT_BYTES,
    PASSWORD_ITERATIONS,
    PASSWORD_KDF,
    PRIVATE_KEY_BYTES,
    PUBLIC_KEY_BYTES,
    RECOVERY_FORMAT_VERSION,
    RECOVERY_ITERATIONS,
    RECOVERY_KDF,
    RECOVERY_KDF_V2,
    RECOVERY_MAX_ITERATIONS,
    _RECOVERY_INFO,
    _WRAP_VERSION,
    _wrap_key,
    aad_bytes,
    canonical_json,
    content_mac,
)


def content_hash(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _public_bytes(key: MLKEM1024PublicKey) -> bytes:
    return key.public_bytes_raw()


def _private_bytes(key: MLKEM1024PrivateKey) -> bytes:
    return key.private_bytes_raw()


def generate_mlkem() -> tuple[bytes, bytes]:
    private = MLKEM1024PrivateKey.generate()
    secret = _private_bytes(private)
    public = _public_bytes(private.public_key())
    if len(secret) != PRIVATE_KEY_BYTES or len(public) != PUBLIC_KEY_BYTES:
        raise RuntimeError("unexpected ML-KEM-1024 key size")
    return secret, public


def unwrap_secret(recipient_private: bytes, wrapped: bytes, aad: bytes) -> bytes:
    kem_end = 1 + KEM_CIPHERTEXT_BYTES
    nonce_end = kem_end + 12
    if len(recipient_private) != PRIVATE_KEY_BYTES or len(wrapped) < nonce_end + 16 or wrapped[0] != _WRAP_VERSION:
        raise ValueError("invalid key envelope")
    kem_ciphertext = wrapped[1:kem_end]
    nonce, ciphertext = wrapped[kem_end:nonce_end], wrapped[nonce_end:]
    shared = MLKEM1024PrivateKey.from_seed_bytes(recipient_private).decapsulate(kem_ciphertext)
    return AESGCM(_wrap_key(shared)).decrypt(nonce, ciphertext, aad)


def verify_content(
    dek: bytes,
    organization_id: str,
    record_id: str,
    payload_type: str,
    envelope: dict[str, Any],
    opened: Any,
) -> bool:
    mac = envelope.get("content_mac")
    if isinstance(mac, str) and mac:
        return hmac.compare_digest(content_mac(dek, organization_id, record_id, payload_type, opened), mac)
    legacy = envelope.get("content_sha256")
    if isinstance(legacy, str) and legacy:
        return hmac.compare_digest(content_hash(opened), legacy)
    return False


def decrypt_payload(
    private_key: bytes,
    organization_id: str,
    record_id: str,
    payload_type: str,
    envelope: dict[str, Any],
) -> Any:
    if int(envelope.get("v") or 0) != FORMAT_VERSION:
        raise ValueError("unsupported payload encryption version")
    wrapped = bytes.fromhex(str(envelope["wrapped_dek"]))
    wrap_aad = f"dek\n{organization_id}\n{envelope['org_key_version']}\n{record_id}\n{payload_type}".encode()
    dek = unwrap_secret(private_key, wrapped, wrap_aad)
    aad = aad_bytes(organization_id, record_id, payload_type, FORMAT_VERSION)
    body = AESGCM(dek).decrypt(bytes.fromhex(str(envelope["nonce"])), bytes.fromhex(str(envelope["ciphertext"])), aad)
    opened = json.loads(body.decode())
    valid = verify_content(dek, organization_id, record_id, payload_type, envelope, opened)
    del dek
    if not valid:
        raise ValueError("payload hash mismatch")
    return opened


def _recovery_kek(recovery_key: bytes, backup_salt: bytes, kdf: str, iterations: int) -> bytes:
    if kdf == RECOVERY_KDF_V2:
        if not RECOVERY_ITERATIONS <= iterations <= RECOVERY_MAX_ITERATIONS:
            raise ValueError("unsupported recovery backup")
        return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=backup_salt, iterations=iterations).derive(
            recovery_key
        )
    if kdf == RECOVERY_KDF:
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=backup_salt, info=_RECOVERY_INFO).derive(recovery_key)
    raise ValueError("unsupported recovery backup")


def recovery_backup(recovery_key: bytes, organization_id: str, key_version: int, private_key: bytes) -> dict[str, str | int]:
    salt = os.urandom(16)
    nonce = os.urandom(12)
    derived = _recovery_kek(recovery_key, salt, RECOVERY_KDF_V2, RECOVERY_ITERATIONS)
    aad = f"recovery\n{organization_id}\n{key_version}".encode()
    ciphertext = AESGCM(derived).encrypt(nonce, private_key, aad)
    return {
        "v": RECOVERY_FORMAT_VERSION,
        "kdf": RECOVERY_KDF_V2,
        "iterations": RECOVERY_ITERATIONS,
        "salt": salt.hex(),
        "nonce": nonce.hex(),
        "ciphertext": ciphertext.hex(),
        "org_key_version": key_version,
    }


def legacy_recovery_backup(
    recovery_key: bytes, organization_id: str, key_version: int, private_key: bytes
) -> dict[str, str | int]:
    salt = os.urandom(16)
    nonce = os.urandom(12)
    derived = _recovery_kek(recovery_key, salt, RECOVERY_KDF, 0)
    aad = f"recovery\n{organization_id}\n{key_version}".encode()
    ciphertext = AESGCM(derived).encrypt(nonce, private_key, aad)
    return {
        "v": FORMAT_VERSION,
        "kdf": RECOVERY_KDF,
        "salt": salt.hex(),
        "nonce": nonce.hex(),
        "ciphertext": ciphertext.hex(),
        "org_key_version": key_version,
    }


def open_recovery_backup(recovery_key: bytes, organization_id: str, backup: dict[str, Any]) -> bytes:
    derived = _recovery_kek(
        recovery_key,
        bytes.fromhex(str(backup["salt"])),
        str(backup.get("kdf") or ""),
        int(backup.get("iterations") or 0),
    )
    aad = f"recovery\n{organization_id}\n{backup['org_key_version']}".encode()
    return AESGCM(derived).decrypt(bytes.fromhex(str(backup["nonce"])), bytes.fromhex(str(backup["ciphertext"])), aad)


def member_wrap_aad(organization_id: str, user_id: str, key_version: int) -> bytes:
    return f"member\n{organization_id}\n{user_id}\n{key_version}".encode()


def _member_wrap_material(password: str) -> bytes:
    return hashlib.sha256(b"eisoptric-member-wrap-v1\n" + password.encode()).digest()


def password_backup(password: str, user_id: str, private_key: bytes) -> dict[str, str | int]:
    salt = os.urandom(16)
    nonce = os.urandom(12)
    kek = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PASSWORD_ITERATIONS,
    ).derive(_member_wrap_material(password))
    ciphertext = AESGCM(kek).encrypt(nonce, private_key, f"password\n{user_id}".encode())
    return {
        "v": FORMAT_VERSION,
        "kdf": PASSWORD_KDF,
        "iterations": PASSWORD_ITERATIONS,
        "salt": salt.hex(),
        "nonce": nonce.hex(),
        "ciphertext": ciphertext.hex(),
    }


def open_password_backup(password: str, user_id: str, backup: dict[str, Any]) -> bytes:
    if backup.get("kdf") != PASSWORD_KDF or int(backup.get("iterations") or 0) != PASSWORD_ITERATIONS:
        raise ValueError("unsupported password backup")
    kek = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=bytes.fromhex(str(backup["salt"])),
        iterations=PASSWORD_ITERATIONS,
    ).derive(_member_wrap_material(password))
    return AESGCM(kek).decrypt(
        bytes.fromhex(str(backup["nonce"])),
        bytes.fromhex(str(backup["ciphertext"])),
        f"password\n{user_id}".encode(),
    )
