"""Seal tool arguments and upstream bodies so a database copy is not readable.

The running gateway can still open an organization's content. The key is a
KMS MAC of that organization id, separate from the credential seal. Platform
admin responses never receive the opened content.
"""

from __future__ import annotations

import json
import os
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.features.credentials.vault.services.pq_crypto import content_key

CONTENT_KEYS = ("arguments", "raw_request", "raw_response", "server_result", "agent_result")
_PREFIX = "s2."


def policy_fields(rule: Any) -> list[str]:
    if rule is None:
        return []
    names: list[str] = []
    conditions = getattr(rule, "conditions", None) or []
    if isinstance(conditions, list):
        for item in conditions:
            if isinstance(item, dict) and str(item.get("field") or "").strip():
                names.append(str(item["field"]).strip())
    expression = getattr(rule, "expression", None)
    if isinstance(expression, dict) and str(expression.get("field") or "").strip():
        names.append(str(expression["field"]).strip())
    condition = str(getattr(rule, "condition", "") or "")
    for atom in condition.split("AND"):
        piece = atom.strip()
        if not piece or piece.lower() in {"true", "*"}:
            continue
        field = piece.split(" ", 1)[0].strip()
        if field.isidentifier():
            names.append(field)
    return list(dict.fromkeys(names))


def _key(organization_id: str) -> bytes:
    return content_key(organization_id)


def seal_json(organization_id: str, value: Any) -> str:
    nonce = os.urandom(12)
    body = json.dumps(value, separators=(",", ":"), sort_keys=True, default=str).encode()
    encrypted = AESGCM(_key(organization_id)).encrypt(nonce, body, None)
    return _PREFIX + (nonce + encrypted).hex()


def open_json(organization_id: str, token: str) -> Any:
    if not isinstance(token, str) or not token.startswith(_PREFIX):
        return None
    raw = bytes.fromhex(token[len(_PREFIX) :])
    nonce, encrypted = raw[:12], raw[12:]
    body = AESGCM(_key(organization_id)).decrypt(nonce, encrypted, None)
    return json.loads(body.decode())


def plain_arguments(organization_id: str | None, stored: Any) -> dict[str, Any]:
    if not isinstance(stored, dict):
        return {}
    token = stored.get("sealed")
    if isinstance(token, str) and set(stored) <= {"sealed"} and organization_id:
        try:
            opened = open_json(organization_id, token)
        except Exception:
            return {}
        return opened if isinstance(opened, dict) else {}
    return stored
