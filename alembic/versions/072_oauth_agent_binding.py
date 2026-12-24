"""Bind each OAuth access-token family to one MCP agent.

The nullable column keeps the migration additive for the previous API revision. Existing and
new token families bind on their first MCP use; refresh carries that immutable binding forward.

Revision ID: 072_oauth_agent_binding
Revises: 071_drop_legacy_schema
Create Date: 2026-12-22
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

revision: str = "072_oauth_agent_binding"
down_revision: Union[str, Sequence[str], None] = "071_drop_legacy_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_TABLE = "oauth_access_tokens"
_COLUMN = "agent_id"


def _has_column() -> bool:
    return _COLUMN in {column["name"] for column in inspect(op.get_bind()).get_columns(_TABLE)}


def upgrade() -> None:
    if not _has_column():
        op.add_column(_TABLE, sa.Column(_COLUMN, sa.String(length=64), nullable=True))


def downgrade() -> None:
    if _has_column():
        op.drop_column(_TABLE, _COLUMN)
