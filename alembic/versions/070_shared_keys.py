"""Add shared_keys: rate limits, marks, locks and MCP session records that used to live in Redis.

Additive only, so it can run before the first API revision that reads it. Re-running upgrade or
downgrade is a no-op.
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

revision: str = "070_shared_keys"
down_revision: Union[str, Sequence[str], None] = "068_retire_plans_and_saturn"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_table(table: str) -> bool:
    return table in set(inspect(op.get_bind()).get_table_names())


def upgrade() -> None:
    if _has_table("shared_keys"):
        return
    op.create_table(
        "shared_keys",
        sa.Column("key", sa.String(255), primary_key=True),
        sa.Column("value", sa.Text(), nullable=True),
        sa.Column("count", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("expires_at", sa.Float(), nullable=False),
    )
    op.create_index("ix_shared_keys_expires_at", "shared_keys", ["expires_at"])


def downgrade() -> None:
    if _has_table("shared_keys"):
        op.drop_index("ix_shared_keys_expires_at", table_name="shared_keys")
        op.drop_table("shared_keys")
