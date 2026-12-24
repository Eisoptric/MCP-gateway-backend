"""Bind MCP endpoints, grants, OAuth metadata, and tool snapshots to one generation.

Revision ID: 072_mcp_connection_generation
Revises: 071_drop_legacy_schema
Create Date: 2026-12-22
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

revision: str = "072_mcp_connection_generation"
down_revision: Union[str, Sequence[str], None] = "071_drop_legacy_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_table(table: str) -> bool:
    return table in set(inspect(op.get_bind()).get_table_names())


def _has_column(table: str, column: str) -> bool:
    if not _has_table(table):
        return False
    return column in {item["name"] for item in inspect(op.get_bind()).get_columns(table)}


def upgrade() -> None:
    if not _has_table("mcp_servers") or _has_column("mcp_servers", "connection_generation"):
        return
    op.add_column(
        "mcp_servers",
        sa.Column("connection_generation", sa.String(length=64), nullable=False, server_default=""),
    )
    # Existing rows and legacy grants form their initial generation. New application writes use a
    # random revision and stamp it into the encrypted grant before replacing any connection data.
    op.execute(
        sa.text(
            "UPDATE mcp_servers SET connection_generation = id "
            "WHERE connection_generation = ''"
        )
    )


def downgrade() -> None:
    if _has_column("mcp_servers", "connection_generation"):
        op.drop_column("mcp_servers", "connection_generation")
