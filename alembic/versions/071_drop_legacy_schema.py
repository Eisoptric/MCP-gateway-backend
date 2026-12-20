"""Drop unused legacy schema: agent_mcp_servers table, audit_logs.content_until, approvals.requested_amount.

Note on zero-downtime deploys (docs/migrations.md): run this migration once no running API
revision still selects audit_logs.content_until, approvals.requested_amount, or agent_mcp_servers.
All checks use SQLAlchemy inspector so re-running upgrade/downgrade is idempotent.
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

revision: str = "071_drop_legacy_schema"
down_revision: Union[str, Sequence[str], None] = "070_shared_keys"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_table(table: str) -> bool:
    return table in set(inspect(op.get_bind()).get_table_names())


def _has_column(table: str, column: str) -> bool:
    if not _has_table(table):
        return False
    return column in {item["name"] for item in inspect(op.get_bind()).get_columns(table)}


def upgrade() -> None:
    if _has_table("agent_mcp_servers"):
        op.drop_table("agent_mcp_servers")
    if _has_column("audit_logs", "content_until"):
        with op.batch_alter_table("audit_logs") as batch:
            batch.drop_column("content_until")
    if _has_column("approvals", "requested_amount"):
        with op.batch_alter_table("approvals") as batch:
            batch.drop_column("requested_amount")


def downgrade() -> None:
    if _has_table("approvals") and not _has_column("approvals", "requested_amount"):
        with op.batch_alter_table("approvals") as batch:
            batch.add_column(sa.Column("requested_amount", sa.Numeric(12, 2), nullable=True))
    if _has_table("audit_logs") and not _has_column("audit_logs", "content_until"):
        with op.batch_alter_table("audit_logs") as batch:
            batch.add_column(sa.Column("content_until", sa.DateTime(timezone=True), nullable=True))
    if not _has_table("agent_mcp_servers"):
        op.create_table(
            "agent_mcp_servers",
            sa.Column("agent_id", sa.String(64), sa.ForeignKey("agents.id", ondelete="CASCADE"), primary_key=True),
            sa.Column(
                "mcp_server_id", sa.String(64), sa.ForeignKey("mcp_servers.id", ondelete="CASCADE"), primary_key=True
            ),
        )
