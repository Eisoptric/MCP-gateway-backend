from __future__ import annotations

from sqlalchemy import BigInteger, Float, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.database import Base


class SharedKey(Base):
    """A short-lived value every instance sees: a rate-limit count, a mark, a lock or a session record.

    expires_at is Unix time in seconds. A row past it counts as absent and is removed later.
    """

    __tablename__ = "shared_keys"

    key: Mapped[str] = mapped_column(String(255), primary_key=True)
    value: Mapped[str | None] = mapped_column(Text, nullable=True)
    count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    expires_at: Mapped[float] = mapped_column(Float, nullable=False, index=True)
