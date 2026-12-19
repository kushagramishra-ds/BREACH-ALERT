"""Per-user HIBP email-sharing consent (Milestone 9)."""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0003_hibp_consent"
down_revision = "0002_notification_deliveries"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("hibp_consent_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("users", "hibp_consent_at")
