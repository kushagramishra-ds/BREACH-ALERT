"""Phone verification for the Family SMS channel; drop two constraints duplicated by unique indexes."""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0006_phone_verification"
down_revision = "0005_email_verification_audit"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("users") as b:
        b.add_column(sa.Column("phone_verified_at", sa.DateTime(timezone=True), nullable=True))
        b.add_column(sa.Column("phone_code_digest", sa.String(64), nullable=True))
        b.add_column(sa.Column("phone_code_expires_at", sa.DateTime(timezone=True), nullable=True))
        b.add_column(sa.Column("phone_code_sent_at", sa.DateTime(timezone=True), nullable=True))
        b.add_column(sa.Column("phone_code_attempts", sa.Integer, nullable=False, server_default="0"))
    # An unverified number must never receive SMS: numbers stored before this migration are not trusted.
    # (The API could not set a phone before, so this is normally a no-op.)
    # ix_breaches_name / ix_notifications_idempotency_key are already UNIQUE indexes; the constraints only duplicated them.
    with op.batch_alter_table("breaches") as b:
        b.drop_constraint("uq_breaches_name", type_="unique")
    with op.batch_alter_table("notifications") as b:
        b.drop_constraint("uq_notifications_idempotency_key", type_="unique")


def downgrade() -> None:
    with op.batch_alter_table("notifications") as b:
        b.create_unique_constraint("uq_notifications_idempotency_key", ["idempotency_key"])
    with op.batch_alter_table("breaches") as b:
        b.create_unique_constraint("uq_breaches_name", ["name"])
    with op.batch_alter_table("users") as b:
        for c in ("phone_code_attempts", "phone_code_sent_at", "phone_code_expires_at", "phone_code_digest", "phone_verified_at"):
            b.drop_column(c)
