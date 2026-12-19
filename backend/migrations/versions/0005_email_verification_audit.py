"""Account email verification and the security audit trail."""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0005_email_verification_audit"
down_revision = "0004_auth_hardening"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("email_verified_at", sa.DateTime(timezone=True), nullable=True))
    # Accounts that exist before this migration pre-date verification; grandfather them so nobody is locked out.
    op.execute("UPDATE users SET email_verified_at = created_at")
    op.create_table(
        "email_verification_tokens",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_email_verification_tokens_user_id", "email_verification_tokens", ["user_id"])
    op.create_index("ix_email_verification_tokens_token_hash", "email_verification_tokens", ["token_hash"], unique=True)
    op.create_table(
        "audit_events",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("event", sa.String(40), nullable=False),
        sa.Column("outcome", sa.String(20), nullable=False),
        sa.Column("user_id", sa.String(36), nullable=True),
        sa.Column("acct_digest", sa.String(64), nullable=True),
        sa.Column("ip_digest", sa.String(64), nullable=True),
        sa.Column("detail", sa.String(60), nullable=True),
    )
    for col in ("at", "event", "user_id", "acct_digest", "ip_digest"):
        op.create_index(f"ix_audit_events_{col}", "audit_events", [col])


def downgrade() -> None:
    op.drop_table("audit_events")
    op.drop_table("email_verification_tokens")
    op.drop_column("users", "email_verified_at")
