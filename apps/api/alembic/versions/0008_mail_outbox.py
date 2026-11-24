import sqlalchemy as sa

from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade():
    op.create_check_constraint("ck_users_email_state", "users", "(status = 'PENDING_EMAIL' AND NOT email_verified) OR (status IN ('ACTIVE','MFA_ENROLLMENT_REQUIRED') AND email_verified) OR status = 'DISABLED'")
    op.create_table("mail_jobs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("purpose", sa.String(32), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("delivered_at", sa.DateTime(timezone=True)),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default=sa.text("0")),
    )
    op.create_index("ix_mail_jobs_next_attempt_at", "mail_jobs", ["next_attempt_at"])
    op.execute("GRANT SELECT, INSERT, UPDATE ON mail_jobs TO securefin_runtime")


def downgrade():
    op.drop_table("mail_jobs")
    op.drop_constraint("ck_users_email_state", "users", type_="check")
