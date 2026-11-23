from sqlalchemy import Column, Uuid

from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("mfa_credentials", Column("enrollment_challenge_id", Uuid(), nullable=True))
    op.create_foreign_key(
        "fk_mfa_enrollment_challenge", "mfa_credentials", "email_challenges",
        ["enrollment_challenge_id"], ["challenge_id"], ondelete="SET NULL",
    )


def downgrade():
    op.drop_constraint("fk_mfa_enrollment_challenge", "mfa_credentials", type_="foreignkey")
    op.drop_column("mfa_credentials", "enrollment_challenge_id")
