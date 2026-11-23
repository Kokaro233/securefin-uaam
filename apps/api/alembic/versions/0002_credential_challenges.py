from sqlalchemy import Column, DateTime, func

from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("email_challenges", Column(
        "created_at", DateTime(timezone=True), nullable=False, server_default=func.now(),
    ))
    op.create_index("ix_email_challenges_user_purpose_created", "email_challenges", ["user_id", "purpose", "created_at"])


def downgrade():
    op.drop_index("ix_email_challenges_user_purpose_created", table_name="email_challenges")
    op.drop_column("email_challenges", "created_at")
