import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("email_challenges", sa.Column("binding", JSONB()))
    op.add_column("security_events", sa.Column("subject_id", sa.Uuid()))
    op.create_index("ix_security_events_subject_id", "security_events", ["subject_id"])


def downgrade():
    op.drop_index("ix_security_events_subject_id", table_name="security_events")
    op.drop_column("security_events", "subject_id")
    op.drop_column("email_challenges", "binding")
