import sqlalchemy as sa

from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("mail_jobs", sa.Column("lease_id", sa.Uuid()))
    op.add_column("mail_jobs", sa.Column("lease_until", sa.DateTime(timezone=True)))


def downgrade():
    op.drop_column("mail_jobs", "lease_until")
    op.drop_column("mail_jobs", "lease_id")
