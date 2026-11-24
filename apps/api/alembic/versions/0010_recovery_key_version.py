import sqlalchemy as sa

from alembic import op

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("mfa_recovery_codes", sa.Column("key_version", sa.String(64), nullable=False,
                                                server_default=sa.text("'local-v1'")))


def downgrade():
    op.drop_column("mfa_recovery_codes", "key_version")
