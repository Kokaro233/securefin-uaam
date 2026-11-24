import sqlalchemy as sa

from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("GRANT DELETE ON oidc_identities, mfa_recovery_codes TO securefin_runtime")
    op.add_column("audit_outbox", sa.Column("retention_mode", sa.String(16)))
    op.add_column("audit_outbox", sa.Column("archive_checksum", sa.String(64)))


def downgrade():
    op.execute("REVOKE DELETE ON oidc_identities, mfa_recovery_codes FROM securefin_runtime")
    op.drop_column("audit_outbox", "archive_checksum")
    op.drop_column("audit_outbox", "retention_mode")
