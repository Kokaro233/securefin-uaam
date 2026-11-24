import sqlalchemy as sa

from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("CREATE SCHEMA audit_archive")
    op.create_table(
        "events",
        sa.Column("event_id", sa.Uuid(), primary_key=True),
        sa.Column("payload", sa.Text(), nullable=False),
        sa.Column("checksum", sa.String(64), nullable=False),
        sa.Column("stored_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        schema="audit_archive",
    )
    op.execute("REVOKE ALL ON SCHEMA audit_archive FROM PUBLIC")
    op.execute("REVOKE ALL ON audit_archive.events FROM PUBLIC")


def downgrade():
    op.drop_table("events", schema="audit_archive")
    op.execute("DROP SCHEMA audit_archive")
