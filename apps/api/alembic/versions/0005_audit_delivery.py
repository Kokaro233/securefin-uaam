import sqlalchemy as sa

from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("audit_outbox", sa.Column("payload", sa.Text()))
    op.add_column("audit_outbox", sa.Column("next_attempt_at", sa.DateTime(timezone=True),
                                           nullable=False, server_default=sa.func.now()))
    op.add_column("audit_outbox", sa.Column("lease_id", sa.Uuid()))
    op.add_column("audit_outbox", sa.Column("etag", sa.String(128)))
    op.add_column("audit_outbox", sa.Column("version_id", sa.Text()))
    op.add_column("audit_outbox", sa.Column("archived_at", sa.DateTime(timezone=True)))
    op.add_column("audit_outbox", sa.Column("retain_until", sa.DateTime(timezone=True)))
    op.create_index("ix_audit_outbox_due", "audit_outbox", ["next_attempt_at", "id"],
                    postgresql_where=sa.text("delivery_state <> 'DELIVERED'"))
    op.execute("REVOKE INSERT ON audit_outbox FROM securefin_runtime")
    op.execute("GRANT INSERT (id, event_id, payload_hash, payload) ON audit_outbox TO securefin_runtime")


def downgrade():
    op.execute("REVOKE INSERT (id, event_id, payload_hash, payload) ON audit_outbox FROM securefin_runtime")
    op.execute("GRANT INSERT ON audit_outbox TO securefin_runtime")
    op.drop_index("ix_audit_outbox_due", table_name="audit_outbox")
    for column in ("retain_until", "archived_at", "version_id", "etag", "lease_id", "next_attempt_at", "payload"):
        op.drop_column("audit_outbox", column)
