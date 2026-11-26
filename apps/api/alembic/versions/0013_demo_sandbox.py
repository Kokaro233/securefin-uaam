from alembic import op

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""CREATE TABLE demo_sandboxes (
        id uuid PRIMARY KEY, owner_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        CONSTRAINT uq_demo_sandbox_owner UNIQUE (owner_user_id),
        created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL, state jsonb NOT NULL
    )""")
    op.execute("""DO $$ BEGIN

        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='securefin_runtime') THEN
            GRANT SELECT, INSERT, UPDATE ON demo_sandboxes TO securefin_runtime;
        END IF;
    END $$""")


def downgrade():
    op.execute("DROP TABLE demo_sandboxes")
