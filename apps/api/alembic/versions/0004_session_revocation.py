from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        CREATE FUNCTION bump_auth_version() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            NEW.auth_version := GREATEST(NEW.auth_version, OLD.auth_version);
            IF ROW(NEW.role, NEW.status, NEW.email_verified, NEW.password_hash)
                IS DISTINCT FROM ROW(OLD.role, OLD.status, OLD.email_verified, OLD.password_hash)
            THEN
                NEW.auth_version := GREATEST(NEW.auth_version, OLD.auth_version + 1);
            END IF;
            RETURN NEW;
        END
        $$
    """)
    op.execute("""
        CREATE TRIGGER users_bump_auth_version BEFORE UPDATE ON users
        FOR EACH ROW EXECUTE FUNCTION bump_auth_version()
    """)


def downgrade():
    op.execute("DROP TRIGGER users_bump_auth_version ON users")
    op.execute("DROP FUNCTION bump_auth_version()")
