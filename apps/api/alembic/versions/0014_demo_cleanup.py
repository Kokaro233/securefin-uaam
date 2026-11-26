from alembic import op

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""CREATE FUNCTION public.securefin_cleanup_demo() RETURNS integer
        LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
        DECLARE removed integer; BEGIN
            DELETE FROM public.demo_sandboxes WHERE id IN (
                SELECT id FROM public.demo_sandboxes WHERE expires_at <= now() LIMIT 100
            );
            GET DIAGNOSTICS removed = ROW_COUNT; RETURN removed;
        END $$""")
    op.execute("REVOKE ALL ON FUNCTION public.securefin_cleanup_demo() FROM PUBLIC")
    op.execute("""DO $$ BEGIN
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='securefin_maintenance') THEN
            GRANT EXECUTE ON FUNCTION public.securefin_cleanup_demo() TO securefin_maintenance;
        END IF;
    END $$""")


def downgrade():
    op.execute("DROP FUNCTION public.securefin_cleanup_demo()")
