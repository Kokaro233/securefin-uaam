from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        CREATE FUNCTION public.securefin_cleanup() RETURNS integer
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
        DECLARE removed integer; total integer := 0;
        BEGIN
            DELETE FROM public.mfa_recovery_codes WHERE id IN (
                SELECT id FROM public.mfa_recovery_codes WHERE used_at < now() - interval '1 day' LIMIT 500
            );
            GET DIAGNOSTICS removed = ROW_COUNT; total := total + removed;
            DELETE FROM public.mail_jobs WHERE id IN (
                SELECT id FROM public.mail_jobs WHERE expires_at < now() - interval '1 day'
                AND (lease_until IS NULL OR lease_until <= now()) LIMIT 500
            );
            GET DIAGNOSTICS removed = ROW_COUNT; total := total + removed;
            DELETE FROM public.email_challenges WHERE challenge_id IN (
                SELECT c.challenge_id FROM public.email_challenges c WHERE c.expires_at < now() - interval '1 day'
                AND NOT EXISTS (SELECT 1 FROM public.mfa_credentials m WHERE m.enrollment_challenge_id = c.challenge_id)
                AND NOT EXISTS (SELECT 1 FROM public.mail_jobs j WHERE j.id = c.challenge_id) LIMIT 500
            );
            GET DIAGNOSTICS removed = ROW_COUNT; RETURN total + removed;
        END $$;
    """)
    op.execute("REVOKE ALL ON FUNCTION public.securefin_cleanup() FROM PUBLIC")
    op.execute("""DO $$ BEGIN
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'securefin_maintenance') THEN
            GRANT EXECUTE ON FUNCTION public.securefin_cleanup() TO securefin_maintenance;
        END IF;
    END $$""")


def downgrade():
    op.execute("DROP FUNCTION public.securefin_cleanup()")
