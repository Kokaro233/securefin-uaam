\set ON_ERROR_STOP on

BEGIN;
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'securefin_audit_worker') THEN
        CREATE ROLE securefin_audit_worker LOGIN;
    END IF;
END
$$;

GRANT CONNECT ON DATABASE :"DBNAME" TO securefin_audit_worker;
GRANT USAGE ON SCHEMA public TO securefin_audit_worker;
GRANT SELECT ON security_events, audit_outbox TO securefin_audit_worker;
GRANT UPDATE (delivery_state, attempts, next_attempt_at, lease_id, etag, version_id, archived_at, retain_until, retention_mode, archive_checksum)
    ON audit_outbox TO securefin_audit_worker;
GRANT USAGE ON SCHEMA audit_archive TO securefin_audit_worker;
GRANT SELECT, INSERT ON audit_archive.events TO securefin_audit_worker;
COMMIT;
