import asyncio
import hmac
import logging
import re
from base64 import b64encode
from hashlib import pbkdf2_hmac, sha256
from os import environ
from secrets import token_bytes

import asyncpg
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from alembic import command
from app.deployment import secret
from app.integrations.database.session import Database, database_ssl, database_url

log = logging.getLogger("securefin.migration")
ROLES = {
    "securefin_migration": "MIGRATION_DB_PASSWORD",
    "securefin_runtime": "API_DB_PASSWORD",
    "securefin_audit_worker": "AUDIT_DB_PASSWORD",
    "securefin_maintenance": "MAINTENANCE_DB_PASSWORD",
}


def scram(password):
    salt = token_bytes(16)
    salted = pbkdf2_hmac("sha256", password.encode("ascii"), salt, 4096)
    client_key = hmac.digest(salted, b"Client Key", "sha256")
    stored_key = b64encode(sha256(client_key).digest()).decode("ascii")
    server_key = b64encode(hmac.digest(salted, b"Server Key", "sha256")).decode("ascii")
    return f"SCRAM-SHA-256$4096:{b64encode(salt).decode('ascii')}${stored_key}:{server_key}"


async def setup():
    if environ["DATABASE_NAME"] != "securefin":
        raise ValueError("Configure a private SecureFin database")
    passwords = {role: secret(var) for role, var in ROLES.items()}
    if not all(re.fullmatch(r"[A-Za-z0-9]{32,128}", value) for value in passwords.values()):
        raise ValueError("Database roles require separate generated alphanumeric credentials")
    if len(set(passwords.values())) != len(ROLES):
        raise ValueError("Database role credentials must be distinct")

    db = await asyncpg.connect(
        host=environ["DATABASE_HOST"], database="securefin", user=environ["DB_ADMIN_USER"],
        password=secret("DB_ADMIN_PASSWORD"), ssl=database_ssl(), timeout=8, command_timeout=15,
    )
    try:
        if not await db.fetchval("SELECT pg_try_advisory_lock(523927105)"):
            raise ValueError("Another SecureFin migration task is running")
        async with db.transaction():
            for role, password in passwords.items():
                exists = await db.fetchval("SELECT 1 FROM pg_roles WHERE rolname = $1", role)
                change = "ALTER" if exists else "CREATE"
                # Role DDL can't take bind parameters, so I send the SCRAM verifier and a fixed role name instead.
                await db.execute(f"{change} ROLE {role} LOGIN PASSWORD '{scram(password)}'")
            await db.execute("""
                REVOKE CONNECT, TEMPORARY ON DATABASE securefin FROM PUBLIC;
                REVOKE ALL ON SCHEMA public FROM PUBLIC;
                GRANT CONNECT ON DATABASE securefin TO securefin_migration, securefin_runtime, securefin_audit_worker, securefin_maintenance;
                GRANT CREATE ON DATABASE securefin TO securefin_migration;
                GRANT USAGE, CREATE ON SCHEMA public TO securefin_migration;
                GRANT USAGE ON SCHEMA public TO securefin_runtime, securefin_audit_worker, securefin_maintenance;
            """)
        environ["DATABASE_USER"] = "securefin_migration"
        environ.pop("DATABASE_PASSWORD_FILE", None)
        environ["DATABASE_PASSWORD"] = passwords["securefin_migration"]
        await asyncio.to_thread(command.upgrade, Config("alembic.ini"), "head")
        await grant_audit_access()
    finally:
        await db.close()


async def grant_audit_access():
    db = Database(database_url())
    try:
        async with db.transaction() as session:
            await session.execute(text("GRANT SELECT ON security_events, audit_outbox TO securefin_audit_worker"))
            await session.execute(text("GRANT USAGE ON SCHEMA audit_archive TO securefin_audit_worker"))
            await session.execute(text("GRANT SELECT, INSERT ON audit_archive.events TO securefin_audit_worker"))
            await session.execute(text("""
                GRANT UPDATE (delivery_state, attempts, next_attempt_at, lease_id, etag, version_id,
                              archived_at, retain_until, retention_mode, archive_checksum) ON audit_outbox TO securefin_audit_worker
            """))
    finally:
        await db.close()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        asyncio.run(setup())
    except (asyncpg.PostgresError, SQLAlchemyError, OSError, ValueError, KeyError) as exc:
        log.error("Database setup failed (%s)", type(exc).__name__)
        raise SystemExit(1) from None
    log.info("Database roles and migrations are ready")
