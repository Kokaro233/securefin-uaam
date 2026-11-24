import asyncio
import logging
from datetime import timedelta
from os import environ
from time import monotonic
from typing import NamedTuple
from uuid import UUID, uuid4

from botocore.exceptions import BotoCoreError, ClientError
from sqlalchemy import func, select, update
from sqlalchemy.exc import SQLAlchemyError

from app.deployment import deployed, secret
from app.integrations.database.session import Database, database_url
from app.integrations.storage.backblaze import BackblazeArchive, Receipt
from app.integrations.storage.postgres_audit import Archive, ArchiveUnverified
from app.modules.audit.service import digest, legacy_payload
from app.modules.identity.models import AuditOutbox, SecurityEvent
from app.workers.health import heartbeat

log = logging.getLogger("securefin.audit")
LEASE = timedelta(seconds=90)
BACKLOG_AGE = timedelta(minutes=5)


class Job(NamedTuple):
    id: UUID
    event_id: UUID
    lease_id: UUID
    payload: str
    payload_hash: str
    attempts: int


async def claim(database):
    async with database.transaction() as session:
        row = (await session.execute(
            select(AuditOutbox, SecurityEvent).join(SecurityEvent, SecurityEvent.event_id == AuditOutbox.event_id)
            .where(AuditOutbox.delivery_state != "DELIVERED", AuditOutbox.next_attempt_at <= func.now())
            .order_by(AuditOutbox.next_attempt_at, AuditOutbox.id).limit(1)
            .with_for_update(of=AuditOutbox, skip_locked=True)
        )).one_or_none()
        if row is None:
            return None
        item, event = row
        item.lease_id = uuid4()
        item.attempts += 1
        item.next_attempt_at = func.now() + LEASE
        payload = item.payload if item.payload is not None else legacy_payload(event)
        return Job(item.id, item.event_id, item.lease_id, payload, item.payload_hash, item.attempts)


async def finish(database, job, **values):
    async with database.transaction() as session:
        result = await session.execute(update(AuditOutbox).where(
            AuditOutbox.id == job.id, AuditOutbox.lease_id == job.lease_id,
            AuditOutbox.next_attempt_at > func.now(),
        ).values(lease_id=None, **values))
        if not result.rowcount:
            log.warning("Audit delivery lease changed for event %s", job.event_id)


async def deliver(database, archive, job):
    async with database.transaction() as session:
        current = await session.scalar(select(AuditOutbox.id).where(
            AuditOutbox.id == job.id, AuditOutbox.lease_id == job.lease_id,
            AuditOutbox.next_attempt_at > func.now(), AuditOutbox.delivery_state != "DELIVERED",
        ))
    if current is None:
        log.warning("Expired audit delivery skipped for event %s", job.event_id)
        return
    try:
        if digest(job.payload) != job.payload_hash:
            raise ArchiveUnverified
        stored_at = await archive.write(job.event_id, job.payload, job.payload_hash)
    except (ArchiveUnverified, SQLAlchemyError, BotoCoreError, ClientError, ValueError, KeyError) as exc:
        delay = timedelta(seconds=min(3600, 5 * 2 ** min(job.attempts - 1, 10)))
        if job.attempts >= 10:
            log.error("Audit delivery requires intervention for event %s", job.event_id)
        log.warning("Audit delivery failed for event %s, attempt %s (%s)",
                    job.event_id, job.attempts, type(exc).__name__)
        await finish(database, job, delivery_state="FAILED", next_attempt_at=func.now() + delay)
    else:
        if isinstance(stored_at, Receipt):
            log.info("Audit storage receipt event=%s version=%s sha256=%s retain_until=%s",
                     job.event_id, stored_at.version_id, stored_at.checksum, stored_at.retain_until.isoformat())
            await finish(database, job, delivery_state="DELIVERED", archived_at=func.now(),
                         etag=stored_at.etag, version_id=stored_at.version_id,
                         archive_checksum=stored_at.checksum, retention_mode=stored_at.mode,
                         retain_until=stored_at.retain_until)
        else:
            await finish(database, job, delivery_state="DELIVERED", archived_at=stored_at,
                         etag=job.payload_hash, version_id=f"pg:{job.event_id}", retain_until=None)


async def check_backlog(database):
    async with database.transaction() as session:
        delayed = await session.scalar(
            select(AuditOutbox.event_id).join(SecurityEvent, SecurityEvent.event_id == AuditOutbox.event_id)
            .where(AuditOutbox.delivery_state != "DELIVERED", SecurityEvent.occurred_at < func.now() - BACKLOG_AGE)
            .limit(1)
        )
    if delayed is not None:
        log.warning("Audit backlog over five minutes")


async def run(database, archive):
    next_check = 0
    while True:
        try:
            if monotonic() >= next_check:
                await check_backlog(database)
                next_check = monotonic() + 60
            job = await claim(database)
            heartbeat("audit")
            if job is None:
                await asyncio.sleep(2)
            else:
                await deliver(database, archive, job)
        except (SQLAlchemyError, OSError) as exc:
            log.warning("Audit queue unavailable (%s)", type(exc).__name__)
            await asyncio.sleep(5)


async def main():
    url = database_url("AUDIT_DATABASE_URL")
    if not url:
        raise ValueError("Configure the audit database URL")
    database = Database(url)
    archive = None
    try:
        backend = environ.get("AUDIT_BACKEND", "postgres")
        if backend == "b2":
            archive = BackblazeArchive(
                environ["B2_ENDPOINT"], environ["B2_BUCKET"], environ["B2_REGION"],
                int(environ["B2_RETENTION_DAYS"]), secret("B2_KEY_ID"), secret("B2_APPLICATION_KEY"),
            )
        elif backend == "postgres" and not deployed():
            archive = Archive(database)
        else:
            raise ValueError("Deployed audit workers require Backblaze Object Lock")
        await run(database, archive)
    finally:
        if isinstance(archive, BackblazeArchive):
            archive.close()
        await database.close()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        asyncio.run(main())
    except (KeyError, OSError, ValueError) as exc:
        log.error("Audit worker could not start (%s)", type(exc).__name__)
        raise SystemExit(1) from None
