import asyncio
import logging
from contextlib import closing
from datetime import timedelta
from os import environ
from time import monotonic
from typing import NamedTuple
from uuid import UUID, uuid4

from botocore.exceptions import BotoCoreError, ClientError
from sqlalchemy import func, select, update
from sqlalchemy.exc import SQLAlchemyError

from app.integrations.database.session import Database, database_url
from app.integrations.storage.audit import Archive, ArchiveUnverified
from app.modules.audit.service import digest, legacy_payload
from app.modules.identity.models import AuditOutbox, SecurityEvent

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
        ).values(lease_id=None, **values))
        if not result.rowcount:
            log.warning("Audit delivery lease changed for event %s", job.event_id)


async def deliver(database, archive, job):
    try:
        if digest(job.payload) != job.payload_hash:
            raise ArchiveUnverified
        receipt = await asyncio.to_thread(archive.write, job.event_id, job.payload, job.payload_hash)
    except (ArchiveUnverified, BotoCoreError, ClientError) as exc:
        delay = timedelta(seconds=min(3600, 5 * 2 ** min(job.attempts - 1, 10)))
        log.warning("Audit delivery failed for event %s, attempt %s (%s)",
                    job.event_id, job.attempts, type(exc).__name__)
        await finish(database, job, delivery_state="FAILED", next_attempt_at=func.now() + delay)
    else:
        await finish(database, job, delivery_state="DELIVERED", archived_at=func.now(),
                     etag=receipt.etag, version_id=receipt.version_id, retain_until=receipt.retain_until)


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
            if job is None:
                await asyncio.sleep(2)
            else:
                await deliver(database, archive, job)
        except (SQLAlchemyError, OSError) as exc:
            log.warning("Audit queue unavailable (%s)", type(exc).__name__)
            await asyncio.sleep(5)


async def main():
    archive = Archive(environ["AUDIT_S3_BUCKET"], environ["AUDIT_S3_OWNER"], environ["AWS_REGION"])
    with closing(archive.s3):
        await asyncio.to_thread(archive.check_bucket)
        url = database_url("AUDIT_DATABASE_URL")
        if not url:
            raise ValueError("Configure the audit database URL")
        database = Database(url)
        try:
            await run(database, archive)
        finally:
            await database.close()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        asyncio.run(main())
    except (ArchiveUnverified, BotoCoreError, ClientError, KeyError, ValueError) as exc:
        log.error("Audit worker could not start (%s)", type(exc).__name__)
        raise SystemExit(1) from None
