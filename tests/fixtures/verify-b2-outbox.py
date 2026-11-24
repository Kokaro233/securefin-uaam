import asyncio
import json
from datetime import UTC, datetime
from os import environ
from pathlib import Path
from uuid import uuid4

from botocore.exceptions import EndpointConnectionError
from sqlalchemy import func, select, update

from app.integrations.database.session import Database
from app.integrations.storage.backblaze import BackblazeArchive
from app.integrations.storage.postgres_audit import Archive
from app.modules.audit.service import record
from app.modules.identity.models import AuditOutbox, SecurityEvent
from app.workers.audit_delivery import claim, deliver


async def verify():
    runtime = Database(environ["M1_TEST_DATABASE_URL"])
    worker = Database(environ["AUDIT_TEST_DATABASE_URL"])
    migration = Database(environ["MIGRATION_DATABASE_URL"])
    archive = BackblazeArchive(
        environ["B2_ENDPOINT"], environ["B2_BUCKET"], environ["B2_REGION"],
        int(environ["B2_RETENTION_DAYS"]), environ["B2_KEY_ID"], environ["B2_APPLICATION_KEY"],
    )
    try:
        # I keep the unrelated fixture events in the local development adapter.
        while (job := await claim(worker)) is not None:
            await deliver(worker, Archive(worker), job)
        request_id = uuid4()
        async with runtime.transaction() as db:
            await record(db, request_id, "B2_OUTBOX_ACCEPTANCE")
        async with runtime.transaction() as db:
            event_id = await db.scalar(select(SecurityEvent.event_id).where(SecurityEvent.request_id == request_id))
        claims = await asyncio.gather(claim(worker), claim(worker))
        jobs = [job for job in claims if job is not None]
        assert len(jobs) == 1 and jobs[0].event_id == event_id
        first = jobs[0]

        class OfflineArchive:
            async def write(self, *_):
                raise EndpointConnectionError(endpoint_url="https://unavailable.invalid")

        await deliver(worker, OfflineArchive(), first)
        async with worker.transaction() as db:
            failed = await db.scalar(select(AuditOutbox).where(AuditOutbox.event_id == event_id))
            assert failed.delivery_state == "FAILED" and failed.archived_at is None
            assert failed.payload == first.payload and failed.payload_hash == first.payload_hash
            assert failed.next_attempt_at > datetime.now(UTC)
        # I only move this throwaway fixture's retry clock forward.
        async with migration.transaction() as db:
            await db.execute(update(AuditOutbox).where(AuditOutbox.event_id == event_id)
                             .values(next_attempt_at=func.now()))
        retried = await claim(worker)
        assert retried.event_id == event_id and retried.attempts == 2
        assert retried.lease_id != first.lease_id
        await deliver(worker, archive, retried)
        async with worker.transaction() as db:
            saved = await db.scalar(select(AuditOutbox).where(AuditOutbox.event_id == event_id))
            assert saved.delivery_state == "DELIVERED" and saved.archived_at is not None
            assert saved.retention_mode == "COMPLIANCE" and saved.archive_checksum == first.payload_hash
            assert saved.version_id and saved.etag and saved.retain_until
        repeated = await archive.write(first.event_id, first.payload, first.payload_hash)
        assert repeated.version_id == saved.version_id
        evidence = {"event_id": str(event_id), "request_id": str(request_id),
                    "version_id": saved.version_id, "sha256": saved.archive_checksum,
                    "retention_mode": saved.retention_mode, "retain_until": saved.retain_until.isoformat(),
                    "attempts": saved.attempts, "concurrent_claims": len(jobs),
                    "failed_delivery_preserved": True, "retry_delivered": True,
                    "repeat_version_unchanged": True}
        Path(environ.get("B2_OUTBOX_EVIDENCE", "/private/tmp/securefin-b2-outbox.json")).write_text(
            json.dumps(evidence, indent=2) + "\n")
        print("B2 outbox acceptance passed: claim, failure, retry, receipt and idempotency.")
    finally:
        archive.close()
        await runtime.close()
        await worker.close()
        await migration.close()


asyncio.run(verify())
