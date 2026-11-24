import asyncio
from datetime import UTC, datetime, timedelta
from os import environ
from secrets import token_bytes
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.integrations.database.session import Database
from app.modules.audit.service import record
from app.modules.email_verification.challenges import EMAIL_OTP, Challenges
from app.modules.email_verification.delivery import deliver_one, queue
from app.modules.identity.models import (
    EmailChallenge,
    MailJob,
    MfaCredential,
    MfaRecoveryCode,
    SecurityEvent,
    User,
)
from app.workers.cleanup import cleanup
from app.workers.mail_delivery import Delivery


def test_mail_failure_preserves_encrypted_task_and_retry_completes():
    url = environ.get("MIGRATION_DATABASE_URL")
    if not url:
        pytest.skip("Run the isolated backend fixture")

    class Mailer:
        def __init__(self):
            self.calls = 0

        async def deliver(self, address, purpose, code, expiry, job_id):
            self.calls += 1
            assert purpose == EMAIL_OTP and code.isdecimal() and len(code) == 6
            return self.calls > 1

    async def check():
        database, mailer = Database(url), Mailer()
        delivery = Delivery(database, Challenges(token_bytes(32)), mailer)
        try:
            async with database.transaction() as db:
                user = User(email_normalized=f"mail-{uuid4().hex}@example.org", full_name="Mail Fixture", password_hash="unused")
                db.add(user)
                await db.flush()
                cid, code = await delivery.challenges.issue(db, user, EMAIL_OTP)
                queue(db, delivery, user, EMAIL_OTP, code, datetime.now(UTC) + timedelta(minutes=5), cid)
                await db.flush()
                job = await db.get(MailJob, cid)
                job.next_attempt_at = datetime(2000, 1, 1, tzinfo=UTC)
                encrypted = job.ciphertext
                assert code.encode() not in encrypted
            assert await deliver_one(delivery)
            async with database.transaction() as db:
                job = await db.get(MailJob, cid)
                assert job.attempts == 1 and job.delivered_at is None and job.ciphertext == encrypted
                assert job.next_attempt_at > datetime.now(UTC)
                job.next_attempt_at = datetime(2000, 1, 1, tzinfo=UTC)
            # I make a new delivery context to act like a restarted worker that still has the same saved encryption key.
            restarted = Delivery(database, Challenges(delivery.challenges.key), mailer)
            assert await deliver_one(restarted)
            async with database.transaction() as db:
                job = await db.get(MailJob, cid)
                assert job.attempts == 2 and job.delivered_at is not None and mailer.calls == 2
        finally:
            await database.close()

    asyncio.run(check())


def test_cleanup_preserves_active_enrollment_and_audit():
    url = environ.get("MIGRATION_DATABASE_URL")
    if not url:
        pytest.skip("Run the isolated backend fixture")

    async def check():
        database = Database(url)
        old, future = datetime.now(UTC) - timedelta(days=2), datetime.now(UTC) + timedelta(minutes=5)
        expired_id, active_id, referenced_id, request_id = (uuid4() for _ in range(4))
        try:
            async with database.transaction() as db:
                user = User(email_normalized=f"cleanup-{uuid4().hex}@example.org", full_name="Cleanup Fixture", password_hash="unused")
                db.add(user)
                await db.flush()
                db.add_all(EmailChallenge(challenge_id=cid, user_id=user.id, otp_hmac="0" * 64,
                                          purpose=EMAIL_OTP, expires_at=expiry)
                           for cid, expiry in ((expired_id, old), (active_id, future), (referenced_id, old)))
                await db.flush()
                db.add(MfaCredential(user_id=user.id, key_version="fixture", encrypted_totp_secret=b"fixture",
                                     enrollment_challenge_id=referenced_id))
                db.add_all(MailJob(id=cid, user_id=user.id, purpose=EMAIL_OTP, ciphertext=b"fixture", expires_at=expiry)
                           for cid, expiry in ((expired_id, old), (active_id, future)))
                used = MfaRecoveryCode(user_id=user.id, code_hash="old", used_at=old)
                unused = MfaRecoveryCode(user_id=user.id, code_hash="unused")
                db.add_all([used, unused])
                await record(db, request_id, "CLEANUP_FIXTURE")
            await cleanup()
            async with database.transaction() as db:
                assert await db.get(EmailChallenge, expired_id) is None
                assert await db.get(EmailChallenge, active_id) is not None
                assert await db.get(EmailChallenge, referenced_id) is not None
                assert await db.get(MailJob, expired_id) is None and await db.get(MailJob, active_id) is not None
                assert await db.get(MfaRecoveryCode, used.id) is None and await db.get(MfaRecoveryCode, unused.id) is not None
                assert await db.scalar(select(SecurityEvent.event_id).where(SecurityEvent.request_id == request_id)) is not None
        finally:
            await database.close()

    asyncio.run(check())


def test_mail_claims_release_locks_and_reject_stale_acknowledgements():
    url = environ.get('MIGRATION_DATABASE_URL')
    if not url:
        pytest.skip('Run the isolated backend fixture')
    from sqlalchemy import update

    from app.modules.email_verification.delivery import claim, deliver_task, finish

    class Mailer:
        calls = 0

        async def deliver(self, *_):
            self.calls += 1
            return True

    async def check():
        database = Database(url)
        mailer = Mailer()
        delivery = Delivery(database, Challenges(token_bytes(32)), mailer)
        try:
            address = f'lease-{uuid4().hex}@example.org'
            async with database.transaction() as db:
                user = User(email_normalized=address, full_name='Lease Fixture', password_hash='unused')
                db.add(user)
                await db.flush()
                cid, code = await delivery.challenges.issue(db, user, EMAIL_OTP)
                queue(db, delivery, user, EMAIL_OTP, code, datetime.now(UTC) + timedelta(minutes=5), cid)
            claimed = await asyncio.gather(claim(delivery, address), claim(delivery, address))
            tasks = [task for task in claimed if task]
            assert len(tasks) == 1 and tasks[0].attempts == 1
            first = tasks[0]
            async with database.transaction() as db:
                await db.execute(update(MailJob).where(MailJob.id == cid).values(lease_until=datetime.now(UTC) - timedelta(seconds=1)))
            second = await claim(delivery, address)
            assert second and second.lease_id != first.lease_id and second.attempts == 2
            await finish(delivery, first, delivered=True)
            async with database.transaction() as db:
                row = await db.get(MailJob, cid)
                assert row.delivered_at is None and row.lease_id == second.lease_id
            await deliver_task(delivery, first)
            assert mailer.calls == 0
            await deliver_task(delivery, second)
            assert mailer.calls == 1
            async with database.transaction() as db:
                row = await db.get(MailJob, cid)
                assert row.delivered_at is not None and row.lease_id is None
            assert await claim(delivery, address) is None
        finally:
            await database.close()

    asyncio.run(check())


def test_maintenance_account_cannot_modify_users_audit_or_schema():
    url = environ.get('MAINTENANCE_DATABASE_URL')
    if not url:
        pytest.skip('Run the isolated backend fixture')
    from sqlalchemy import text
    from sqlalchemy.exc import DBAPIError

    async def check():
        database = Database(url)
        try:
            async with database.transaction() as db:
                assert isinstance(await db.scalar(text('SELECT public.securefin_cleanup()')), int)
            for statement in (
                'SELECT password_hash FROM users',
                "UPDATE users SET role = 'System_Admin' WHERE false",
                'DELETE FROM security_events WHERE false',
                'DELETE FROM audit_outbox WHERE false',
                'DELETE FROM email_challenges WHERE false',
                'CREATE TABLE public.unwanted_maintenance_table (id int)',
            ):
                with pytest.raises(DBAPIError) as error:
                    async with database.transaction() as db:
                        await db.execute(text(statement))
                assert error.value.orig.sqlstate == '42501'
        finally:
            await database.close()

    asyncio.run(check())
