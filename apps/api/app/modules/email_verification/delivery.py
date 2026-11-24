import hmac
import logging
from datetime import datetime, timedelta
from secrets import token_bytes
from typing import NamedTuple
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import func, or_, select, update

from app.modules.identity.models import EmailChallenge, MailJob, User

log = logging.getLogger("securefin.mail")
LEASE = timedelta(seconds=30)


class MailTask(NamedTuple):
    id: UUID
    lease_id: UUID
    address: str
    purpose: str
    ciphertext: bytes
    expiry: datetime
    attempts: int


def cipher(auth):
    return AESGCM(hmac.digest(auth.challenges.key, b"securefin:mail-outbox", "sha256"))


def queue(db, auth, user, purpose, code, expiry, job_id):
    nonce = token_bytes(12)
    ciphertext = nonce + cipher(auth).encrypt(nonce, code.encode("ascii"), job_id.bytes)
    db.add(MailJob(id=job_id, user_id=user.id, purpose=purpose, ciphertext=ciphertext, expires_at=expiry))


async def claim(auth, address=None):
    async with auth.database.transaction() as db:
        row = (await db.execute(select(MailJob, User.email_normalized)
            .join(EmailChallenge, EmailChallenge.challenge_id == MailJob.id)
            .join(User, User.id == MailJob.user_id).where(
                EmailChallenge.consumed_at.is_(None), EmailChallenge.expires_at > func.now(),
                MailJob.attempts < 10, MailJob.delivered_at.is_(None), MailJob.next_attempt_at <= func.now(),
                MailJob.expires_at > func.now(),
                or_(MailJob.lease_until.is_(None), MailJob.lease_until <= func.now()),
                User.email_normalized == address if address else True,
            ).order_by(MailJob.next_attempt_at, MailJob.id)
            .with_for_update(of=MailJob, skip_locked=True).limit(1))).one_or_none()
        if row is None:
            return None
        job, address = row
        job.lease_id = uuid4()
        job.lease_until = func.now() + LEASE
        job.attempts += 1
        return MailTask(job.id, job.lease_id, address, job.purpose, job.ciphertext, job.expires_at, job.attempts)


async def finish(auth, task, *, delivered=False, invalid=False):
    values = {"lease_id": None, "lease_until": None}
    if delivered:
        values["delivered_at"] = func.now()
    else:
        values["next_attempt_at"] = func.now() + timedelta(seconds=min(60, 2 ** min(task.attempts, 6)))
    if invalid:
        values["attempts"] = 10
    async with auth.database.transaction() as db:
        result = await db.execute(update(MailJob).where(
            MailJob.id == task.id, MailJob.lease_id == task.lease_id,
            MailJob.lease_until > func.now(),
        ).values(**values))
        if not result.rowcount:
            log.warning("Mail delivery lease changed for task %s", task.id)


async def deliver_task(auth, task):
    # I check again after claiming, because a resend might have invalidated the challenge in between.
    async with auth.database.transaction() as db:
        current = await db.scalar(select(MailJob.id).join(EmailChallenge, EmailChallenge.challenge_id == MailJob.id).where(
            MailJob.id == task.id, MailJob.lease_id == task.lease_id, MailJob.lease_until > func.now(),
            MailJob.expires_at > func.now(), EmailChallenge.consumed_at.is_(None), EmailChallenge.expires_at > func.now(),
        ))
    if current is None:
        await finish(auth, task)
        return
    try:
        code = cipher(auth).decrypt(task.ciphertext[:12], task.ciphertext[12:], task.id.bytes).decode("ascii")
    except (InvalidTag, ValueError):
        log.error("Mail task requires intervention %s", task.id)
        await finish(auth, task, invalid=True)
        return
    result = await auth.mailer.deliver(task.address, task.purpose, code, task.expiry, task.id)
    if result is False and task.attempts >= 10:
        log.error("Mail retry limit reached for task %s", task.id)
    await finish(auth, task, delivered=result is not False)


async def deliver_one(auth, address=None):
    task = await claim(auth, address)
    if task is None:
        return False
    await deliver_task(auth, task)
    return True
