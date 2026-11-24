import hmac
import logging
from datetime import UTC, datetime, timedelta
from secrets import token_bytes

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import func, select

from app.modules.identity.models import EmailChallenge, MailJob, User


def cipher(auth):
    return AESGCM(hmac.digest(auth.challenges.key, b"securefin:mail-outbox", "sha256"))


def queue(db, auth, user, purpose, code, expiry, job_id):
    nonce = token_bytes(12)
    ciphertext = nonce + cipher(auth).encrypt(nonce, code.encode("ascii"), job_id.bytes)
    db.add(MailJob(id=job_id, user_id=user.id, purpose=purpose, ciphertext=ciphertext, expires_at=expiry))


async def deliver_one(auth):
    async with auth.database.transaction() as db:
        job = await db.scalar(select(MailJob).join(EmailChallenge, EmailChallenge.challenge_id == MailJob.id).where(
            EmailChallenge.consumed_at.is_(None),
            MailJob.attempts < 10, MailJob.delivered_at.is_(None), MailJob.next_attempt_at <= func.now(),
            MailJob.expires_at > datetime.now(UTC),
        ).order_by(MailJob.next_attempt_at, MailJob.id).with_for_update(of=MailJob, skip_locked=True).limit(1))
        if job is None:
            return False
        user = await db.get(User, job.user_id)
        if user is None:
            return False
        try:
            code = cipher(auth).decrypt(job.ciphertext[:12], job.ciphertext[12:], job.id.bytes).decode("ascii")
        except (InvalidTag, ValueError):
            job.attempts = 10
            logging.getLogger("securefin.mail").error("Mail task requires intervention %s", job.id)
            return True
        result = await auth.mailer.deliver(user.email_normalized, job.purpose, code, job.expires_at, job.id)
        job.attempts += 1
        if result is False:
            job.next_attempt_at = datetime.now(UTC) + timedelta(seconds=min(60, 2 ** min(job.attempts, 6)))
            if job.attempts == 10:
                logging.getLogger("securefin.mail").error("Mail retry limit reached for task %s", job.id)
        else:
            job.delivered_at = datetime.now(UTC)
    return True
