import hmac
from datetime import UTC, datetime, timedelta
from secrets import randbelow, token_urlsafe
from uuid import uuid4

from sqlalchemy import select, update

from app.modules.identity.models import EmailChallenge, User

EMAIL_OTP = "EMAIL_OTP"
RESET = "PASSWORD_RESET"
MFA_LOGIN = "MFA_LOGIN"
MFA_ENROLL = "MFA_ENROLL"
MFA_VERIFIED = "MFA_VERIFIED"
STEP_UP = "STEP_UP"
MFA_PURPOSES = (MFA_LOGIN, MFA_ENROLL, MFA_VERIFIED, STEP_UP)
COOLDOWN = timedelta(seconds=60)
LIFETIME = {EMAIL_OTP: 300, RESET: 900, MFA_LOGIN: 300, MFA_ENROLL: 300, MFA_VERIFIED: 60, STEP_UP: 60}


class Challenges:
    def __init__(self, key: bytes):
        self.key = key

    def digest(self, user, challenge_id, purpose, secret):
        value = f"{user.id}:{user.auth_version}:{challenge_id}:{purpose}:{secret}"
        return hmac.digest(self.key, value.encode(), "sha256").hex()

    async def invalidate(self, session, user_id, purposes, now):
        await session.execute(update(EmailChallenge).where(
            EmailChallenge.user_id == user_id,
            EmailChallenge.purpose.in_(purposes),
            EmailChallenge.consumed_at.is_(None),
        ).values(consumed_at=now))

    async def issue(self, session, user, purpose, *, cooldown=False, now=None, binding=None):
        # I rely on the callers locking the user row before they issue or consume a challenge.
        now = now or datetime.now(UTC)
        previous = await session.scalar(select(EmailChallenge).where(
            EmailChallenge.user_id == user.id, EmailChallenge.purpose == purpose,
        ).order_by(EmailChallenge.created_at.desc()).limit(1))
        if cooldown and previous and now - previous.created_at < COOLDOWN:
            return None
        await self.invalidate(session, user.id, (purpose,), now)
        challenge_id = uuid4()
        secret = token_urlsafe(32)
        if purpose == EMAIL_OTP:
            while True:
                secret = f"{randbelow(1_000_000):06d}"
                if not previous or not hmac.compare_digest(
                    self.digest(user, previous.challenge_id, purpose, secret), previous.otp_hmac,
                ):
                    break
        session.add(EmailChallenge(
            challenge_id=challenge_id, user_id=user.id, purpose=purpose,
            binding=binding, otp_hmac=self.digest(user, challenge_id, purpose, secret),
            created_at=now, expires_at=now + timedelta(seconds=LIFETIME[purpose]),
        ))
        return challenge_id, secret

    async def consume(self, session, user: User, purpose, secret, challenge_id=None):
        now = datetime.now(UTC)
        query = select(EmailChallenge).where(
            EmailChallenge.user_id == user.id,
            EmailChallenge.purpose == purpose,
            EmailChallenge.consumed_at.is_(None),
        )
        if challenge_id is not None:
            query = query.where(EmailChallenge.challenge_id == challenge_id)
        challenge = await session.scalar(query.order_by(EmailChallenge.created_at.desc()).limit(1))
        if not challenge or challenge.expires_at <= now or challenge.attempts >= 5:
            return False
        if purpose == EMAIL_OTP and challenge.created_at + timedelta(seconds=LIFETIME[EMAIL_OTP]) <= now:
            return False
        expected = self.digest(user, challenge.challenge_id, purpose, secret)
        if not hmac.compare_digest(expected, challenge.otp_hmac):
            challenge.attempts += 1
            return False
        challenge.consumed_at = now
        return True
