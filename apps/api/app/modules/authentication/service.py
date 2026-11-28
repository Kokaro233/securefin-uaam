from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe

from anyio import CapacityLimiter, WouldBlock
from anyio.to_thread import run_sync
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from starlette.exceptions import HTTPException

from app.modules.audit.service import record
from app.modules.email_verification.challenges import (
    EMAIL_OTP,
    LIFETIME,
    MFA_ENROLL,
    MFA_LOGIN,
    MFA_PURPOSES,
    MFA_VERIFIED,
    RESET,
    Challenges,
)
from app.modules.email_verification.delivery import queue
from app.modules.identity.models import User

PENDING = "PENDING_EMAIL"
ENROLL = "MFA_ENROLLMENT_REQUIRED"
VERIFIED = (ENROLL, "ACTIVE")


class Authentication:
    def __init__(self, database, limiter, mailer, key):
        self.database, self.limiter, self.mailer = database, limiter, mailer
        self.challenges = Challenges(key)
        self.hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
        self.slots = CapacityLimiter(2)
        self.dummy_hash = self.hasher.hash(token_urlsafe(32))

    def verify(self, encoded, password):
        try:
            return self.hasher.verify(encoded, password)
        except (InvalidHashError, VerificationError):
            return False

    async def password_work(self, function, *args):
        try:
            self.slots.acquire_nowait()
        except WouldBlock:
            raise HTTPException(503, headers={"Retry-After": "1"}) from None
        try:
            return await run_sync(function, *args)
        finally:
            self.slots.release()

    async def locked_user(self, session, email):
        return await session.scalar(select(User).where(User.email_normalized == email).with_for_update())

    async def email_challenge(self, session, user, purpose, *, cooldown=False):
        now = datetime.now(UTC)
        issued = await self.challenges.issue(session, user, purpose, cooldown=cooldown, now=now)
        if issued:
            expiry = now + timedelta(seconds=LIFETIME[purpose])
            queue(session, self, user, purpose, issued[1], expiry, issued[0])
            return expiry, issued[1]
        return None

    async def register(self, email, full_name):
        async with self.database.transaction() as session:
            user = await session.scalar(insert(User).values(
                email_normalized=email, full_name=full_name, password_hash=self.dummy_hash,
            ).on_conflict_do_nothing(index_elements=[User.email_normalized]).returning(User))
            if user is not None:
                return await self.email_challenge(session, user, EMAIL_OTP)
            user = await self.locked_user(session, email)
            if user and user.status == PENDING and not user.email_verified:
                return await self.email_challenge(session, user, EMAIL_OTP, cooldown=True)
        return None

    async def request_email(self, email, purpose):
        async with self.database.transaction() as session:
            user = await self.locked_user(session, email)
            allowed = (PENDING,) if purpose == EMAIL_OTP else VERIFIED
            if user and user.status in allowed and user.email_verified == (purpose == RESET):
                return await self.email_challenge(session, user, purpose, cooldown=True)
        return None

    async def verify_email(self, email, code, password, request_id=None):
        async with self.database.transaction() as session:
            user = await self.locked_user(session, email)
            if not user or user.status != PENDING:
                return False
            if not await self.challenges.consume(session, user, EMAIL_OTP, code):
                return False
            # I only set the real password after the user proves they own the mailbox.
            user.password_hash = await self.password_work(self.hasher.hash, password)
            user.password_changed_at = datetime.now(UTC)
            user.email_verified, user.status = True, ENROLL
            await record(session, request_id, "EMAIL_VERIFIED", user.id, subject_id=user.id)
        return True

    async def login(self, email, password, request_id=None):
        async with self.database.transaction() as session:
            user = await session.scalar(select(User).where(User.email_normalized == email))
            subject = user.id if user is not None else None
            eligible = user is not None and user.email_verified and user.status in VERIFIED
            encoded = user.password_hash if eligible else self.dummy_hash
            version = user.auth_version if eligible else None
        if not await self.password_work(self.verify, encoded, password) or not eligible:
            await self.failed(subject, request_id)
            return None
        async with self.database.transaction() as session:
            user = await self.locked_user(session, email)
            if (not user or not user.email_verified or user.status not in VERIFIED
                    or user.auth_version != version or user.password_hash != encoded):
                return None
            if self.hasher.check_needs_rehash(encoded):
                user.password_hash = await self.password_work(self.hasher.hash, password)
                await session.flush()
                await session.refresh(user)
            purpose = MFA_ENROLL if user.status == ENROLL else MFA_LOGIN
            await self.challenges.invalidate(session, user.id, (MFA_VERIFIED,), datetime.now(UTC))
            challenge_id, ticket = await self.challenges.issue(session, user, purpose)
            await record(session, request_id, "PASSWORD_VERIFIED", user.id, subject_id=user.id)
            return {"status": "MFA_PENDING", "purpose": purpose, "challenge_id": challenge_id, "ticket": ticket}

    async def failed(self, subject_id, request_id):
        # I also record failed sign-ins, so repeated password guessing shows up in the audit log.
        async with self.database.transaction() as session:
            await record(session, request_id, "LOGIN_FAILED", subject_id=subject_id, result="DENIED", operation="password")

    async def reset(self, email, token, password, request_id=None):
        encoded = await self.password_work(self.hasher.hash, password)
        async with self.database.transaction() as session:
            user = await self.locked_user(session, email)
            if not user or not user.email_verified or user.status not in VERIFIED:
                return False
            if not await self.challenges.consume(session, user, RESET, token):
                return False
            now = datetime.now(UTC)
            user.password_hash, user.password_changed_at = encoded, now
            user.auth_version += 1
            await self.challenges.invalidate(session, user.id, MFA_PURPOSES, now)
            await record(session, request_id, "PASSWORD_RESET", user.id, subject_id=user.id)
        return True
