from contextlib import suppress
from datetime import UTC, datetime

from sqlalchemy.exc import SQLAlchemyError

from app.integrations.redis.sessions import SessionUnavailable
from app.modules.audit.service import record
from app.modules.email_verification.challenges import MFA_VERIFIED
from app.modules.identity.models import User


class Sessions:
    def __init__(self, mfa, tokens, store):
        self.mfa, self.tokens, self.store = mfa, tokens, store
        self.database = mfa.auth.database

    async def exchange(self, challenge_id, ticket, request_id=None):
        async with self.database.transaction() as session:
            bound = await self.mfa.bind(session, challenge_id, ticket, MFA_VERIFIED)
            if not bound:
                return None
            user, challenge = bound
            token, claims = await self.tokens.issue(user)
            now = datetime.now(UTC)
            if now >= challenge.expires_at:
                return None
            challenge.consumed_at = now
            await record(session, request_id, "SESSION_ISSUED", user.id, subject_id=user.id, result="APPROVED")
        # I commit the consumption before enabling the bearer token. If the Redis write fails, the user just has to sign in again.
        owner = f"{claims['sub']}:{claims['auth_version']}"
        try:
            await self.store.create(claims["jti"], token, claims["exp"], owner)
        except SessionUnavailable:
            await self.session_event(request_id, user.id, "SESSION_ISSUED", result="FAILED")
            raise
        try:
            await self.session_event(request_id, user.id, "SESSION_ISSUED")
        except SQLAlchemyError:
            with suppress(SessionUnavailable):
                await self.store.revoke_owned(owner, [claims["jti"]])
            raise
        return {"token": token, "expires_at": claims["exp"]}

    async def current(self, token):
        verified = self.tokens.verify(token)
        if verified is None:
            return None
        user_id, claims = verified
        if not await self.store.contains(claims["jti"], token):
            return None
        async with self.database.transaction() as session:
            user = await session.get(User, user_id)
            if (
                user and user.status == "ACTIVE" and user.email_verified
                and user.role == claims["role"] and user.auth_version == claims["auth_version"]
            ):
                return user
        return None

    async def session_event(self, request_id, user_id, action, *, result="SUCCESS", count=None):
        async with self.database.transaction() as session:
            user = await session.get(User, user_id, with_for_update=True)
            await record(session, request_id, action, user.id if user else None,
                         subject_id=user_id, result=result, session_count=count)

    async def revoke(self, request_id, user_id, ids, owner):
        if not ids:
            return
        await self.session_event(request_id, user_id, "SESSION_REVOKED", result="REQUESTED", count=len(ids))
        try:
            count = await self.store.revoke_owned(owner, ids)
        except SessionUnavailable:
            await self.session_event(request_id, user_id, "SESSION_REVOKED", result="FAILED")
            raise
        await self.session_event(request_id, user_id, "SESSION_REVOKED", count=count)

    async def logout(self, token, request_id=None):
        verified = self.tokens.verify(token)
        if verified is not None:
            user_id, claims = verified
            owner = f"{claims['sub']}:{claims['auth_version']}"
            await self.revoke(request_id, user_id, [claims["jti"]], owner)
