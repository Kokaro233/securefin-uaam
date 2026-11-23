from datetime import UTC, datetime

from app.modules.email_verification.challenges import MFA_VERIFIED
from app.modules.identity.models import User


class Sessions:
    def __init__(self, mfa, tokens, store):
        self.mfa, self.tokens, self.store = mfa, tokens, store
        self.database = mfa.auth.database

    async def exchange(self, challenge_id, ticket):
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
        # I commit the consumption before enabling the bearer token. If the Redis write fails, the user just has to sign in again.
        owner = f"{claims['sub']}:{claims['auth_version']}"
        await self.store.create(claims["jti"], token, claims["exp"], owner)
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

    async def logout(self, token):
        verified = self.tokens.verify(token)
        if verified is not None:
            _, claims = verified
            await self.store.revoke(claims["jti"])
