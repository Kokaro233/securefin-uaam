import asyncio
from datetime import UTC, datetime
from os import environ
from secrets import token_hex
from uuid import uuid4

import pyotp
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.main import app, lifespan
from app.modules.email_verification.challenges import STEP_UP
from app.modules.identity.models import MfaCredential, OidcIdentity, User
from app.modules.mfa.step_up import binding


def test_google_link_login_replay_and_unlink(monkeypatch):
    database, redis = environ.get("M1_TEST_DATABASE_URL"), environ.get("M2_TEST_REDIS_URL")
    if not database or not redis:
        pytest.skip("Run the isolated backend fixture; provider exchange is replaced, DB/Redis/routes are real")
    for name, value in {
        "APP_ENV": "test", "DATABASE_URL": database, "REDIS_URL": redis,
        "AUTH_TOKEN_KEY": token_hex(32), "MFA_SECRET_BACKEND": "local",
        "MFA_LOCAL_KEY": token_hex(32), "MFA_RECOVERY_KEY": token_hex(32),
        "SESSION_SIGNING_BACKEND": "local", "SESSION_ACTIVE_KID": "google-fixture",
        "SESSION_ISSUER": "securefin-test", "SESSION_AUDIENCE": "portal",
    }.items():
        monkeypatch.setenv(name, value)

    class Provider:
        subject_id = "fixture-google-subject"

        def __init__(self):
            self.contexts = []
            self.calls = 0

        def authorize(self, state, nonce, verifier):
            self.contexts.append((nonce, verifier))
            return "https://accounts.google.com/o/oauth2/v2/auth?state=" + state

        async def subject(self, code, nonce, verifier):
            self.calls += 1
            assert (nonce, verifier) in self.contexts
            return self.subject_id if code == "valid-fixture-code" else None

    async def check():
        async with lifespan(app), AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            sessions, provider = app.state.sessions, Provider()
            app.state.google = provider
            auth = sessions.mfa.auth
            async with auth.database.transaction() as db:
                owner = User(email_normalized=f"google-{uuid4().hex}@example.org", full_name="Google Fixture",
                             password_hash=auth.dummy_hash, status="ACTIVE", email_verified=True)
                db.add(owner)
                await db.flush()
                db.add(MfaCredential(user_id=owner.id, enabled_at=datetime.now(UTC),
                                     key_version=sessions.mfa.cipher.version,
                                     encrypted_totp_secret=await sessions.mfa.cipher.encrypt(
                                         owner.id, pyotp.random_base32().encode())))
            token, claims = await sessions.tokens.issue(owner)
            await sessions.store.create(claims["jti"], token, claims["exp"], f"{owner.id}:{owner.auth_version}")
            headers = {"Authorization": "Bearer " + token}

            async def proof(action):
                async with auth.database.transaction() as db:
                    user = await db.get(User, owner.id, with_for_update=True)
                    cid, ticket = await auth.challenges.issue(
                        db, user, STEP_UP, binding=binding(auth, claims["jti"], action, owner.id, None))
                return {"challenge_id": str(cid), "ticket": ticket}

            async def callback(state, code="valid-fixture-code"):
                return await client.post("/v1/auth/google/callback", json={"state": state, "code": code})

            start = await client.post("/v1/me/google/link/start", headers=headers, json=await proof("google_link"))
            assert start.status_code == 200, start.text
            state = start.json()["data"]["state"]
            assert (await callback(state)).json() == {"data": {"status": "LINKED"}}
            assert (await callback(state)).status_code == 401 and provider.calls == 1
            async with auth.database.transaction() as db:
                identity = await db.scalar(select(OidcIdentity).where(OidcIdentity.user_id == owner.id))
                assert identity.provider == "google" and identity.provider_sub == provider.subject_id
            login = await client.post("/v1/auth/google/start")
            pending = await callback(login.json()["data"]["state"])
            assert pending.status_code == 200
            data = pending.json()["data"]
            assert data["status"] == "MFA_PENDING" and "token" not in data
            ticket = {key: data[key] for key in ("challenge_id", "ticket")}
            assert (await client.post("/v1/auth/session/exchange", json=ticket)).status_code == 401
            # I never merge a different subject into an existing account just because the email or name matches.
            provider.subject_id = "unlinked-subject"
            unlinked = (await client.post("/v1/auth/google/start")).json()["data"]["state"]
            assert (await callback(unlinked)).status_code == 401
            wrong = (await client.post("/v1/auth/google/start")).json()["data"]["state"]
            assert (await callback(wrong, "bad-code")).status_code == 401
            assert (await callback(wrong)).status_code == 401
            removed = await client.post("/v1/me/google/unlink", headers=headers, json=await proof("google_unlink"))
            assert removed.status_code == 200, removed.text
            assert (await client.get("/v1/me", headers=headers)).status_code == 401
            async with auth.database.transaction() as db:
                assert await db.scalar(select(OidcIdentity.id).where(OidcIdentity.user_id == owner.id)) is None

    asyncio.run(check())
