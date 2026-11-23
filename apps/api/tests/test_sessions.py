import asyncio
from datetime import UTC, datetime
from os import environ
from secrets import token_hex
from unittest.mock import AsyncMock
from uuid import uuid4

import pyotp
import pytest
from httpx import ASGITransport, AsyncClient
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import update

from app.integrations.database.session import postgres_url
from app.main import app, lifespan
from app.modules.email_verification.challenges import RESET
from app.modules.identity.models import MfaCredential, User


def test_sessions_require_mfa_and_current_redis_and_database_state(monkeypatch, caplog):
    db_url = environ.get("M1_TEST_DATABASE_URL")
    redis_url = environ.get("M2_TEST_REDIS_URL")
    if not db_url or not redis_url:
        pytest.skip("Run the isolated database and Redis fixture")
    parsed = postgres_url(db_url)
    assert parsed.host == "127.0.0.1" and parsed.database == "securefin_m1_test"
    assert redis_url.startswith("redis://127.0.0.1:")
    for key, value in {
        "DATABASE_URL": db_url, "REDIS_URL": redis_url, "AUTH_TOKEN_KEY": token_hex(32),
        "SES_FROM_EMAIL": "sender@example.org", "AWS_REGION": "us-east-1",
        "APP_ENV": "test", "MFA_SECRET_BACKEND": "local",
        "MFA_LOCAL_KEY": token_hex(32), "MFA_RECOVERY_KEY": token_hex(32),
        "SESSION_SIGNING_BACKEND": "local", "SESSION_ACTIVE_KID": "test-key",
        "SESSION_ISSUER": "securefin-test", "SESSION_AUDIENCE": "securefin-web-test",
    }.items():
        monkeypatch.setenv(key, value)

    async def check():
        async with lifespan(app), AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            sessions, mfa = app.state.sessions, app.state.mfa
            password = "M4 fixture password"
            account = {"email": f"m4-{uuid4().hex}@example.org", "password": password}
            secret = pyotp.random_base32()
            async with mfa.auth.database.transaction() as session:
                user = User(id=uuid4(), email_normalized=account["email"], full_name="Session Fixture",
                            password_hash=await asyncio.to_thread(mfa.auth.hasher.hash, password),
                            status="ACTIVE", email_verified=True)
                session.add(user)
                await session.flush()
                session.add(MfaCredential(
                    user_id=user.id, key_version=mfa.cipher.version,
                    encrypted_totp_secret=await mfa.cipher.encrypt(user.id, secret.encode("ascii")),
                    enabled_at=datetime.now(UTC),
                ))

            async def post(path, payload):
                return await client.post(f"/v1/{path}", json=payload)

            def ticket(reply):
                data = reply.json()["data"]
                return {"challenge_id": data["challenge_id"], "ticket": data["ticket"]}

            async def mint():
                # I reset the fixture's replay state so I can test several sign-ins inside one 30-second window.
                async with mfa.auth.database.transaction() as session:
                    await session.execute(update(MfaCredential).where(MfaCredential.user_id == user.id)
                                          .values(last_accepted_step=None))
                pending = ticket(await post("auth/login/password", account))
                proof = ticket(await post("auth/login/mfa", pending | {"code": pyotp.TOTP(secret).now()}))
                response, duplicate = await asyncio.gather(
                    post("auth/session/exchange", proof), post("auth/session/exchange", proof),
                )
                assert sorted(r.status_code for r in (response, duplicate)) == [200, 401]
                return next(r for r in (response, duplicate) if r.status_code == 200).json()["data"]["token"]

            async def me(token):
                return await client.get("/v1/me", headers={"Authorization": f"Bearer {token}"})

            pending = ticket(await post("auth/login/password", account))
            assert (await post("auth/session/exchange", pending)).status_code == 401
            token = await mint()
            response = await me(token)
            assert response.status_code == 200
            assert set(response.json()["data"]) == {"id", "email", "full_name", "email_verified"}
            claims = sessions.tokens.verify(token)[1]
            ttl = await sessions.store.redis.ttl(sessions.store.key(claims["jti"]))
            assert 890 <= ttl <= 900
            other, other_claims = await sessions.tokens.issue(user)
            owner = f"{user.id}:{user.auth_version}"
            await sessions.store.create(other_claims["jti"], other, other_claims["exp"], owner)
            headers = {"Authorization": f"Bearer {token}"}
            listed = await client.get("/v1/me/sessions", headers=headers)
            assert {entry["id"]: entry["current"] for entry in listed.json()["data"]} == {
                claims["jti"]: True, other_claims["jti"]: False,
            }
            assert (await client.delete("/v1/me/sessions/" + other_claims["jti"], headers=headers)).status_code == 204
            assert (await me(other)).status_code == 401
            assert (await me(token)).status_code == 200
            with monkeypatch.context() as scoped:
                broken = AsyncMock(side_effect=RedisConnectionError("redis fixture"))
                scoped.setattr(sessions.store.redis, "get", broken)
                outage = await me(token)
                assert outage.status_code == 503
                assert outage.headers["X-Request-ID"] in caplog.text
                assert token not in caplog.text
            assert (await me(token)).status_code == 200
            assert (await client.post("/v1/auth/logout", headers={"Authorization": f"Bearer {token}"})).status_code == 204
            assert (await me(token)).status_code == 401

            token = await mint()
            for role in ("Support_Staff", "Customer"):
                async with mfa.auth.database.transaction() as session:
                    await session.execute(update(User).where(User.id == user.id).values(role=role))
                assert (await me(token)).status_code == 401
            token = await mint()
            for status in ("DISABLED", "ACTIVE"):
                async with mfa.auth.database.transaction() as session:
                    await session.execute(update(User).where(User.id == user.id).values(status=status))
                assert (await me(token)).status_code == 401
            token = await mint()
            _, reset = await mfa.auth.request_email(account["email"], RESET)
            assert await mfa.auth.reset(account["email"], reset, "M4 fixture new password")
            assert (await me(token)).status_code == 401

    asyncio.run(check())
