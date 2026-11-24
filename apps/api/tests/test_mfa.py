import asyncio
from base64 import b64decode
from datetime import UTC, datetime, timedelta
from os import environ
from secrets import token_bytes, token_hex
from uuid import UUID, uuid4

import pyotp
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, update

from app.integrations.database.session import postgres_url
from app.main import app, lifespan
from app.modules.identity.models import (
    EmailChallenge,
    MfaCredential,
    MfaRecoveryCode,
    SecurityEvent,
    User,
)
from app.modules.mfa.service import matching_step


def test_totp_window_and_previous_step():
    totp = pyotp.TOTP(pyotp.random_base32())
    now = datetime(2026, 1, 1, tzinfo=UTC)
    step = totp.timecode(now)
    assert matching_step(totp.secret, totp.generate_otp(step - 1), None, now) == step - 1
    assert matching_step(totp.secret, totp.generate_otp(step), step, now) is None


def test_enrollment_login_and_recovery(monkeypatch, caplog):
    db_url = environ.get("M1_TEST_DATABASE_URL")
    redis_url = environ.get("M2_TEST_REDIS_URL")
    if not db_url or not redis_url:
        pytest.skip("Run the isolated database and Redis fixture")
    parsed = postgres_url(db_url)
    assert parsed.host == "127.0.0.1" and parsed.database == "securefin_m1_test"
    assert redis_url.startswith("redis://127.0.0.1:")
    for key, value in {
        "DATABASE_URL": db_url, "REDIS_URL": redis_url, "AUTH_TOKEN_KEY": token_hex(32),
        "APP_ENV": "test", "MFA_SECRET_BACKEND": "local",
        "MFA_LOCAL_KEY": token_hex(32), "MFA_RECOVERY_KEY": token_hex(32),
        "SESSION_SIGNING_BACKEND": "local", "SESSION_ACTIVE_KID": "test",
        "SESSION_ISSUER": "securefin-test", "SESSION_AUDIENCE": "portal",
    }.items():
        monkeypatch.setenv(key, value)

    async def check():
        password = "mfa fixture passphrase"
        email = f"mfa-{uuid4().hex}@example.org"
        other = f"mfa-{uuid4().hex}@example.org"
        account = {"email": email, "password": password}
        async with lifespan(app), AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            mfa = app.state.mfa
            encoded = await asyncio.to_thread(mfa.auth.hasher.hash, password)
            async with mfa.auth.database.transaction() as session:
                user = User(email_normalized=email, full_name="MFA Fixture", password_hash=encoded,
                            status="MFA_ENROLLMENT_REQUIRED", email_verified=True)
                session.add(user)
                session.add(User(email_normalized=other, full_name="Other Fixture", password_hash=encoded,
                                 status="MFA_ENROLLMENT_REQUIRED", email_verified=True))
            user_id = user.id

            async def post(path, payload):
                response = await client.post(f"/v1/{path}", json=payload)
                assert response.headers["Cache-Control"] == "no-store"
                assert "set-cookie" not in response.headers
                return response

            async def password_login(credentials):
                reply = await post("auth/login/password", credentials)
                assert reply.status_code == 200, reply.text
                data = reply.json()["data"]
                assert data["status"] == "MFA_PENDING"
                return {"challenge_id": data["challenge_id"], "ticket": data["ticket"]}

            pending = await password_login(account)
            other_ticket = await password_login(account | {"email": other})
            assert (await post("mfa/enroll/start", pending | {"ticket": other_ticket["ticket"]})).status_code == 401
            assert (await post("auth/login/mfa", pending | {"code": "123456"})).status_code == 401
            response = await post("mfa/enroll/start", pending)
            assert response.status_code == 200, response.text
            setup = response.json()["data"]
            assert b64decode(setup["qr_png_base64"]).startswith(b"\x89PNG\r\n\x1a\n")
            totp = pyotp.parse_uri(setup["otpauth_uri"])
            assert totp.secret == setup["secret"]
            async with mfa.auth.database.transaction() as session:
                stored = await session.get(MfaCredential, user_id)
                assert stored.enabled_at is None and setup["secret"].encode() not in stored.encrypted_totp_secret
            assert (await client.get("/v1/me", headers={"Authorization": f"Bearer {pending['ticket']}"})).status_code == 401
            step = totp.timecode(datetime.now(UTC))
            current = totp.generate_otp(step)
            pin = pending | {"code": current}
            confirmed = await post("mfa/enroll/confirm", pin)
            assert confirmed.status_code == 200, confirmed.text
            codes = confirmed.json()["data"]["recovery_codes"]
            assert len(codes) == len(set(codes)) == 8
            assert (await post("mfa/enroll/confirm", pin)).status_code == 401
            assert (await post("mfa/enroll/start", pending)).status_code == 401

            expired = await password_login(account)
            async with mfa.auth.database.transaction() as session:
                await session.execute(update(EmailChallenge).where(
                    EmailChallenge.challenge_id == UUID(expired["challenge_id"]),
                ).values(expires_at=datetime.now(UTC) - timedelta(seconds=1)))
            assert (await post("auth/login/mfa", expired | {"code": current})).status_code == 401

            login = await password_login(account)
            assert (await post("auth/login/mfa", login | {"code": current})).status_code == 401
            fresh = await post("auth/login/mfa", login | {"code": totp.generate_otp(step + 1)})
            assert fresh.status_code == 200, fresh.text
            proof = fresh.json()["data"]
            assert set(proof) == {"status", "challenge_id", "ticket"}
            assert proof["status"] == "MFA_VERIFIED"
            assert (await client.get("/v1/me", headers={"Authorization": f"Bearer {proof['ticket']}"})).status_code == 401

            login_proof = {key: proof[key] for key in ("challenge_id", "ticket")}
            issued = await post("auth/session/exchange", login_proof)
            assert issued.status_code == 200, issued.text
            token = issued.json()["data"]["token"]
            headers = {"Authorization": f"Bearer {token}"}
            identity = await client.get("/v1/me", headers=headers)
            assert identity.status_code == 200
            assert identity.json()["data"]["id"] == str(user_id)
            assert (await post("auth/session/exchange", login_proof)).status_code == 401
            assert (await client.post("/v1/auth/logout", headers=headers)).status_code == 204
            assert (await client.get("/v1/me", headers=headers)).status_code == 401

            recover = await password_login(account)
            payload = recover | {"code": codes[0]}
            old_key = mfa.recovery_key
            mfa.recovery_key = token_bytes(32)
            mfa.recovery_version = "rotated"
            mfa.recovery_keys = {"local-v1": old_key, "rotated": mfa.recovery_key}

            async def fail_audit(*_, **__):
                raise RuntimeError("audit fixture failure")

            with monkeypatch.context() as scoped:
                scoped.setattr("app.modules.mfa.service.record", fail_audit)
                assert (await post("mfa/recovery/verify", payload)).status_code == 500
            replies = await asyncio.gather(*(post("mfa/recovery/verify", payload) for _ in range(2)))
            assert sorted(reply.status_code for reply in replies) == [200, 401]
            async with mfa.auth.database.transaction() as session:
                records = (await session.scalars(select(MfaRecoveryCode).where(
                    MfaRecoveryCode.user_id == user_id,
                ))).all()
                events = (await session.scalars(select(SecurityEvent).where(
                    SecurityEvent.actor_id == user_id, SecurityEvent.event_type == "MFA_RECOVERY_USED",
                ))).all()
                assert sum(record.used_at is not None for record in records) == len(events) == 1
                assert all(record.code_hash not in codes and len(record.code_hash) == 64 for record in records)
                assert events[0].metadata_redacted == {}
            assert (await post("mfa/recovery/verify", (await password_login(account)) | {"code": codes[0]})).status_code == 401
            assert setup["secret"] not in caplog.text and codes[0] not in caplog.text and password not in caplog.text

    asyncio.run(check())
