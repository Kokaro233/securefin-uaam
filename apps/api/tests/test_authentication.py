import asyncio
from datetime import UTC, datetime, timedelta
from os import environ
from secrets import token_hex
from uuid import UUID, uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, update

from app.integrations.database.session import postgres_url
from app.main import app, lifespan
from app.modules.email_verification.challenges import EMAIL_OTP, MFA_ENROLL, RESET
from app.modules.identity.models import EmailChallenge, SecurityEvent, User


class Inbox:
    def __init__(self, *_):
        self.messages = []

    def ready(self, purpose):
        return True

    async def deliver(self, address, purpose, secret, expires_at, request_id):
        self.messages.append((address, secret))


def test_authentication_lifecycle(monkeypatch, caplog):
    db_url = environ.get("M1_TEST_DATABASE_URL")
    redis_url = environ.get("M2_TEST_REDIS_URL")
    if not db_url or not redis_url:
        pytest.skip("Run the isolated database and Redis fixture")
    parsed = postgres_url(db_url)
    assert parsed.host == "127.0.0.1" and parsed.database == "securefin_m1_test"
    assert redis_url.startswith("redis://127.0.0.1:")
    inbox = Inbox()
    monkeypatch.setattr("app.main.EmailJsMailer", lambda *_: inbox)
    for key, value in {
        "DATABASE_URL": db_url, "REDIS_URL": redis_url, "AUTH_TOKEN_KEY": token_hex(32),
    }.items():
        monkeypatch.setenv(key, value)

    async def check():
        email = f"{uuid4().hex}@example.org"
        missing = f"{uuid4().hex}@example.org"
        password = "first example passphrase"
        new_password = "second example passphrase"
        unverified_password = "unverified signup passphrase"
        auth = {"email": email, "password": password}
        address = {"email": email}
        async with lifespan(app), AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test",
        ) as client:
            async def post(path, payload):
                reply = await client.post(f"/v1/auth/{path}", json=payload)
                assert reply.headers["Cache-Control"] == "no-store"
                assert "set-cookie" not in reply.headers
                assert password not in reply.text and new_password not in reply.text
                assert "password_hash" not in reply.text
                return reply

            async def find_user():
                async with app.state.database.transaction() as session:
                    return await session.scalar(select(User).where(User.email_normalized == email))

            async def age_otp(user, **values):
                async with app.state.database.transaction() as session:
                    await session.execute(update(EmailChallenge).where(
                        EmailChallenge.user_id == user.id, EmailChallenge.purpose == EMAIL_OTP,
                        EmailChallenge.consumed_at.is_(None),
                    ).values(**values))

            registered = await post("register", address | {"full_name": "M2 Fixture", "password": unverified_password})
            assert registered.status_code == 202
            assert registered.json() == {"data": {"status": "ACCEPTED"}}
            user = await find_user()
            assert (user.role, user.status) == ("Customer", "PENDING_EMAIL")
            assert user.password_hash.startswith("$argon2id$")
            first_code = inbox.messages[-1][1]
            assert first_code not in registered.text
            assert (await post("register", auth | {"full_name": "Duplicate"})).json() == registered.json()
            assert (await post("email-otp/send", address)).status_code == 202
            assert len(inbox.messages) == 1
            assert (await post("login/password", address | {"password": unverified_password})).status_code == 401
            assert (await post("email-otp/verify", auth | {"code": f"{(int(first_code) + 1) % 1_000_000:06d}"})).status_code == 400
            now = datetime.now(UTC)
            await age_otp(user, expires_at=now - timedelta(seconds=1), created_at=now - timedelta(seconds=61))
            assert (await post("email-otp/verify", auth | {"code": first_code})).status_code == 400
            repeated = await post("register", address | {"full_name": "Must not overwrite"})
            assert repeated.status_code == 202 and repeated.json() == registered.json()
            assert len(inbox.messages) == 2
            unchanged = await find_user()
            assert unchanged.full_name == "M2 Fixture" and unchanged.password_hash == user.password_hash
            assert unchanged.status == "PENDING_EMAIL" and unchanged.role == "Customer"
            assert (await post("email-otp/send", address)).status_code == 202
            assert len(inbox.messages) == 2
            second_code = inbox.messages[-1][1]
            assert second_code != first_code
            assert (await post("email-otp/verify", auth | {"code": first_code})).status_code == 400
            attempts = await asyncio.gather(*[
                post("email-otp/verify", auth | {"code": second_code}) for _ in range(2)
            ])
            assert sorted(reply.status_code for reply in attempts) == [200, 400]
            delivered = len(inbox.messages)
            assert (await post("register", address | {"full_name": "Verified account"})).json() == registered.json()
            assert len(inbox.messages) == delivered
            login = (await post("login/password", auth)).json()["data"]
            assert set(login) == {"status", "purpose", "challenge_id", "ticket"}
            assert (login["status"], login["purpose"]) == ("MFA_PENDING", MFA_ENROLL)
            invalid = await post("login/password", address | {"password": unverified_password})
            absent = await post("login/password", {"email": missing, "password": "bad"})
            assert invalid.status_code == absent.status_code == 401
            assert {k: v for k, v in invalid.json()["error"].items() if k != "request_id"} == {
                k: v for k, v in absent.json()["error"].items() if k != "request_id"
            }
            async with app.state.database.transaction() as session:
                failed = (await session.scalars(select(SecurityEvent).where(
                    SecurityEvent.event_type == "LOGIN_FAILED",
                    SecurityEvent.request_id.in_([UUID(r.json()["error"]["request_id"]) for r in (invalid, absent)]),
                ))).all()
            assert sorted(event.subject_id == user.id for event in failed) == [False, True]
            assert all(event.result == "DENIED" and event.metadata_redacted == {"operation": "password"} for event in failed)
            reset_requested = await post("password-reset/request", address)
            assert (await post("password-reset/request", {"email": missing})).json() == reset_requested.json()
            token = inbox.messages[-1][1]
            assert token not in reset_requested.text
            version_before_reset = (await find_user()).auth_version
            payload = address | {"token": token, "password": new_password}
            async with app.state.database.transaction() as session:
                await session.execute(update(EmailChallenge).where(
                    EmailChallenge.user_id == user.id, EmailChallenge.purpose == RESET,
                ).values(expires_at=datetime.now(UTC) - timedelta(seconds=1)))
            assert (await post("password-reset/confirm", payload)).status_code == 400
            async with app.state.database.transaction() as session:
                await session.execute(update(EmailChallenge).where(
                    EmailChallenge.user_id == user.id, EmailChallenge.purpose == RESET,
                ).values(expires_at=datetime.now(UTC) + timedelta(seconds=60)))
            assert (await post("password-reset/confirm", payload)).status_code == 200
            assert (await post("password-reset/confirm", payload)).status_code == 400
            updated = await find_user()
            assert updated.auth_version == version_before_reset + 1
            assert updated.status == "MFA_ENROLLMENT_REQUIRED"
            async with app.state.database.transaction() as session:
                old_ticket = await session.scalar(select(EmailChallenge).where(
                    EmailChallenge.user_id == user.id, EmailChallenge.purpose == MFA_ENROLL,
                ))
                assert old_ticket.consumed_at is not None and old_ticket.otp_hmac != login["ticket"]
            assert (await post("login/password", auth)).status_code == 401
            assert (await post("login/password", address | {"password": new_password})).json()["data"]["status"] == "MFA_PENDING"
            limited = await post("login/password", auth)
            assert limited.status_code == 429 and limited.headers["Retry-After"] == "60"
            for secret in (first_code, second_code, password, token, user.password_hash, login["ticket"]):
                assert secret not in caplog.text

    asyncio.run(check())
