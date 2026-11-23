import asyncio
from datetime import UTC, datetime
from decimal import Decimal
from os import environ
from secrets import token_hex
from uuid import uuid4

import pyotp
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.integrations.database.session import Database, postgres_url
from app.main import app, lifespan
from app.modules.email_verification.challenges import MFA_VERIFIED
from app.modules.identity.models import (
    AuditOutbox,
    DemoAccount,
    MfaCredential,
    SecurityEvent,
    User,
)


def test_role_ownership_step_up_and_admin_audit(monkeypatch):
    db_url = environ.get("M1_TEST_DATABASE_URL")
    redis_url = environ.get("M2_TEST_REDIS_URL")
    migration_url = environ.get("MIGRATION_DATABASE_URL")
    if not db_url or not redis_url or not migration_url:
        pytest.skip("Run the isolated database and Redis fixture")
    for value in (db_url, migration_url):
        parsed = postgres_url(value)
        assert parsed.host == "127.0.0.1" and parsed.database == "securefin_m1_test"
    assert redis_url.startswith("redis://127.0.0.1:")
    for name, value in {
        "DATABASE_URL": db_url, "REDIS_URL": redis_url, "AUTH_TOKEN_KEY": token_hex(32),
        "SES_FROM_EMAIL": "sender@example.org", "AWS_REGION": "us-east-1",
        "APP_ENV": "test", "MFA_SECRET_BACKEND": "local",
        "MFA_LOCAL_KEY": token_hex(32), "MFA_RECOVERY_KEY": token_hex(32),
        "SESSION_SIGNING_BACKEND": "local", "SESSION_ACTIVE_KID": "test-key",
        "SESSION_ISSUER": "securefin-test", "SESSION_AUDIENCE": "securefin-web-test",
    }.items():
        monkeypatch.setenv(name, value)

    async def check():
        async with lifespan(app), AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            sessions = app.state.sessions
            auth = sessions.mfa.auth
            password = "access fixture phrase"
            encoded = await asyncio.to_thread(auth.hasher.hash, password)
            secret = pyotp.random_base32()

            def new_user(role):
                return User(
                    id=uuid4(), email_normalized=f"access-{uuid4().hex}@example.org",
                    full_name="Private Fixture Name", password_hash=encoded,
                    role=role, status="ACTIVE", email_verified=True,
                )

            alice, bob, staff, admin = [new_user(role) for role in (
                "Customer", "Customer", "Support_Staff", "System_Admin",
            )]
            fixture = Database(migration_url)
            a_id, b_id = uuid4(), uuid4()
            try:
                async with fixture.transaction() as session:
                    session.add_all([alice, bob, staff, admin])
                    await session.flush()
                    session.add_all(DemoAccount(
                        id=account, owner_user_id=owner.id,
                        masked_account_no="**** 1234", demo_balance=Decimal("18.50"),
                    ) for account, owner in ((a_id, alice), (b_id, bob)))
                    for owner in (admin, bob):
                        session.add(MfaCredential(
                            user_id=owner.id, key_version=sessions.mfa.cipher.version, enabled_at=datetime.now(UTC),
                            encrypted_totp_secret=await sessions.mfa.cipher.encrypt(owner.id, secret.encode()),
                        ))
            finally:
                await fixture.close()

            async def sign(user):
                token, claims = await sessions.tokens.issue(user)
                await sessions.store.create(claims["jti"], token, claims["exp"])
                return {"Authorization": f"Bearer {token}"}

            async def fresh_proof(user):
                async with auth.database.transaction() as session:
                    current = await session.get(User, user.id, with_for_update=True)
                    challenge_id, ticket = await auth.challenges.issue(session, current, MFA_VERIFIED)
                return {"challenge_id": str(challenge_id), "ticket": ticket}

            async def get(path, headers=None):
                response = await client.get(f"/v1{path}", headers=headers)
                assert response.headers["Cache-Control"] == "no-store"
                return response

            a, b, s, admin_token = [await sign(user) for user in (alice, bob, staff, admin)]
            assert (await get("/me/demo-account")).status_code == 401
            assert (await get("/me/permissions", a)).json() == {"data": {"permissions": ["view_demo_account"]}}
            assert (await get(f"/me/demo-account/{a_id}", a)).json()["data"]["demo_balance"] == "18.50"
            for account_id in (b_id, uuid4()):
                assert (await get(f"/me/demo-account/{account_id}", a)).status_code == 404
            assert (await get(f"/me/demo-account/{a_id}", admin_token)).status_code == 403
            assert (await get("/admin/users", a)).status_code == 403
            assert (await get("/admin/users", s)).status_code == 403
            assert (await get("/staff/customers", a)).status_code == 403
            assert (await get("/staff/customers?size=21", s)).status_code == 422
            assert (await get(f"/staff/customers/{staff.id}", s)).status_code == 404
            limited = (await get(f"/staff/customers/{bob.id}", s)).json()["data"]
            assert set(limited) == {"id", "masked_email", "masked_name", "status"}
            assert limited["masked_email"] != bob.email_normalized and limited["masked_name"] != bob.full_name
            directory = (await get("/staff/customers?size=1", s)).json()
            assert len(directory["data"]) == 1 and directory["total"] >= 2

            async def patch(target, field, value, proof, headers=admin_token):
                return await client.patch(
                    f"/v1/admin/users/{target.id}/{field}", headers=headers, json={field: value, "step_up": proof},
                )

            other_proof = await fresh_proof(bob)
            assert (await patch(bob, "role", "Support_Staff", other_proof, s)).status_code == 403
            assert (await patch(bob, "role", "Support_Staff", other_proof)).status_code == 403

            pending = (await client.post("/v1/auth/login/password", json={
                "email": admin.email_normalized, "password": password,
            })).json()["data"]
            step = await client.post("/v1/auth/login/mfa", json={
                "challenge_id": pending["challenge_id"], "ticket": pending["ticket"], "code": pyotp.TOTP(secret).now(),
            })
            proof = {key: step.json()["data"][key] for key in ("challenge_id", "ticket")}
            assert (await patch(admin, "role", "Customer", proof)).status_code == 409
            changed = await patch(bob, "role", "Support_Staff", proof)
            assert changed.status_code == 200, changed.text
            assert changed.json()["data"]["role"] == "Support_Staff"
            assert (await patch(bob, "role", "Customer", proof)).status_code == 403
            assert (await get("/me/permissions", b)).status_code == 401

            proof = await fresh_proof(admin)
            def fail_audit(*_):
                raise RuntimeError("audit fixture failure")

            with monkeypatch.context() as scoped:
                scoped.setattr("app.modules.authorization.admin.audit", fail_audit)
                assert (await patch(bob, "status", "DISABLED", proof)).status_code == 500
            async with auth.database.transaction() as session:
                assert (await session.get(User, bob.id)).status == "ACTIVE"
            disabled = await patch(bob, "status", "DISABLED", proof)
            assert disabled.status_code == 200
            proof = await fresh_proof(admin)
            revoked = await client.post(f"/v1/admin/users/{alice.id}/sessions/revoke", headers=admin_token,
                                        json={"step_up": proof})
            assert revoked.status_code == 200
            assert (await get("/me/demo-account", a)).status_code == 401
            audit = (await get("/admin/audit-events", admin_token)).json()["data"]
            for response in (changed, disabled, revoked):
                request_id = response.headers["X-Request-ID"]
                summary = next(event for event in audit if event["request_id"] == request_id)
                assert "metadata_redacted" not in summary
            async with auth.database.transaction() as session:
                queued = await session.scalars(select(AuditOutbox).join(
                    SecurityEvent, AuditOutbox.event_id == SecurityEvent.event_id,
                ).where(SecurityEvent.actor_id == admin.id))
                assert len(queued.all()) == 3

            # Two admins can each ask for a demotion, but I make sure at least one admin is left.
            second_admin = new_user("System_Admin")
            async with auth.database.transaction() as session:
                session.add(second_admin)
            second_token = await sign(second_admin)
            a_proof, b_proof = await fresh_proof(admin), await fresh_proof(second_admin)
            concurrent = await asyncio.gather(
                patch(admin, "role", "Customer", a_proof),
                patch(second_admin, "role", "Customer", b_proof, second_token),
            )
            assert sorted(reply.status_code for reply in concurrent) == [200, 409]

    asyncio.run(check())
