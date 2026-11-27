import asyncio
from datetime import UTC, datetime
from os import environ
from secrets import token_hex
from uuid import uuid4

import pyotp
import pytest
from httpx import ASGITransport, AsyncClient

from app.integrations.database.session import Database
from app.main import app, lifespan
from app.modules.identity.models import MfaCredential, User


def test_demo_scope_switch_proof_and_parent_revocation(monkeypatch):
    db_url, redis_url = environ.get("M1_TEST_DATABASE_URL"), environ.get("M2_TEST_REDIS_URL")
    migration_url = environ.get("MIGRATION_DATABASE_URL")
    if not db_url or not redis_url or not migration_url:
        pytest.skip("Run the isolated PostgreSQL and Redis fixture")
    assert "/securefin_m1_test" in db_url and "127.0.0.1" in db_url
    for key, value in {"DATABASE_URL": db_url, "REDIS_URL": redis_url, "APP_ENV": "test", "AUTH_TOKEN_KEY": token_hex(32),
        "MFA_SECRET_BACKEND": "local", "MFA_LOCAL_KEY": token_hex(32), "MFA_RECOVERY_KEY": token_hex(32),
        "SESSION_SIGNING_BACKEND": "local", "SESSION_ACTIVE_KID": "demo-test", "SESSION_ISSUER": "securefin-test",
        "SESSION_AUDIENCE": "securefin-demo-test"}.items():
        monkeypatch.setenv(key, value)

    async def check():
        async with lifespan(app), AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            secret, password = pyotp.random_base32(), "demo fixture passphrase"
            roots = []
            fixture = Database(migration_url)
            try:
                async with fixture.transaction() as db:
                    for _ in range(2):
                        user = User(id=uuid4(), full_name="Demo Fixture", email_normalized=f"demo-{uuid4().hex}@example.org",
                            password_hash=app.state.auth.hasher.hash(password), status="ACTIVE", email_verified=True, role="Customer")
                        db.add(user)
                        await db.flush()
                        db.add(MfaCredential(user_id=user.id, key_version=app.state.mfa.cipher.version, enabled_at=datetime.now(UTC),
                            encrypted_totp_secret=await app.state.mfa.cipher.encrypt(user.id, secret.encode())))
                        roots.append(user)
            finally:
                await fixture.close()

            async def login(user):
                pending = (await client.post("/v1/auth/login/password", json={"email": user.email_normalized, "password": password})).json()["data"]
                proof = (await client.post("/v1/auth/login/mfa", json={"challenge_id": pending["challenge_id"], "ticket": pending["ticket"], "code": pyotp.TOTP(secret).now()})).json()["data"]
                token = (await client.post("/v1/auth/session/exchange", json={"challenge_id": proof["challenge_id"], "ticket": proof["ticket"]})).json()["data"]["token"]
                return {"Authorization": "Bearer " + token}

            a, b = await login(roots[0]), await login(roots[1])
            assert (await client.post("/v1/demo/enter", json={})).status_code == 401
            entered = await client.post("/v1/demo/enter", headers=a, json={})
            assert entered.status_code == 200
            data = entered.json()["data"]
            customer = a | {"x-securefin-demo-session": data["token"]}
            actors = data["context"]["actors"]
            nat = next(row for row in actors if row["full_name"] == "Nat")
            ethan = next(row for row in actors if row["full_name"] == "Ethan")
            belle = next(row for row in actors if row["full_name"] == "Belle")
            assert (await client.get("/v1/admin/users", headers=a)).status_code == 403
            assert (await client.get("/v1/me", headers={"Authorization": "Bearer " + data["token"]})).status_code == 401
            assert (await client.get("/v1/demo/context", headers=b | {"x-securefin-demo-session": data["token"]})).status_code == 401
            assert (await client.get("/v1/demo/admin/users", headers=customer)).status_code == 403
            assert (await client.get("/v1/demo/me/demo-account", headers=customer)).json()["data"]["demo_balance"] == "8450.00"
            assert (await client.post("/v1/demo/switch", headers=customer, json={"actor_id": ethan["id"], "role": "System_Admin"})).status_code == 422
            staff = (await client.post("/v1/demo/switch", headers=customer, json={"actor_id": ethan["id"]})).json()["data"]
            assert (await client.get("/v1/demo/context", headers=customer)).status_code == 401
            staff_headers = a | {"x-securefin-demo-session": staff["token"]}
            found = (await client.get("/v1/demo/staff/customers/CUS-1001", headers=staff_headers)).json()["data"]
            assert found["masked_name"] == "N***" and "balance" not in found
            listed = (await client.get("/v1/demo/staff/customers", headers=staff_headers)).json()
            assert [row["code"] for row in listed["data"]] == ["CUS-1001", "CUS-1002", "CUS-1003", "CUS-1004", "CUS-1005"]
            assert all("balance" not in row and row["masked_name"].endswith("***") for row in listed["data"])
            assert (await client.get("/v1/demo/admin/users", headers=staff_headers)).status_code == 403
            assert (await client.get("/v1/demo/me/demo-account", headers=staff_headers)).status_code == 403
            admin = (await client.post("/v1/demo/switch", headers=staff_headers, json={"actor_id": belle["id"]})).json()["data"]
            admin_headers = a | {"x-securefin-demo-session": admin["token"]}
            assert (await client.get("/v1/demo/admin/users", headers=admin_headers)).json()["total"] == 7
            filtered = await client.get("/v1/demo/admin/users?role=Customer&status=ACTIVE&page=1", headers=admin_headers)
            assert filtered.status_code == 200 and all(row["role"] == "Customer" for row in filtered.json()["data"])
            assert (await client.get("/v1/demo/admin/audit-events?request_id=" + str(uuid4()), headers=admin_headers)).json()["total"] == 0
            assert (await client.get("/v1/demo/admin/users/" + str(roots[1].id), headers=admin_headers)).status_code == 404
            assert (await client.patch("/v1/demo/admin/users/" + nat["id"] + "/role", headers=admin_headers,
                json={"role": "Support_Staff", "step_up": {"challenge_id": str(uuid4()), "ticket": token_hex(32)}})).status_code in (403, 422)
            proof = await client.post("/v1/demo/me/step-up", headers=admin_headers,
                json={"action": "change_role", "target_id": nat["id"], "value": "Support_Staff", "password": password,
                      "code": pyotp.TOTP(secret).at(datetime.now(UTC).timestamp() + 30)})
            assert proof.status_code == 200
            form = {"role": "Support_Staff", "step_up": proof.json()["data"]}
            route = "/v1/demo/admin/users/" + nat["id"] + "/role"
            changed = await client.patch(route, headers=admin_headers, json=form)
            assert changed.status_code == 200
            assert (await client.patch(route, headers=admin_headers, json=form)).status_code == 403
            real = (await client.get("/v1/me", headers=a)).json()["data"]
            assert real["role"] == "Customer"
            assert (await client.get("/v1/demo/admin/audit-events", headers=admin_headers)).json()["total"] >= 4
            bdata = (await client.post("/v1/demo/enter", headers=b, json={})).json()["data"]
            assert bdata["context"]["context_id"] != data["context"]["context_id"]
            assert next(row for row in bdata["context"]["actors"] if row["full_name"] == "Nat")["role"] == "Customer"
            assert (await client.post("/v1/auth/logout", headers=a)).status_code == 204
            assert (await client.get("/v1/demo/context", headers=admin_headers)).status_code == 401
            assert (await client.get("/v1/demo/context", headers=b | {"x-securefin-demo-session": bdata["token"]})).status_code == 200

    asyncio.run(check())
