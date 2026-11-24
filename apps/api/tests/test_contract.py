import asyncio
import json
from pathlib import Path
from uuid import UUID, uuid4

from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from app.api.v1.errors import install_errors
from app.api.v1.schemas import PublicUser, RegisterRequest
from app.modules.identity.models import User


def test_openapi_matches_checked_contract():
    from app.main import app

    snapshot = Path(__file__).resolve().parents[3] / "tests/evidence/backend-review/openapi.json"
    assert app.openapi() == json.loads(snapshot.read_text())


def test_user_response_uses_allowlist():
    user = User(
        id=uuid4(), email_normalized="alice@example.org", full_name="Alice",
        email_verified=False, password_hash="fixture-hash", role="System_Admin",
    )
    assert PublicUser.model_validate(user).model_dump(mode="json") == {
        "id": str(user.id), "email": user.email_normalized,
        "full_name": "Alice", "email_verified": False, "role": "System_Admin",
    }


def test_request_validation_and_server_errors_are_redacted(caplog):
    app = FastAPI()
    install_errors(app)

    @app.post("/v1/registration-fixture")
    async def validate(payload: RegisterRequest):
        return {"data": {"email": payload.email}}

    @app.get("/v1/error-fixture")
    async def fail():
        raise RuntimeError("internal-database-secret")

    async def check():
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            payload = {"email": "ALICE@EXAMPLE.ORG", "full_name": "Alice", "password": "example-only-2026"}
            ok = await client.post("/v1/registration-fixture", json=payload)
            assert ok.json() == {"data": {"email": "alice@example.org"}}
            for extra in ({"role": "System_Admin"}, {"email": "broken"}, {"password": "short"}):
                invalid = await client.post("/v1/registration-fixture", json=payload | extra)
                assert invalid.status_code == 422
                assert invalid.json()["error"]["code"] == "INVALID_INPUT"
                assert payload["password"] not in invalid.text
                assert invalid.json()["error"]["request_id"] == invalid.headers["X-Request-ID"]
                UUID(invalid.headers["X-Request-ID"])
                assert invalid.headers["X-Request-ID"] != ok.headers["X-Request-ID"]
            failed = await client.get("/v1/error-fixture")
            assert failed.status_code == 500
            assert failed.json()["error"]["request_id"] == failed.headers["X-Request-ID"]
            assert "internal-database-secret" not in failed.text
            assert "internal-database-secret" not in caplog.text

    asyncio.run(check())
