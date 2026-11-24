import asyncio

from httpx import ASGITransport, AsyncClient

from app.main import app


async def request_health(method):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        return await client.request(method, "/health/live")


def test_liveness():
    response = asyncio.run(request_health("GET"))
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_liveness_rejects_post():
    assert asyncio.run(request_health("POST")).status_code == 405


def test_google_defaults_to_disabled_and_requires_explicit_configuration(monkeypatch):
    import asyncio

    import pytest
    from httpx import ASGITransport, AsyncClient

    from app.main import app, lifespan

    for key in ('DATABASE_URL', 'DATABASE_HOST', 'AUTH_TOKEN_KEY', 'AUTH_TOKEN_KEY_FILE',
                'SESSION_SIGNING_BACKEND', 'GOOGLE_CLIENT_SECRET', 'GOOGLE_CLIENT_SECRET_FILE'):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv('APP_ENV', 'test')
    monkeypatch.setenv('GOOGLE_CLIENT_ID', 'optional-configured-client')
    monkeypatch.setenv('GOOGLE_OIDC_ENABLED', 'false')

    async def check():
        async with lifespan(app), AsyncClient(transport=ASGITransport(app=app), base_url='http://test') as client:
            assert app.state.google is None
            assert (await client.post('/v1/auth/google/start')).status_code == 503
        monkeypatch.setenv('GOOGLE_OIDC_ENABLED', 'true')
        with pytest.raises(RuntimeError, match='Google OIDC'):
            async with lifespan(app):
                pytest.fail('Incomplete optional provider configuration was enabled')

    asyncio.run(check())
