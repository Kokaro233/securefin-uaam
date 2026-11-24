import asyncio
from datetime import UTC, datetime
from types import SimpleNamespace

import httpx
import jwt

from app.integrations.crypto.signing import LocalSigning
from app.integrations.google.oidc import Google


def test_google_checks_signature_issuer_audience_and_nonce(monkeypatch):
    google = Google("fixture-client", "fixture-secret", "https://example.org/api/google/callback")
    signer = LocalSigning("fixture")
    now = int(datetime.now(UTC).timestamp())
    claims = {"iss": "https://accounts.google.com", "aud": google.client_id, "sub": "stable-google-id",
              "iat": now, "exp": now + 60, "nonce": "fixture-nonce"}
    answer = claims

    def token_response(request):
        assert "code_verifier=fixture-verifier" in request.content.decode()
        assert request.url.host == "oauth2.googleapis.com"
        return httpx.Response(200, json={"id_token": jwt.encode(answer, signer._key, algorithm="RS256")})

    real_client = httpx.AsyncClient
    monkeypatch.setattr("app.integrations.google.oidc.httpx.AsyncClient",
                        lambda **_: real_client(transport=httpx.MockTransport(token_response)))
    monkeypatch.setattr(google.keys, "get_signing_key_from_jwt",
                        lambda _: SimpleNamespace(key=signer.public_keys["fixture"]))

    async def check():
        nonlocal answer
        assert await google.subject("code", "fixture-nonce", "fixture-verifier") == "stable-google-id"
        for unwanted in ({"iss": "https://attacker.example"}, {"aud": "other-client"}, {"nonce": "other-nonce"}):
            answer = claims | unwanted
            assert await google.subject("code", "fixture-nonce", "fixture-verifier") is None

    asyncio.run(check())
