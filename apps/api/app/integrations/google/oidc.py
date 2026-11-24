import hmac
from asyncio import to_thread
from hashlib import sha256
from urllib.parse import urlencode, urlsplit

import httpx
import jwt

from app.modules.sessions.tokens import b64

AUTHORIZE = "https://accounts.google.com/o/oauth2/v2/auth"
EXCHANGE_URL = "https://oauth2.googleapis.com/token"
JWKS = "https://www.googleapis.com/oauth2/v3/certs"


class Google:
    def __init__(self, client_id, secret, redirect, local=False):
        target = urlsplit(redirect)
        local_loopback = local and target.scheme == "http" and target.hostname in {"localhost", "127.0.0.1"}
        if (not target.hostname or target.username or target.password or target.path != "/api/google/callback"
                or target.query or target.fragment or (target.scheme != "https" and not local_loopback)):
            raise ValueError("Invalid Google callback URL")
        self.client_id, self.secret, self.redirect = client_id, secret, redirect
        self.keys = jwt.PyJWKClient(JWKS, timeout=4)

    def authorize(self, state, nonce, verifier):
        return AUTHORIZE + "?" + urlencode({
            "client_id": self.client_id, "redirect_uri": self.redirect, "response_type": "code",
            "scope": "openid", "state": state, "nonce": nonce,
            "code_challenge": b64(sha256(verifier.encode("ascii")).digest()).decode("ascii"),
            "code_challenge_method": "S256", "prompt": "select_account",
        })

    async def subject(self, code, nonce, verifier):
        async with httpx.AsyncClient(timeout=6, trust_env=False, follow_redirects=False) as client:
            result = await client.post(EXCHANGE_URL, data={
                "code": code, "client_id": self.client_id, "client_secret": self.secret,
                "redirect_uri": self.redirect, "grant_type": "authorization_code", "code_verifier": verifier,
            })
        if result.status_code != 200:
            return None
        try:
            encoded = result.json()["id_token"]
            if jwt.get_unverified_header(encoded).get("alg") != "RS256":
                return None
            key = await to_thread(self.keys.get_signing_key_from_jwt, encoded)
            claims = jwt.decode(
                encoded, key.key, algorithms=["RS256"], audience=self.client_id,
                issuer=["https://accounts.google.com", "accounts.google.com"],
                options={"require": ["sub", "exp", "iat", "nonce"], "strict_aud": True},
            )
            sub, returned_nonce = claims["sub"], claims["nonce"]
            if (not isinstance(returned_nonce, str) or not hmac.compare_digest(returned_nonce.encode(), nonce.encode())
                    or not isinstance(sub, str) or claims.get("azp", self.client_id) != self.client_id or not sub.isascii() or not 1 <= len(sub) <= 255):
                return None
            return sub
        except (jwt.PyJWTError, KeyError, ValueError, TypeError, AttributeError):
            return None
