import json
import re
from base64 import urlsafe_b64encode
from datetime import UTC, datetime
from secrets import token_urlsafe
from uuid import UUID

import jwt

LIFETIME = 900
ROLES = {"Customer", "Support_Staff", "System_Admin"}
REQUIRED = ("sub", "jti", "iss", "aud", "iat", "nbf", "exp", "role", "auth_version")
KEY_ID = re.compile(r"[A-Za-z0-9_-]{1,48}")
JTI = re.compile(r"[A-Za-z0-9_-]{43}")
PART = re.compile(r"[A-Za-z0-9_-]+")


def b64(value):
    return urlsafe_b64encode(value).rstrip(b"=")


def segment(value):
    return b64(json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8"))


class Tokens:
    def __init__(self, signer, issuer, audience):
        if not KEY_ID.fullmatch(signer.kid) or signer.kid not in signer.public_keys:
            raise ValueError("Invalid active session signing key ID")
        if not issuer or not audience:
            raise ValueError("Session issuer and audience are required")
        self.signer, self.issuer, self.audience = signer, issuer, audience

    async def issue(self, user):
        now = int(datetime.now(UTC).timestamp())
        claims = {
            "sub": str(user.id), "jti": token_urlsafe(32), "role": user.role,
            "auth_version": user.auth_version, "iss": self.issuer, "aud": self.audience,
            "iat": now, "nbf": now, "exp": now + LIFETIME,
        }
        head = {"alg": "RS256", "kid": self.signer.kid, "typ": "JWT"}
        unsigned = segment(head) + b"." + segment(claims)
        signature = await self.signer.sign(unsigned)
        return (unsigned + b"." + b64(signature)).decode("ascii"), claims

    def verify(self, token):
        if not isinstance(token, str):
            return None
        parts = token.split(".")
        if len(token) > 4096 or len(parts) != 3 or not all(PART.fullmatch(part) for part in parts):
            return None
        try:
            head = jwt.get_unverified_header(token)
            if set(head) != {"alg", "kid", "typ"} or head["alg"] != "RS256" or head["typ"] != "JWT":
                return None
            kid = head["kid"]
            if not isinstance(kid, str) or kid not in self.signer.public_keys:
                return None
            claims = jwt.decode(
                token, self.signer.public_keys[kid], algorithms=["RS256"],
                issuer=self.issuer, audience=self.audience,
                options={"require": REQUIRED, "strict_aud": True},
            )
            if type(claims["auth_version"]) is not int or claims["auth_version"] < 1:
                return None
            if not all(type(claims[name]) is int for name in ("iat", "nbf", "exp")):
                return None
            if claims["nbf"] != claims["iat"] or claims["exp"] - claims["iat"] != LIFETIME:
                return None
            if not JTI.fullmatch(claims["jti"]) or claims["role"] not in ROLES:
                return None
            user_id = UUID(claims["sub"])
        except (jwt.InvalidTokenError, ValueError, TypeError, AttributeError, OverflowError):
            return None
        return user_id, claims
