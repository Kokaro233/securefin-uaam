import asyncio
from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

import jwt

from app.integrations.crypto.signing import LocalSigning
from app.modules.sessions.tokens import Tokens


def test_only_trusted_rs256_tokens_with_expected_claims_are_accepted():
    async def check():
        signer = LocalSigning("active")
        old = LocalSigning("old")
        tokens = Tokens(signer, "securefin", "portal")
        user = SimpleNamespace(id=uuid4(), role="Customer", auth_version=1)
        token, claims = await tokens.issue(user)
        assert tokens.verify(token) == (user.id, claims)
        now = int(datetime.now(UTC).timestamp())
        for change in (
            {"aud": "other"}, {"iss": "other"}, {"aud": ["portal"]},
            {"iat": now + 60, "nbf": now + 60, "exp": now + 960},
            {"iat": now - 901, "nbf": now - 901, "exp": now - 1},
            {"nbf": now + 1}, {"exp": now + 3600}, {"auth_version": True}, {"role": "unknown"},
        ):
            modified = jwt.encode(claims | change, signer._key, algorithm="RS256", headers={"kid": signer.kid})
            assert tokens.verify(modified) is None
        missing = jwt.encode({k: v for k, v in claims.items() if k != "jti"}, signer._key,
                             algorithm="RS256", headers={"kid": signer.kid})
        assert tokens.verify(missing) is None
        invalid_headers = jwt.encode(claims, "", algorithm="none", headers={"kid": signer.kid})
        assert tokens.verify(invalid_headers) is None
        start, signature = token.rsplit(".", 1)
        bad_signature = ("B" if signature.startswith("A") else "A") + signature[1:]
        assert tokens.verify(start + "." + bad_signature) is None
        rotated, _ = await Tokens(old, "securefin", "portal").issue(user)
        assert tokens.verify(rotated) is None
        signer.public_keys.update(old.public_keys)
        assert tokens.verify(rotated)[0] == user.id
        del signer.public_keys["old"]
        assert tokens.verify(rotated) is None

    asyncio.run(check())
