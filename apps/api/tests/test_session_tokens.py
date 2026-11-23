import asyncio
from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

import boto3
import jwt
from botocore.stub import Stubber
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.integrations.kms.signing import ALGORITHM, KmsSigning, LocalSigning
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

    asyncio.run(check())


def test_kms_signing_vector(monkeypatch):
    async def check():
        region = "us-east-1"
        key = f"arn:aws:kms:{region}:123456789012:key/{uuid4()}"
        local = LocalSigning("key1")
        public = local.public_keys["key1"].public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        client = boto3.client("kms", region_name=region, aws_access_key_id="test", aws_secret_access_key="test")
        monkeypatch.setattr("app.integrations.kms.signing.boto3.client", lambda *_, **__: client)
        signer = KmsSigning("key1", {"key1": key}, region)
        msg = b"header.payload"
        expected = await local.sign(msg)
        with Stubber(client) as stub:
            stub.add_response("get_public_key", {
                "KeyId": key, "KeyUsage": "SIGN_VERIFY", "PublicKey": public,
                "SigningAlgorithms": [ALGORITHM],
            }, {"KeyId": key})
            stub.add_response("sign", {
                "KeyId": key, "Signature": expected, "SigningAlgorithm": ALGORITHM,
            }, {"KeyId": key, "Message": msg, "MessageType": "RAW", "SigningAlgorithm": ALGORITHM})
            signer.load()
            assert signer.public_keys["key1"].public_numbers() == local.public_keys["key1"].public_numbers()
            assert await signer.sign(msg) == expected
            stub.assert_no_pending_responses()

    asyncio.run(check())
