import asyncio
from secrets import token_bytes
from uuid import uuid4

import boto3
import pytest
from botocore.stub import Stubber
from cryptography.exceptions import InvalidTag

from app.integrations.kms.totp import KmsTotpCipher, LocalTotpCipher
from app.main import mfa_cipher


def test_local_encryption_is_bound_to_the_account(monkeypatch):
    async def check():
        cipher = LocalTotpCipher(token_bytes(32))
        owner, stranger = uuid4(), uuid4()
        secret = b"totp fixture"
        first = await cipher.encrypt(owner, secret)
        assert secret not in first
        assert first != await cipher.encrypt(owner, secret)
        assert await cipher.decrypt(owner, first) == secret
        with pytest.raises(InvalidTag):
            await cipher.decrypt(stranger, first)

    asyncio.run(check())
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("MFA_SECRET_BACKEND", "local")
    with pytest.raises(RuntimeError, match="Invalid MFA secret backend"):
        mfa_cipher("us-east-1")


def test_kms_encryption_context(monkeypatch):
    region = "us-east-1"
    key = f"arn:aws:kms:{region}:123456789012:key/{uuid4()}"
    user = uuid4()
    secret, ciphertext = b"totp fixture", b"kms ciphertext fixture"
    context = {"application": "securefin", "purpose": "totp", "account_id": str(user)}
    client = boto3.client("kms", region_name=region, aws_access_key_id="test", aws_secret_access_key="test")
    monkeypatch.setattr("app.integrations.kms.totp.boto3.client", lambda *_, **__: client)
    cipher = KmsTotpCipher(key, region)

    async def check():
        assert await cipher.encrypt(user, secret) == ciphertext
        assert await cipher.decrypt(user, ciphertext) == secret

    with Stubber(client) as stub:
        stub.add_response("encrypt", {"CiphertextBlob": ciphertext}, {
            "KeyId": key, "EncryptionContext": context, "Plaintext": secret,
        })
        stub.add_response("decrypt", {"Plaintext": secret}, {
            "KeyId": key, "EncryptionContext": context, "CiphertextBlob": ciphertext,
        })
        asyncio.run(check())
        stub.assert_no_pending_responses()
