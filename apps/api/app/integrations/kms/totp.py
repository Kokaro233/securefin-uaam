from asyncio import to_thread
from contextlib import closing
from secrets import token_bytes

import boto3
from botocore.config import Config
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class LocalTotpCipher:
    version = "local-v1"

    def __init__(self, key: bytes):
        if len(key) != 32:
            raise ValueError("The local MFA key must be 32 bytes")
        self.cipher = AESGCM(key)

    async def encrypt(self, user_id, secret):
        nonce = token_bytes(12)
        return nonce + self.cipher.encrypt(nonce, secret, b"securefin:totp:" + user_id.bytes)

    async def decrypt(self, user_id, blob):
        return self.cipher.decrypt(blob[:12], blob[12:], b"securefin:totp:" + user_id.bytes)


class KmsTotpCipher:
    def __init__(self, key_arn, region):
        if not key_arn.startswith("arn:") or f":kms:{region}:" not in key_arn or ":key/" not in key_arn:
            raise ValueError("Use the ARN of a symmetric KMS key in the configured region")
        self.version, self.region = key_arn, region

    def call(self, operation, user_id, **payload):
        config = Config(connect_timeout=2, read_timeout=3, retries={"total_max_attempts": 1})
        with closing(boto3.client("kms", region_name=self.region, config=config)) as client:
            return getattr(client, operation)(
                KeyId=self.version, EncryptionContext={"application": "securefin", "purpose": "totp",
                                                       "account_id": str(user_id)}, **payload,
            )

    async def encrypt(self, user_id, secret):
        result = await to_thread(self.call, "encrypt", user_id, Plaintext=secret)
        return result["CiphertextBlob"]

    async def decrypt(self, user_id, blob):
        result = await to_thread(self.call, "decrypt", user_id, CiphertextBlob=blob)
        return result["Plaintext"]
