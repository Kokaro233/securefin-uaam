from asyncio import to_thread
from contextlib import closing

import boto3
from botocore.config import Config
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ALGORITHM = "RSASSA_PKCS1_V1_5_SHA_256"


class LocalSigning:
    def __init__(self, kid):
        self.kid = kid
        self._key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_keys = {kid: self._key.public_key()}

    async def sign(self, data):
        return self._key.sign(data, padding.PKCS1v15(), hashes.SHA256())


class KmsSigning:
    def __init__(self, kid, key_arns, region):
        self.kid, self.key_arns, self.region = kid, key_arns, region
        if any(
            not isinstance(arn, str) or not arn.startswith("arn:") or f":kms:{region}:" not in arn
            or ":key/" not in arn for arn in key_arns.values()
        ):
            raise ValueError("Signing keys must be immutable KMS key ARNs from the configured region")
        self.public_keys = {}

    def client(self):
        return boto3.client("kms", region_name=self.region, config=Config(
            connect_timeout=2, read_timeout=3, retries={"total_max_attempts": 1},
        ))

    def load(self):
        keys = {}
        with closing(self.client()) as client:
            for kid, arn in self.key_arns.items():
                result = client.get_public_key(KeyId=arn)
                if (result["KeyId"] != arn or result["KeyUsage"] != "SIGN_VERIFY"
                        or ALGORITHM not in result.get("SigningAlgorithms", ())):
                    raise ValueError("Configured KMS key cannot sign RS256")
                key = serialization.load_der_public_key(result["PublicKey"])
                if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
                    raise ValueError("RS256 requires an RSA key of at least 2048 bits")
                keys[kid] = key
        self.public_keys = keys

    def sign_raw(self, data):
        arn = self.key_arns[self.kid]
        with closing(self.client()) as client:
            result = client.sign(KeyId=arn, Message=data, MessageType="RAW", SigningAlgorithm=ALGORITHM)
        if result["KeyId"] != arn or result["SigningAlgorithm"] != ALGORITHM:
            raise RuntimeError("Unexpected KMS signing key or algorithm")
        return result["Signature"]

    async def sign(self, data):
        return await to_thread(self.sign_raw, data)
