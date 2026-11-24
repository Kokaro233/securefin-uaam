from secrets import token_bytes

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class LocalTotpCipher:
    version = "local-v1"

    def __init__(self, key: bytes):
        if len(key) != 32:
            raise ValueError("The MFA key must be 32 bytes")
        self.cipher = AESGCM(key)

    async def encrypt(self, user_id, secret):
        nonce = token_bytes(12)
        return nonce + self.cipher.encrypt(nonce, secret, b"securefin:totp:" + user_id.bytes)

    async def decrypt(self, user_id, blob):
        return self.cipher.decrypt(blob[:12], blob[12:], b"securefin:totp:" + user_id.bytes)
