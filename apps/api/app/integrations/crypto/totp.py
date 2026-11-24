from secrets import token_bytes

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class LocalTotpCipher:
    version = "local-v1"

    def __init__(self, key: bytes, version="local-v1", retired=None):
        if len(key) != 32:
            raise ValueError("The MFA key must be 32 bytes")
        self.version = version
        self.cipher = AESGCM(key)
        self.keys = {version: self.cipher}
        for name, old_key in (retired or {}).items():
            if name == version or len(old_key) != 32:
                raise ValueError("Invalid retired MFA key")
            self.keys[name] = AESGCM(old_key)

    async def encrypt(self, user_id, secret):
        nonce = token_bytes(12)
        return nonce + self.cipher.encrypt(nonce, secret, b"securefin:totp:" + user_id.bytes)

    async def decrypt(self, user_id, blob, version=None):
        cipher = self.keys.get(version or self.version)
        if cipher is None:
            raise ValueError("Unknown MFA key version")
        return cipher.decrypt(blob[:12], blob[12:], b"securefin:totp:" + user_id.bytes)
