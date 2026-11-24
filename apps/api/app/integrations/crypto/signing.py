from asyncio import to_thread
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from app.modules.sessions.tokens import KEY_ID


class LocalSigning:
    def __init__(self, kid):
        self.kid = kid
        self._key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_keys = {kid: self._key.public_key()}

    async def sign(self, data):
        return await to_thread(self._key.sign, data, padding.PKCS1v15(), hashes.SHA256())


class PersistentSigning(LocalSigning):
    def __init__(self, kid, private_pem, public_keys):
        key = serialization.load_pem_private_key(private_pem, password=None)
        if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
            raise ValueError("RS256 requires a private RSA key of at least 2048 bits")
        if not isinstance(public_keys, dict) or kid in public_keys:
            raise ValueError("Configure retired public keys without the active key ID")
        self.kid, self._key = kid, key
        self.public_keys = {kid: key.public_key()}
        for key_id, path in public_keys.items():
            if not isinstance(key_id, str) or not KEY_ID.fullmatch(key_id) or not isinstance(path, str):
                raise ValueError("Invalid retired session key configuration")
            public = serialization.load_pem_public_key(Path(path).read_bytes())
            if not isinstance(public, rsa.RSAPublicKey) or public.key_size < 2048:
                raise ValueError("RS256 requires public RSA keys of at least 2048 bits")
            self.public_keys[key_id] = public
