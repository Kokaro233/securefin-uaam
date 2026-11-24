import asyncio
from secrets import token_bytes
from uuid import uuid4

import pytest
from cryptography.exceptions import InvalidTag

from app.integrations.crypto.totp import LocalTotpCipher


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
