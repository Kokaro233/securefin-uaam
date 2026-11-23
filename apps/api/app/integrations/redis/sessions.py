import hmac
from hashlib import sha256

from redis.exceptions import RedisError


class SessionUnavailable(Exception):
    pass


def fingerprint(value):
    return sha256(value.encode("ascii")).hexdigest()


class SessionStore:
    def __init__(self, redis):
        self.redis = redis

    def key(self, jti):
        return "securefin:session:" + fingerprint(jti)

    async def create(self, jti, token, expires_at):
        try:
            if not await self.redis.set(self.key(jti), fingerprint(token), exat=expires_at, nx=True):
                raise SessionUnavailable
        except RedisError:
            raise SessionUnavailable from None

    async def contains(self, jti, token):
        try:
            stored = await self.redis.get(self.key(jti))
        except RedisError:
            raise SessionUnavailable from None
        return stored is not None and hmac.compare_digest(stored, fingerprint(token).encode("ascii"))

    async def revoke(self, jti):
        try:
            await self.redis.delete(self.key(jti))
        except RedisError:
            raise SessionUnavailable from None
