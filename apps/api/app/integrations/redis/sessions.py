import hmac
from hashlib import sha256
from time import time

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

    def index(self, user_id):
        return "securefin:user-sessions:" + fingerprint(str(user_id))

    async def create(self, jti, token, expires_at, user_id=None):
        try:
            if not await self.redis.set(self.key(jti), fingerprint(token), exat=expires_at, nx=True):
                raise SessionUnavailable
            if user_id is not None:
                index = self.index(user_id)
                async with self.redis.pipeline() as pipe:
                    await (pipe.zremrangebyscore(index, "-inf", int(time()))
                           .zadd(index, {jti: expires_at}).expire(index, 900).execute())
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

    async def members(self, user_id):
        index = self.index(user_id)
        try:
            values = await self.redis.zrangebyscore(index, int(time()) + 1, "+inf", withscores=True)
            if not values:
                return []
            ids = [jti.decode("ascii") for jti, _ in values]
            live = await self.redis.mget([self.key(jti) for jti in ids])
            return [(jti, int(value[1])) for jti, value, marker in zip(ids, values, live, strict=True) if marker]
        except RedisError:
            raise SessionUnavailable from None

    async def revoke_owned(self, user_id, ids):
        if not ids:
            return
        try:
            async with self.redis.pipeline() as pipe:
                await pipe.delete(*(self.key(jti) for jti in ids)).zrem(self.index(user_id), *ids).execute()
        except RedisError:
            raise SessionUnavailable from None
