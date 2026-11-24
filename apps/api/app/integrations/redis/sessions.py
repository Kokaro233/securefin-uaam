import hmac
from hashlib import sha256
from time import time

from redis.exceptions import RedisError

CREATE = """
local kind = redis.call('TYPE', KEYS[2]).ok
if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
if kind ~= 'none' and kind ~= 'zset' then return -1 end
local now = tonumber(redis.call('TIME')[1])
local expiry = tonumber(ARGV[3])
if not expiry or expiry <= now then return -1 end
redis.call('SET', KEYS[1], ARGV[1], 'EXAT', expiry)
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', now)
redis.call('ZADD', KEYS[2], expiry, ARGV[2])
local last = redis.call('ZRANGE', KEYS[2], -1, -1, 'WITHSCORES')
redis.call('EXPIREAT', KEYS[2], tonumber(last[2]))
return 1
"""

REVOKE = """
local kind = redis.call('TYPE', KEYS[1]).ok
if kind == 'none' then return 0 end
if kind ~= 'zset' then return -1 end
local count = 0
for i = 2, #KEYS do
    if redis.call('ZSCORE', KEYS[1], ARGV[i - 1]) then
        count = count + redis.call('DEL', KEYS[i])
        redis.call('ZREM', KEYS[1], ARGV[i - 1])
    end
end
return count
"""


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
        if user_id is None:
            raise ValueError("Session creation requires an owner")
        try:
            result = await self.redis.eval(
                CREATE, 2, self.key(jti), self.index(user_id), fingerprint(token), jti, expires_at,
            )
            if result != 1:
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
            count = await self.redis.eval(REVOKE, len(ids) + 1, self.index(user_id),
                                          *(self.key(jti) for jti in ids), *ids)
            if count < 0:
                raise SessionUnavailable
            return count
        except RedisError:
            raise SessionUnavailable from None
