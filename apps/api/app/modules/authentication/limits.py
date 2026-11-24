import hmac
from ipaddress import ip_address

from redis.exceptions import RedisError
from starlette.exceptions import HTTPException

WINDOW = 60
SOURCE_LIMIT = 30
ACCOUNT_LIMIT = 5

COUNTS = """
for i, key in ipairs(KEYS) do
    local attempts = redis.call('INCR', key)
    if attempts == 1 then redis.call('EXPIRE', key, ARGV[1]) end
    if attempts > tonumber(ARGV[i + 1]) then return 0 end
end
return 1
"""


class RateLimit:
    def __init__(self, redis, key: bytes):
        self.redis, self.key = redis, key

    def bucket(self, action, dimension, value):
        digest = hmac.digest(self.key, f"{dimension}:{value}".encode(), "sha256").hex()
        return f"securefin:auth:{{{action}}}:{digest}"

    async def check(self, action, source, address):
        try:
            source = str(ip_address(source))
        except ValueError:
            source = "unknown"
        try:
            allowed = await self.redis.eval(
                COUNTS, 2, self.bucket(action, "source", source),
                self.bucket(action, "account", address), WINDOW, SOURCE_LIMIT, ACCOUNT_LIMIT,
            )
        except RedisError:
            raise HTTPException(503) from None
        if not allowed:
            raise HTTPException(429, headers={"Retry-After": str(WINDOW)})
