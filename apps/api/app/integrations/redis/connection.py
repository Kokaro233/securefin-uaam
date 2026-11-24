from os import environ
from ssl import TLSVersion

from redis.asyncio import Redis

from app.deployment import deployed, secret


def connection():
    if environ.get("REDIS_HOST"):
        password = secret("REDIS_PASSWORD")
        if not password:
            raise RuntimeError("A private Redis host requires a password")
        return Redis(
            host=environ["REDIS_HOST"], password=password, ssl=deployed(),
            **({"ssl_check_hostname": True, "ssl_min_version": TLSVersion.TLSv1_2,
                "ssl_ca_certs": environ.get("REDIS_CA_FILE")} if deployed() else {}),
            socket_connect_timeout=2, socket_timeout=2,
        )
    if deployed():
        raise RuntimeError("Configure the private Redis host and verified TLS")
    return Redis.from_url(environ["REDIS_URL"], socket_connect_timeout=2, socket_timeout=2)
