from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from os import environ
from ssl import TLSVersion, create_default_context

from sqlalchemy.engine import URL, make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.deployment import deployed, secret


def postgres_url(value: str | URL):
    url = make_url(value)
    if url.drivername != "postgresql+asyncpg":
        raise ValueError("Expected a postgresql+asyncpg database URL")
    return url


def database_url(variable="DATABASE_URL"):
    if not environ.get("DATABASE_HOST"):
        return secret(variable)
    return URL.create(
        "postgresql+asyncpg", username=environ["DATABASE_USER"], password=secret("DATABASE_PASSWORD"),
        host=environ["DATABASE_HOST"], port=5432, database=environ["DATABASE_NAME"],
    )


def postgres_tls():
    context = create_default_context(cafile=environ.get("DATABASE_CA_FILE") or None)
    context.minimum_version = TLSVersion.TLSv1_2
    return context


def database_ssl():
    mode = environ.get("DATABASE_TLS") or ("verify-full" if deployed() else "disable")
    if mode == "verify-full":
        return postgres_tls()
    if mode == "disable" and not deployed():
        return False
    raise ValueError("This database environment requires certificate and hostname verification")


class Database:
    def __init__(self, url: str | URL):
        self.engine = create_async_engine(
            postgres_url(url), pool_size=5, max_overflow=5, pool_timeout=5,
            pool_pre_ping=True, hide_parameters=True,
            connect_args={
                "timeout": 5,
                "command_timeout": 6,
                "server_settings": {"statement_timeout": "5000", "lock_timeout": "3000"},
                "ssl": database_ssl(),
            },
        )
        self.sessions = async_sessionmaker(self.engine, expire_on_commit=False)

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[AsyncSession]:
        async with self.sessions.begin() as session:
            yield session

    async def close(self):
        await self.engine.dispose()
