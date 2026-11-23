from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine


def postgres_url(value: str):
    url = make_url(value)
    if url.drivername != "postgresql+asyncpg":
        raise ValueError("Expected a postgresql+asyncpg database URL")
    return url


class Database:
    def __init__(self, url: str):
        self.engine = create_async_engine(
            postgres_url(url), pool_size=5, max_overflow=5, pool_timeout=5,
            pool_pre_ping=True, hide_parameters=True,
            connect_args={
                "timeout": 5,
                "command_timeout": 6,
                "server_settings": {"statement_timeout": "5000", "lock_timeout": "3000"},
            },
        )
        self.sessions = async_sessionmaker(self.engine, expire_on_commit=False)

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[AsyncSession]:
        async with self.sessions.begin() as session:
            yield session

    async def close(self):
        await self.engine.dispose()
