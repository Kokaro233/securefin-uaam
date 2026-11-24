import asyncio

from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from alembic import context
from app.deployment import cloud
from app.integrations.database.session import database_url, postgres_tls, postgres_url
from app.modules.identity.models import Base


def migrate(connection):
    context.configure(connection=connection, target_metadata=Base.metadata, compare_server_default=True)
    with context.begin_transaction():
        context.run_migrations()


async def run():
    url = postgres_url(database_url("MIGRATION_DATABASE_URL"))
    engine = create_async_engine(url, poolclass=NullPool, hide_parameters=True,
                                 connect_args={"ssl": postgres_tls()} if cloud() else {})
    try:
        async with engine.connect() as connection:
            await connection.run_sync(migrate)
    finally:
        await engine.dispose()


if context.is_offline_mode():
    context.configure(dialect_name="postgresql", target_metadata=Base.metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    asyncio.run(run())
