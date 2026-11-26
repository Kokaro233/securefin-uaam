import asyncio

from sqlalchemy import text

from app.integrations.database.session import Database, database_url


async def cleanup():
    database = Database(database_url("MAINTENANCE_DATABASE_URL"))
    try:
        async with database.transaction() as db:
            removed = await db.scalar(text("SELECT public.securefin_cleanup()"))
            removed += await db.scalar(text("SELECT public.securefin_cleanup_demo()"))
        print(f"Expired authentication records removed: {removed}")
    finally:
        await database.close()


if __name__ == "__main__":
    asyncio.run(cleanup())
