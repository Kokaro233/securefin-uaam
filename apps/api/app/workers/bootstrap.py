import argparse
import asyncio
from decimal import Decimal

from sqlalchemy import select, text

from app.deployment import deployed, secret
from app.integrations.database.session import Database, database_url
from app.modules.identity.models import DemoAccount, User


async def bootstrap(email, role, demo):
    if demo and deployed():
        raise ValueError("Demo resources can only be created in local or test environments")
    database = Database(database_url("MIGRATION_DATABASE_URL"))
    try:
        async with database.transaction() as db:
            await db.execute(text("SELECT pg_advisory_xact_lock(523927106)"))
            found = await db.scalar(select(User).where(User.email_normalized == email))
            if found is None:
                from secrets import token_urlsafe

                from argon2 import PasswordHasher
                encoded = await asyncio.to_thread(PasswordHasher().hash, token_urlsafe(48))
                found = User(email_normalized=email, full_name=role.replace("_", " "), role=role,
                             password_hash=encoded)
                db.add(found)
                await db.flush()
            elif found.role != role:
                raise ValueError("An existing account has a different role")
            if demo:
                account = await db.scalar(select(DemoAccount.id).where(DemoAccount.owner_user_id == found.id))
                if account is None:
                    db.add(DemoAccount(owner_user_id=found.id, masked_account_no="•••• " + found.id.hex[-4:],
                                       demo_balance=Decimal("100.00")))
    finally:
        await database.close()


if __name__ == "__main__":
    from os import environ

    from pydantic import EmailStr, TypeAdapter
    parser = argparse.ArgumentParser()
    parser.add_argument("--email", required=True)
    parser.add_argument("--role", choices=["Customer", "Support_Staff", "System_Admin"], required=True)
    parser.add_argument("--demo-account", action="store_true")
    args = parser.parse_args()
    if environ.get("DATABASE_HOST") and secret("MIGRATION_DB_PASSWORD"):
        environ["DATABASE_USER"] = "securefin_migration"
        environ.pop("DATABASE_PASSWORD_FILE", None)
        environ["DATABASE_PASSWORD"] = secret("MIGRATION_DB_PASSWORD")
    address = str(TypeAdapter(EmailStr).validate_python(args.email)).lower()
    asyncio.run(bootstrap(address, args.role, args.demo_account))
