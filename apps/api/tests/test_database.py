import asyncio
from os import environ
from uuid import uuid4

import pytest
from sqlalchemy import insert, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError

from app.integrations.database.session import Database, postgres_url
from app.modules.identity.models import AuditOutbox, SecurityEvent, User


def test_postgres_runtime_permissions_and_transactions():
    value = environ.get("M1_TEST_DATABASE_URL")
    if not value:
        pytest.skip("Run the isolated M1 database fixture to enable this test")
    url = postgres_url(value)
    assert url.host in {"127.0.0.1", "localhost"} and url.database == "securefin_m1_test"
    assert url.username == "securefin_runtime"

    async def check():
        db = Database(value)
        suffix = uuid4().hex
        email = f"{suffix}@example.org"
        try:
            async with db.transaction() as session:
                user = User(email_normalized=email, full_name="Fixture", password_hash="fixture-hash")
                session.add(user)
                await session.flush()
                assert (user.role, user.status, user.email_verified) == ("Customer", "PENDING_EMAIL", False)
                event = SecurityEvent(request_id=uuid4(), actor_id=user.id, event_type="fixture", result="ok")
                session.add(event)
                await session.flush()
                await session.execute(insert(AuditOutbox).values(event_id=event.event_id, payload_hash="0" * 64))
            with pytest.raises(IntegrityError) as duplicate:
                async with db.transaction() as session:
                    session.add(User(email_normalized=email, full_name="Duplicate", password_hash="fixture-hash"))
            assert duplicate.value.orig.sqlstate == "23505"
            for denied in (
                "CREATE TABLE public.runtime_must_not_create (id int)",
                "UPDATE public.security_events SET result = 'changed' WHERE false",
                "SELECT * FROM public.alembic_version",
            ):
                with pytest.raises(DBAPIError) as denied_error:
                    async with db.transaction() as session:
                        await session.execute(text(denied))
                assert denied_error.value.orig.sqlstate == "42501"
            rolled_back = f"rollback-{email}"
            with pytest.raises(RuntimeError, match="abort fixture"):
                async with db.transaction() as session:
                    session.add(User(email_normalized=rolled_back, full_name="Fixture", password_hash="fixture"))
                    await session.flush()
                    raise RuntimeError("abort fixture")
            async with db.transaction() as session:
                assert await session.scalar(select(User).where(User.email_normalized == rolled_back)) is None
                assert await session.scalar(select(User).where(User.email_normalized == email)) is not None
        finally:
            await db.close()

    asyncio.run(check())
