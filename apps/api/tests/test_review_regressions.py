import asyncio
from os import environ
from time import time
from uuid import uuid4

import pytest
from redis.asyncio import Redis
from sqlalchemy import select

from app.integrations.database.session import Database
from app.integrations.redis.sessions import SessionStore, SessionUnavailable
from app.integrations.storage.postgres_audit import Archive, ArchiveUnverified
from app.modules.audit.service import record
from app.modules.identity.models import AuditOutbox
from app.modules.sessions.tokens import Tokens
from app.workers.audit_delivery import claim, deliver


def test_invalid_environment_and_malformed_token(monkeypatch):
    from app.deployment import deployed
    from app.integrations.crypto.signing import LocalSigning

    tokens = Tokens(LocalSigning("test"), "securefin", "portal")
    for token in (None, 12, [], {}, "", "a.b.c", "a" * 5000):
        assert tokens.verify(token) is None
    for value in ("prod", "Production", "", "unknown"):
        monkeypatch.setenv("APP_ENV", value)
        with pytest.raises(ValueError, match="APP_ENV"):
            deployed()


def test_session_atomicity_and_owner_revocation():
    url = environ.get("M2_TEST_REDIS_URL")
    if not url:
        pytest.skip("Run the isolated backend fixture")

    async def check():
        redis = Redis.from_url(url)
        store = SessionStore(redis)
        first, second = uuid4().hex, uuid4().hex
        alice, bob = uuid4().hex, uuid4().hex
        try:
            await store.create(first, "first-token", int(time()) + 60, alice)
            await store.create(second, "second-token", int(time()) + 60, bob)
            with pytest.raises(SessionUnavailable):
                await store.create(first, "replacement", int(time()) + 60, bob)
            assert await store.revoke_owned(alice, [second]) == 0
            assert await store.contains(second, "second-token")
            assert await store.revoke_owned(alice, [first]) == 1
            assert not await store.contains(first, "first-token")
            assert await store.revoke_owned(alice, [first]) == 0
            await redis.set(store.index(alice), "wrong-type")
            with pytest.raises(SessionUnavailable):
                await store.create(first, "new-token", int(time()) + 60, alice)
            assert not await redis.exists(store.key(first))
        finally:
            await redis.delete(store.key(first), store.key(second), store.index(alice), store.index(bob))
            await redis.aclose()

    asyncio.run(check())


def test_real_audit_worker_and_idempotent_receipt():
    runtime_url = environ.get("M1_TEST_DATABASE_URL")
    worker_url = environ.get("AUDIT_TEST_DATABASE_URL")
    if not runtime_url or not worker_url:
        pytest.skip("Run the isolated backend fixture")

    async def check():
        runtime, worker = Database(runtime_url), Database(worker_url)
        request_id = uuid4()
        try:
            async with runtime.transaction() as db:
                await record(db, request_id, "REVIEW_WORKER")
            async with runtime.transaction() as db:
                from app.modules.identity.models import SecurityEvent
                event_id = await db.scalar(select(SecurityEvent.event_id).where(SecurityEvent.request_id == request_id))
            archive = Archive(worker)
            for _ in range(200):
                job = await claim(worker)
                if job is None:
                    break
                await deliver(worker, archive, job)
                if job.event_id == event_id:
                    break
            else:
                pytest.fail("Expected audit event not claimed")
            async with worker.transaction() as db:
                item = await db.scalar(select(AuditOutbox).where(AuditOutbox.event_id == event_id))
                assert item.delivery_state == "DELIVERED"
                assert item.version_id == f"pg:{event_id}"
                assert item.retain_until is None
            again = await archive.write(job.event_id, job.payload, job.payload_hash)
            assert again == item.archived_at
            with pytest.raises(ArchiveUnverified):
                await archive.write(job.event_id, "changed", job.payload_hash)
        finally:
            await runtime.close()
            await worker.close()

    asyncio.run(check())


def test_subject_projection_and_worker_retry_are_durable():
    runtime_url = environ.get("M1_TEST_DATABASE_URL")
    worker_url = environ.get("AUDIT_TEST_DATABASE_URL")
    if not runtime_url or not worker_url:
        pytest.skip("Run the isolated backend fixture")

    async def check():
        runtime, worker = Database(runtime_url), Database(worker_url)
        request_id, subject = uuid4(), uuid4()
        try:
            async with runtime.transaction() as db:
                await record(db, request_id, "RETRY_FIXTURE", subject_id=subject)
            from app.modules.identity.models import SecurityEvent
            async with runtime.transaction() as db:
                event = await db.scalar(select(SecurityEvent).where(SecurityEvent.request_id == request_id))
                assert event.subject_id == subject
            for _ in range(200):
                job = await claim(worker)
                assert job is not None
                if job.event_id == event.event_id:
                    break
                await deliver(worker, Archive(worker), job)
            else:
                pytest.fail("Audit event was not claimed")
            class BrokenArchive:
                async def write(self, *_):
                    raise ArchiveUnverified
            await deliver(worker, BrokenArchive(), job)
            async with worker.transaction() as db:
                saved = await db.scalar(select(AuditOutbox).where(AuditOutbox.event_id == event.event_id))
                assert saved.delivery_state == "FAILED"
                assert saved.archived_at is None and saved.attempts == 1
            await deliver(worker, Archive(worker), job)
            async with worker.transaction() as db:
                saved = await db.scalar(select(AuditOutbox).where(AuditOutbox.event_id == event.event_id))
                # Here I check that a finished lease can't acknowledge an old job.
                assert saved.delivery_state == "FAILED"
        finally:
            await runtime.close()
            await worker.close()

    asyncio.run(check())


def test_totp_key_rotation_preserves_old_ciphertext():
    from secrets import token_bytes

    from cryptography.exceptions import InvalidTag

    from app.integrations.crypto.totp import LocalTotpCipher

    async def check():
        owner, other = uuid4(), uuid4()
        old_key, new_key = token_bytes(32), token_bytes(32)
        original = LocalTotpCipher(old_key, "old")
        stored = await original.encrypt(owner, b"fixture-secret")
        rotated = LocalTotpCipher(new_key, "new", {"old": old_key})
        assert await rotated.decrypt(owner, stored, "old") == b"fixture-secret"
        with pytest.raises(InvalidTag):
            await rotated.decrypt(other, stored, "old")
        with pytest.raises(ValueError):
            await LocalTotpCipher(new_key, "new").decrypt(owner, stored, "old")
    asyncio.run(check())


def test_trusted_proxy_and_forged_forwarding_headers(monkeypatch):
    from starlette.requests import Request

    from app.deployment import source_ip

    def request(peer, headers):
        return Request({"type": "http", "client": (peer, 1234), "headers": headers})
    monkeypatch.setenv("TRUSTED_PROXY_CIDRS", "10.42.0.0/24")
    assert source_ip(request("127.0.0.1", [(b"x-real-ip", b"8.8.8.8")])) == "127.0.0.1"
    assert source_ip(request("10.42.0.2", [(b"x-real-ip", b"2001:db8::1")])) == "2001:db8::1"
    assert source_ip(request("10.42.0.2", [(b"x-forwarded-for", b"8.8.8.8")])) == "10.42.0.2"
    assert source_ip(request("10.42.0.2", [(b"x-real-ip", b"8.8.8.8"), (b"x-real-ip", b"1.1.1.1")])) == "10.42.0.2"


def test_request_boundaries_and_consistent_errors(monkeypatch):
    from httpx import ASGITransport, AsyncClient

    from app.main import app

    async def check():
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            for body, headers, expected in (
                (b"x" * 16385, {"content-type": "application/json"}, 413),
                (b"{}", {"content-type": "text/plain"}, 415),
                (b"{}", {"content-type": "application/json", "content-encoding": "gzip"}, 415),
                (b"{", {"content-type": "application/json"}, 422),
            ):
                response = await client.post("/v1/auth/login/password", content=body, headers=headers)
                assert response.status_code == expected
                assert response.headers["cache-control"] == "no-store"
                assert response.headers["x-content-type-options"] == "nosniff"
                assert response.json()["error"]["request_id"] == response.headers["x-request-id"]
    asyncio.run(check())


def test_archive_and_outbox_permissions_are_separated():
    from sqlalchemy import text
    from sqlalchemy.exc import DBAPIError

    urls = {name: environ.get(name) for name in ("M1_TEST_DATABASE_URL", "AUDIT_TEST_DATABASE_URL")}
    if not all(urls.values()):
        pytest.skip("Run the isolated backend fixture")

    async def check():
        for name, url in urls.items():
            db = Database(url)
            try:
                statements = [
                    "CREATE TABLE public.review_must_not_create (id int)",
                    "UPDATE audit_archive.events SET checksum = 'changed' WHERE false",
                    "DELETE FROM audit_archive.events WHERE false",
                ]
                if name == "M1_TEST_DATABASE_URL":
                    statements += ["SELECT * FROM audit_archive.events",
                                   "UPDATE audit_outbox SET delivery_state = 'DELIVERED' WHERE false"]
                else:
                    statements += ["UPDATE audit_outbox SET payload = 'changed' WHERE false",
                                   "SELECT password_hash FROM users"]
                for statement in statements:
                    with pytest.raises(DBAPIError) as denied:
                        async with db.transaction() as session:
                            await session.execute(text(statement))
                    assert denied.value.orig.sqlstate == "42501"
            finally:
                await db.close()
    asyncio.run(check())


def test_bootstrap_is_idempotent_and_does_not_replace_credentials(monkeypatch):
    migration_url = environ.get("MIGRATION_DATABASE_URL")
    if not migration_url:
        pytest.skip("Run the isolated backend fixture")
    from app.modules.identity.models import DemoAccount, User
    from app.workers.bootstrap import bootstrap

    email = f"review-{uuid4().hex}@example.org"
    monkeypatch.setenv("APP_ENV", "test")

    async def check():
        await bootstrap(email, "Customer", True)
        db = Database(migration_url)
        try:
            async with db.transaction() as session:
                first = await session.scalar(select(User).where(User.email_normalized == email))
                first_id, first_hash = first.id, first.password_hash
            await bootstrap(email, "Customer", True)
            async with db.transaction() as session:
                second = await session.get(User, first_id)
                accounts = (await session.scalars(select(DemoAccount).where(DemoAccount.owner_user_id == first_id))).all()
                assert second.password_hash == first_hash
                assert second.status == "PENDING_EMAIL" and len(accounts) == 1
            with pytest.raises(ValueError):
                await bootstrap(email, "System_Admin", True)
        finally:
            await db.close()
    asyncio.run(check())


def test_password_work_rejects_excess_load_without_waiting():
    from threading import Event

    from starlette.exceptions import HTTPException

    from app.modules.authentication.service import Authentication

    async def check():
        auth = Authentication(None, None, None, b"fixture-key")
        release, started = Event(), [Event(), Event()]

        def slow(index):
            started[index].set()
            assert release.wait(3)
            return index

        tasks = [asyncio.create_task(auth.password_work(slow, index)) for index in range(2)]
        try:
            for _ in range(100):
                if all(flag.is_set() for flag in started):
                    break
                await asyncio.sleep(0.01)
            assert all(flag.is_set() for flag in started)
            with pytest.raises(HTTPException) as overloaded:
                await asyncio.wait_for(auth.password_work(lambda: pytest.fail("Extra hash ran")), 0.2)
            assert overloaded.value.status_code == 503
        finally:
            release.set()
            await asyncio.gather(*tasks)
        assert await auth.password_work(lambda: "recovered") == "recovered"

    asyncio.run(check())


def test_password_changed_during_verification_cannot_finish_login(monkeypatch):
    runtime_url = environ.get("M1_TEST_DATABASE_URL")
    if not runtime_url:
        pytest.skip("Run the isolated backend fixture")
    from app.modules.authentication.service import Authentication
    from app.modules.identity.models import EmailChallenge, User

    async def check():
        database = Database(runtime_url)
        auth = Authentication(database, None, None, b"fixture-key")
        verified, resume = asyncio.Event(), asyncio.Event()
        password = "race fixture passphrase"
        encoded = await auth.password_work(auth.hasher.hash, password)
        try:
            async with database.transaction() as db:
                user = User(email_normalized=f"race-{uuid4().hex}@example.org", full_name="Race Fixture",
                            password_hash=encoded, email_verified=True, status="ACTIVE")
                db.add(user)
            original = auth.password_work

            async def pause_after_verify(function, *args):
                result = await original(function, *args)
                verified.set()
                await resume.wait()
                return result

            monkeypatch.setattr(auth, "password_work", pause_after_verify)
            login = asyncio.create_task(auth.login(user.email_normalized, password))
            try:
                await asyncio.wait_for(verified.wait(), 3)
                # I need this update to finish while login's slow verification runs outside the row lock.
                async with database.transaction() as db:
                    current = await db.get(User, user.id, with_for_update=True)
                    current.password_hash = await asyncio.to_thread(auth.hasher.hash, "changed fixture passphrase")
                resume.set()
                assert await asyncio.wait_for(login, 3) is None
                async with database.transaction() as db:
                    assert await db.scalar(select(EmailChallenge.challenge_id).where(
                        EmailChallenge.user_id == user.id)) is None
            finally:
                resume.set()
                if not login.done():
                    login.cancel()
                await asyncio.gather(login, return_exceptions=True)
        finally:
            await database.close()

    asyncio.run(check())


def test_expired_audit_lease_cannot_upload_or_acknowledge():
    url = environ.get('AUDIT_TEST_DATABASE_URL')
    runtime_url = environ.get('M1_TEST_DATABASE_URL')
    if not url or not runtime_url:
        pytest.skip('Run the isolated backend fixture')
    from datetime import UTC, datetime, timedelta

    from sqlalchemy import update

    from app.modules.identity.models import SecurityEvent
    from app.workers.audit_delivery import finish

    async def check():
        runtime, worker = Database(runtime_url), Database(url)
        try:
            while (old := await claim(worker)) is not None:
                await deliver(worker, Archive(worker), old)
            request_id = uuid4()
            async with runtime.transaction() as db:
                await record(db, request_id, 'LEASE_EXPIRY_FIXTURE')
            first = await claim(worker)
            assert first is not None
            async with worker.transaction() as db:
                await db.execute(update(AuditOutbox).where(AuditOutbox.id == first.id)
                                 .values(next_attempt_at=datetime.now(UTC) - timedelta(seconds=1)))

            class NoUpload:
                async def write(self, *_):
                    pytest.fail('Expired worker attempted storage write')

            await deliver(worker, NoUpload(), first)
            await finish(worker, first, delivery_state='DELIVERED')
            async with worker.transaction() as db:
                pending = await db.get(AuditOutbox, first.id)
                assert pending.delivery_state == 'PENDING' and pending.archived_at is None
            second = await claim(worker)
            assert second.lease_id != first.lease_id
            await finish(worker, first, delivery_state='DELIVERED')
            await deliver(worker, Archive(worker), second)
            async with worker.transaction() as db:
                saved = await db.get(AuditOutbox, first.id)
                assert saved.delivery_state == 'DELIVERED'
                assert await db.scalar(select(SecurityEvent.request_id).where(SecurityEvent.event_id == saved.event_id)) == request_id
        finally:
            await runtime.close()
            await worker.close()

    asyncio.run(check())
