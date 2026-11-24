import asyncio
from datetime import UTC, datetime, timedelta
from os import environ
from secrets import token_hex
from uuid import UUID, uuid4

import pyotp
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.integrations.database.session import Database
from app.integrations.storage.postgres_audit import Archive
from app.main import app, lifespan
from app.modules.email_verification.challenges import EMAIL_OTP, RESET
from app.modules.identity.models import AuditOutbox, SecurityEvent
from app.workers.audit_delivery import claim, deliver
from app.workers.bootstrap import bootstrap


class Clock(datetime):
    current = datetime.now(UTC)

    @classmethod
    def now(cls, tz=None):
        return cls.current if tz else cls.current.replace(tzinfo=None)


def test_three_roles_real_login_sessions_step_up_and_audit(monkeypatch):
    url, redis = environ.get('M1_TEST_DATABASE_URL'), environ.get('M2_TEST_REDIS_URL')
    if not url or not redis or not environ.get('AUDIT_TEST_DATABASE_URL'):
        pytest.skip('Run the isolated backend fixture')
    Clock.current = datetime.now(UTC)
    for module in ('authentication.service', 'email_verification.challenges', 'mfa.service', 'mfa.step_up'):
        monkeypatch.setattr('app.modules.' + module + '.datetime', Clock)
    for key, value in {
        'APP_ENV': 'test', 'DATABASE_URL': url, 'REDIS_URL': redis, 'AUTH_TOKEN_KEY': token_hex(32),
        'MFA_SECRET_BACKEND': 'local', 'MFA_LOCAL_KEY': token_hex(32), 'MFA_RECOVERY_KEY': token_hex(32),
        'SESSION_SIGNING_BACKEND': 'local', 'SESSION_ACTIVE_KID': 'e2e',
        'SESSION_ISSUER': 'securefin-test', 'SESSION_AUDIENCE': 'portal',
    }.items():
        monkeypatch.setenv(key, value)

    class Inbox:
        def __init__(self):
            self.messages = {}

        def ready(self, purpose):
            return True

        async def deliver(self, address, purpose, secret, *_):
            self.messages[address, purpose] = secret
            return True

    inbox = Inbox()
    monkeypatch.setattr('app.main.EmailJsMailer', lambda *_: inbox)

    async def check():
        clients = []
        worker = Database(environ['AUDIT_TEST_DATABASE_URL'])
        prefix, password = uuid4().hex, 'A real E2E fixture passphrase!'
        async with lifespan(app):
            try:
                async def request(person, method, path, data=None, token=None, expected=200):
                    response = await person['client'].request(method, '/v1' + path, json=data,
                        headers={'Authorization': 'Bearer ' + token} if token else {})
                    assert response.status_code == expected, (path, response.status_code, response.text)
                    assert response.headers['cache-control'] == 'no-store'
                    return response

                async def post(person, path, data, token=None, expected=200):
                    return await request(person, 'POST', path, data, token, expected)

                async def ticket(person):
                    reply = await post(person, '/auth/login/password', {'email': person['email'], 'password': person['password']})
                    data = reply.json()['data']
                    assert data['status'] == 'MFA_PENDING' and 'token' not in data
                    return {key: data[key] for key in ('challenge_id', 'ticket')}

                async def login(person):
                    pending = await ticket(person)
                    await request(person, 'GET', '/me', token=pending['ticket'], expected=401)
                    Clock.current += timedelta(seconds=31)
                    verified = await post(person, '/auth/login/mfa', pending | {'code': person['totp'].at(Clock.current)})
                    proof = {key: verified.json()['data'][key] for key in ('challenge_id', 'ticket')}
                    exchanged = await post(person, '/auth/session/exchange', proof)
                    await post(person, '/auth/session/exchange', proof, expected=401)
                    token = exchanged.json()['data']['token']
                    await request(person, 'GET', '/me', token=token)
                    return token

                async def prepare(index, role):
                    person = {'email': f'{prefix}-{index}@example.org', 'password': password}
                    client = AsyncClient(transport=ASGITransport(app=app, client=(f'192.0.2.{index}', 1000)), base_url='http://test')
                    clients.append(client)
                    person['client'] = client
                    if role == 'Customer':
                        await post(person, '/auth/register', {'email': person['email'], 'full_name': 'E2E Fixture', 'password': password}, expected=202)
                        await bootstrap(person['email'], role, True)
                    else:
                        await bootstrap(person['email'], role, False)
                        await post(person, '/auth/email-otp/send', {'email': person['email']}, expected=202)
                    await post(person, '/auth/email-otp/verify', {'email': person['email'], 'password': password,
                                                               'code': inbox.messages[person['email'], EMAIL_OTP]})
                    pending = await ticket(person)
                    setup = await post(person, '/mfa/enroll/start', pending)
                    person['totp'] = pyotp.parse_uri(setup.json()['data']['otpauth_uri'])
                    Clock.current += timedelta(seconds=31)
                    await post(person, '/mfa/enroll/confirm', pending | {'code': person['totp'].at(Clock.current)})
                    person['token'] = await login(person)
                    me = (await request(person, 'GET', '/me', token=person['token'])).json()['data']
                    person['id'] = me['id']
                    assert me['role'] == role
                    return person

                alice, bob = await prepare(1, 'Customer'), await prepare(2, 'Customer')
                staff, admin = await prepare(3, 'Support_Staff'), await prepare(4, 'System_Admin')
                token_a, token_b = alice['token'], await login(alice)
                own_id = (await request(alice, 'GET', '/me/demo-account', token=token_a)).json()['data']['id']
                await request(alice, 'GET', '/me/demo-account/' + own_id, token=token_b)
                await request(bob, 'GET', '/me/demo-account/' + own_id, token=bob['token'], expected=404)
                sessions = (await request(alice, 'GET', '/me/sessions', token=token_a)).json()['data']
                other_id = next(row['id'] for row in sessions if not row['current'])
                await request(alice, 'DELETE', '/me/sessions/' + other_id, token=token_a, expected=204)
                await request(alice, 'GET', '/me', token=token_b, expected=401)
                await request(alice, 'GET', '/me', token=token_a)
                directory = (await request(staff, 'GET', '/staff/customers', token=staff['token'])).json()['data']
                assert directory and all(set(row) == {'id', 'masked_email', 'masked_name', 'status'} for row in directory)
                for person in (alice, staff):
                    await request(person, 'GET', '/admin/users', token=person['token'], expected=403)

                async def step(action, target, value=None):
                    Clock.current += timedelta(seconds=31)
                    reply = await post(admin, '/me/step-up', {'action': action, 'target_id': target,
                        'value': value, 'password': password, 'code': admin['totp'].at(Clock.current)}, admin['token'])
                    return reply.json()['data']

                proof = await step('change_role', bob['id'], 'Support_Staff')
                second_admin_session = await login(admin)
                await request(admin, 'PATCH', f"/admin/users/{bob['id']}/role", {'role': 'Support_Staff', 'step_up': proof}, second_admin_session, 403)
                await request(admin, 'PATCH', f"/admin/users/{bob['id']}/role", {'role': 'Customer', 'step_up': proof}, admin['token'], 403)
                await request(admin, 'PATCH', f"/admin/users/{bob['id']}/status", {'status': 'ACTIVE', 'step_up': proof}, admin['token'], 403)
                await request(admin, 'PATCH', f"/admin/users/{alice['id']}/role", {'role': 'Support_Staff', 'step_up': proof}, admin['token'], 403)
                changed = await request(admin, 'PATCH', f"/admin/users/{bob['id']}/role", {'role': 'Support_Staff', 'step_up': proof}, admin['token'])
                await request(bob, 'GET', '/me', token=bob['token'], expected=401)
                bob['token'] = await login(bob)
                await request(bob, 'GET', '/staff/customers', token=bob['token'])
                await request(admin, 'PATCH', f"/admin/users/{bob['id']}/role", {'role': 'Support_Staff', 'step_up': proof}, admin['token'], 403)
                proof = await step('revoke_sessions', alice['id'])
                await post(admin, f"/admin/users/{alice['id']}/sessions/revoke", {'step_up': proof}, admin['token'])
                await request(alice, 'GET', '/me', token=token_a, expected=401)
                alice['token'] = await login(alice)
                old_token = alice['token']
                await post(alice, '/auth/password-reset/request', {'email': alice['email']}, expected=202)
                reset = inbox.messages[alice['email'], RESET]
                alice['password'] = 'A changed E2E fixture passphrase!'
                await post(alice, '/auth/password-reset/confirm', {'email': alice['email'], 'token': reset, 'password': alice['password']})
                await request(alice, 'GET', '/me', token=old_token, expected=401)
                alice['token'] = await login(alice)
                await post(alice, '/auth/logout', None, alice['token'], 204)
                await request(alice, 'GET', '/me', token=alice['token'], expected=401)
                request_id = UUID(changed.headers['x-request-id'])
                async with app.state.database.transaction() as db:
                    event = await db.scalar(select(SecurityEvent).where(SecurityEvent.request_id == request_id))
                    assert str(event.subject_id) == bob['id'] and str(event.actor_id) == admin['id']
                    queued = await db.scalar(select(AuditOutbox).where(AuditOutbox.event_id == event.event_id))
                    assert queued.payload and str(request_id) in queued.payload
                for _ in range(1000):
                    job = await claim(worker)
                    if job is None:
                        break
                    await deliver(worker, Archive(worker), job)
                async with worker.transaction() as db:
                    stored = await db.scalar(select(AuditOutbox).where(AuditOutbox.event_id == event.event_id))
                    assert stored.delivery_state == 'DELIVERED' and stored.version_id == f'pg:{event.event_id}'
                detail = (await request(admin, 'GET', f'/admin/audit-events/{event.event_id}', token=admin['token'])).json()['data']
                assert detail['archive_status'] == 'STORED' and detail['subject_id'] == bob['id']
            finally:
                await worker.close()
                for client in clients:
                    await client.aclose()

    asyncio.run(check())
