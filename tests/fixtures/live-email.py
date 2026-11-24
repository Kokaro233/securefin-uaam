import argparse
import json
import os
import ssl
from datetime import UTC, datetime
from pathlib import Path
from secrets import token_urlsafe
from uuid import uuid4

import httpx
import pyotp

root = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser()
parser.add_argument('phase', choices=['register', 'verify', 'login-reset', 'confirm-reset'])
parser.add_argument('--email')
parser.add_argument('--code')
args = parser.parse_args()
path = root / '.secrets/live-email-v2.json'
context = ssl.create_default_context(cafile=str(root / '.secrets/ingress-ca.pem'))


def save(value):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), 'w') as f:
        json.dump(value, f)


with httpx.Client(base_url='https://localhost:8443', verify=context, trust_env=False, timeout=20) as client:
    def post(route, data):
        reply = client.post('/v1' + route, json=data)
        if reply.status_code not in (200, 202):
            raise SystemExit(json.dumps({'route': route, 'status': reply.status_code,
                                        'error_code': reply.json().get('error', {}).get('code')}))
        return reply

    def credentials(state):
        return {'email': state['email'], 'password': state['password']}

    def ticket(data):
        return {k: data[k] for k in ('challenge_id', 'ticket')}

    def remember(state, operation, response):
        state['requests'].append({'operation': operation, 'status': response.status_code,
                                  'request_id': response.headers['x-request-id']})

    if args.phase == 'register':
        if path.exists() or not args.email:
            raise SystemExit('Provide a controlled mailbox; existing acceptance state is preserved')
        local, domain = args.email.rsplit('@', 1)
        state = {'email': local + '+securefin-v2-' + uuid4().hex[:8] + '@' + domain,
                 'password': token_urlsafe(32), 'started_at': datetime.now(UTC).isoformat(), 'requests': []}
        reply = post('/auth/register', credentials(state) | {'full_name': 'SecureFin email acceptance'})
        remember(state, 'register', reply)
        save(state)
        print('Registration accepted. Check the controlled inbox for the SecureFin verification email.')
    else:
        state = json.loads(path.read_text())
        if args.phase == 'verify':
            reply = post('/auth/email-otp/verify', credentials(state) | {'code': args.code})
            remember(state, 'email_verified', reply)
            pending = ticket(post('/auth/login/password', credentials(state)).json()['data'])
            setup = post('/mfa/enroll/start', pending).json()['data']
            state['totp_uri'] = setup['otpauth_uri']
            post('/mfa/enroll/confirm', pending | {'code': pyotp.parse_uri(state['totp_uri']).now()})
            state['enrolled_step'] = int(datetime.now(UTC).timestamp()) // 30
            save(state)
            print('Real email code verified and MFA enrolled. Wait for the next authenticator step before login-reset.')
        elif args.phase == 'login-reset':
            if int(datetime.now(UTC).timestamp()) // 30 <= state['enrolled_step']:
                raise SystemExit('Wait for the next authenticator step; replay protection remains enabled')
            pending = ticket(post('/auth/login/password', credentials(state)).json()['data'])
            proof = ticket(post('/auth/login/mfa', pending | {'code': pyotp.parse_uri(state['totp_uri']).now()}).json()['data'])
            state['old_session'] = post('/auth/session/exchange', proof).json()['data']['token']
            remember(state, 'reset_requested', post('/auth/password-reset/request', {'email': state['email']}))
            save(state)
            print('Normal password/TOTP login succeeded. Check the second real email for the reset credential.')
        else:
            new_password = state.setdefault('pending_password', token_urlsafe(32))
            # I keep the candidate locally in case the gateway loses the response after a commit.
            save(state)
            payload = {'email': state['email'], 'token': args.code, 'password': new_password}
            remember(state, 'reset_confirmed', post('/auth/password-reset/confirm', payload))
            old = client.get('/v1/me', headers={'Authorization': 'Bearer ' + state['old_session']})
            replay = client.post('/v1/auth/password-reset/confirm', json=payload)
            assert old.status_code == 401 and replay.status_code == 400
            pending = post('/auth/login/password', {'email': state['email'], 'password': new_password}).json()['data']
            assert pending['status'] == 'MFA_PENDING'
            assert client.post('/v1/auth/session/exchange', json=ticket(pending)).status_code == 401
            evidence = {'provider': 'EmailJS', 'mailbox': 'controlled Gmail plus alias', 'timestamp': datetime.now(UTC).isoformat(),
                        'requests': state['requests'], 'old_session_status': old.status_code, 'reset_replay_status': replay.status_code,
                        'password_reset_still_requires_mfa': True, 'mail_received': ['EMAIL_OTP', 'PASSWORD_RESET']}
            output = root / 'tests/evidence/backend-review-v2'
            output.mkdir(parents=True, exist_ok=True)
            (output / 'emailjs-live.json').write_text(json.dumps(evidence, indent=2) + '\n')
            state['password'] = new_password
            save(state)
            print('Real registration and reset email acceptance passed; credentials are excluded from evidence.')
