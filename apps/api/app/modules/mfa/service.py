import hmac
from base64 import b64encode
from datetime import UTC, datetime
from io import BytesIO
from secrets import token_hex

import pyotp
import qrcode
from sqlalchemy import and_, or_, select

from app.modules.audit.service import record
from app.modules.authentication.service import ENROLL
from app.modules.email_verification.challenges import (
    MFA_ENROLL,
    MFA_LOGIN,
    MFA_VERIFIED,
)
from app.modules.identity.models import (
    EmailChallenge,
    MfaCredential,
    MfaRecoveryCode,
    User,
)


def matching_step(secret, code, last_step, now):
    totp = pyotp.TOTP(secret)
    step = totp.timecode(now)
    for candidate in (step, step - 1, step + 1):
        if (last_step is None or candidate > last_step) and hmac.compare_digest(
            totp.generate_otp(candidate), code,
        ):
            return candidate
    return None


class Mfa:
    def __init__(self, auth, cipher, recovery_key, recovery_version="local-v1", retired_recovery_keys=None):
        self.auth, self.cipher, self.recovery_key = auth, cipher, recovery_key
        self.recovery_version = recovery_version
        self.recovery_keys = {recovery_version: recovery_key} | (retired_recovery_keys or {})
        if (not isinstance(recovery_version, str) or not 1 <= len(recovery_version) <= 64
                or recovery_version in (retired_recovery_keys or {}) or len(self.recovery_keys) > 5
                or any(not isinstance(name, str) or not 1 <= len(name) <= 64 or len(key) != 32
                       for name, key in self.recovery_keys.items())):
            raise ValueError("Invalid recovery key versions")

    async def bind(self, session, challenge_id, ticket, purpose):
        owner = select(EmailChallenge.user_id).where(EmailChallenge.challenge_id == challenge_id).scalar_subquery()
        user = await session.scalar(select(User).where(User.id == owner).with_for_update())
        required_status = ENROLL if purpose == MFA_ENROLL else "ACTIVE"
        if not user or not user.email_verified or user.status != required_status:
            return None
        challenge = await session.get(EmailChallenge, challenge_id)
        if (
            challenge is None or challenge.purpose != purpose or challenge.consumed_at is not None
            or challenge.expires_at <= datetime.now(UTC) or challenge.attempts >= 5
        ):
            return None
        expected = self.auth.challenges.digest(user, challenge_id, purpose, ticket)
        if not hmac.compare_digest(expected, challenge.otp_hmac):
            return None
        return user, challenge

    async def decrypt(self, user, credential):
        raw = await self.cipher.decrypt(user.id, credential.encrypted_totp_secret, credential.key_version)
        if credential.key_version != self.cipher.version:
            credential.encrypted_totp_secret = await self.cipher.encrypt(user.id, raw)
            credential.key_version = self.cipher.version
        return raw.decode("ascii")

    async def start(self, challenge_id, ticket):
        async with self.auth.database.transaction() as session:
            bound = await self.bind(session, challenge_id, ticket, MFA_ENROLL)
            if not bound:
                return None
            user, challenge = bound
            credential = await session.get(MfaCredential, user.id)
            if credential and credential.enabled_at:
                return None
            if credential and credential.enrollment_challenge_id == challenge.challenge_id:
                secret = await self.decrypt(user, credential)
            else:
                secret = pyotp.random_base32()
                encrypted = await self.cipher.encrypt(user.id, secret.encode("ascii"))
                if credential is None:
                    credential = MfaCredential(user_id=user.id)
                    session.add(credential)
                credential.encrypted_totp_secret = encrypted
                credential.key_version = self.cipher.version
                credential.enrollment_challenge_id = challenge.challenge_id
            label = user.email_normalized
        uri = pyotp.TOTP(secret).provisioning_uri(name=label, issuer_name="SecureFin")
        with BytesIO() as image:
            qrcode.make(uri).save(image, format="PNG")
            qr_png = b64encode(image.getvalue()).decode("ascii")
        return {"secret": secret, "otpauth_uri": uri, "qr_png_base64": qr_png}

    def recovery_digest(self, user_id, code, version=None):
        message = f"securefin:recovery:{user_id}:{code}".encode("ascii")
        return hmac.digest(self.recovery_keys[version or self.recovery_version], message, "sha256").hex()

    async def confirm(self, challenge_id, ticket, code, request_id):
        async with self.auth.database.transaction() as session:
            bound = await self.bind(session, challenge_id, ticket, MFA_ENROLL)
            if not bound:
                return None
            user, challenge = bound
            credential = await session.get(MfaCredential, user.id)
            if not credential or credential.enabled_at or credential.enrollment_challenge_id != challenge_id:
                return None
            secret = await self.decrypt(user, credential)
            now = datetime.now(UTC)
            step = matching_step(secret, code, credential.last_accepted_step, now)
            if step is None:
                challenge.attempts += 1
                return None
            raw_codes = [token_hex(16) for _ in range(8)]
            session.add_all(MfaRecoveryCode(
                user_id=user.id, code_hash=self.recovery_digest(user.id, code), key_version=self.recovery_version,
            ) for code in raw_codes)
            credential.enabled_at, credential.last_accepted_step = now, step
            credential.enrollment_challenge_id = None
            challenge.consumed_at = now
            user.status = "ACTIVE"
            await record(session, request_id, "MFA_ENROLLED", user.id, subject_id=user.id)
        return ["-".join(code[i:i + 8] for i in range(0, 32, 8)) for code in raw_codes]

    async def verify(self, challenge_id, ticket, code, request_id, *, recovery=False):
        async with self.auth.database.transaction() as session:
            bound = await self.bind(session, challenge_id, ticket, MFA_LOGIN)
            if not bound:
                return None
            user, challenge = bound
            credential = await session.get(MfaCredential, user.id)
            if not credential or credential.enabled_at is None:
                return None
            now = datetime.now(UTC)
            if recovery:
                normalized = code.lower().replace("-", "")
                digests = [and_(MfaRecoveryCode.key_version == version,
                                MfaRecoveryCode.code_hash == self.recovery_digest(user.id, normalized, version))
                           for version in self.recovery_keys]
                recovery_record = await session.scalar(select(MfaRecoveryCode).where(
                    MfaRecoveryCode.user_id == user.id, or_(*digests),
                    MfaRecoveryCode.used_at.is_(None),
                ))
                if recovery_record is None:
                    challenge.attempts += 1
                    await record(session, request_id, "LOGIN_FAILED", subject_id=user.id, result="DENIED", operation="recovery_code")
                    return None
                recovery_record.used_at = now
            else:
                secret = await self.decrypt(user, credential)
                step = matching_step(secret, code, credential.last_accepted_step, now)
                if step is None:
                    challenge.attempts += 1
                    await record(session, request_id, "LOGIN_FAILED", subject_id=user.id, result="DENIED", operation="totp")
                    return None
                credential.last_accepted_step = step
            challenge.consumed_at = now
            action = "MFA_RECOVERY_USED" if recovery else "MFA_VERIFIED"
            await record(session, request_id, action, user.id, subject_id=user.id)
            proof_id, proof = await self.auth.challenges.issue(session, user, MFA_VERIFIED)
        return {"status": "MFA_VERIFIED", "challenge_id": proof_id, "ticket": proof}
