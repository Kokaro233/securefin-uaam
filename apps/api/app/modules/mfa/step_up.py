import hmac
import json
from datetime import UTC, datetime

from starlette.exceptions import HTTPException

from app.modules.audit.service import record
from app.modules.authorization.policy import Permission, require
from app.modules.email_verification.challenges import STEP_UP
from app.modules.identity.models import MfaCredential, User
from app.modules.mfa.service import matching_step


def binding(auth, jti, action, target, value):
    encoded = json.dumps([jti, action, str(target), value], separators=(",", ":")).encode()
    return {"request": hmac.digest(auth.challenges.key, encoded, "sha256").hex()}


async def issue(sessions, actor, token, action, target, value, password, code, request_id):
    if action in ("change_password", "google_link", "google_unlink", "regenerate_recovery_codes"):
        if target != actor.id:
            raise HTTPException(403)
    else:
        require(actor, Permission(action))
    verified = sessions.tokens.verify(token)
    if verified is None:
        raise HTTPException(401)
    _, claims = verified
    if action == "change_role" and value not in ("Customer", "Support_Staff", "System_Admin"):
        raise HTTPException(422)
    if action == "change_status" and value not in ("ACTIVE", "DISABLED"):
        raise HTTPException(422)
    if action == "change_password" and (not isinstance(value, str) or not 12 <= len(value) <= 128):
        raise HTTPException(422)
    if action in ("revoke_sessions", "google_link", "google_unlink", "regenerate_recovery_codes") and value is not None:
        raise HTTPException(422)
    auth = sessions.mfa.auth
    async with sessions.database.transaction() as db:
        user = await db.get(User, actor.id, with_for_update=True)
        if not user or user.auth_version != actor.auth_version or user.status != "ACTIVE":
            raise HTTPException(401)
        if not await sessions.store.contains(claims["jti"], token):
            raise HTTPException(401)
        credential = await db.get(MfaCredential, user.id)
        if not credential or credential.enabled_at is None:
            raise HTTPException(403)
        if not await auth.password_work(auth.verify, user.password_hash, password):
            raise HTTPException(403)
        secret = await sessions.mfa.decrypt(user, credential)
        step = matching_step(secret, code, credential.last_accepted_step, datetime.now(UTC))
        if step is None:
            raise HTTPException(403)
        credential.last_accepted_step = step
        context = binding(auth, claims["jti"], action, target, value)
        challenge_id, ticket = await auth.challenges.issue(db, user, STEP_UP, binding=context)
        await record(db, request_id, "STEP_UP_VERIFIED", user.id, subject_id=target, operation=action)
    return {"challenge_id": challenge_id, "ticket": ticket}


async def check(sessions, db, actor, claims, token, action, target, value, proof):
    bound = await sessions.mfa.bind(db, proof.challenge_id, proof.ticket.get_secret_value(), STEP_UP)
    if not bound:
        raise HTTPException(403)
    current, challenge = bound
    context = binding(sessions.mfa.auth, claims["jti"], action, target, value)
    if current.id != actor.id or challenge.binding != context:
        raise HTTPException(403)
    if current.auth_version != claims["auth_version"] or not await sessions.store.contains(claims["jti"], token):
        raise HTTPException(401)
    return current, challenge
