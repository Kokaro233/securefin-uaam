import json
from datetime import UTC, datetime
from hashlib import sha256
from uuid import uuid4

from sqlalchemy import select, text
from starlette.exceptions import HTTPException

from app.modules.authorization.policy import Permission, require
from app.modules.email_verification.challenges import MFA_VERIFIED
from app.modules.identity.models import AuditOutbox, MfaCredential, SecurityEvent, User


async def keep_an_admin(session, target, role, status):
    if target.role != "System_Admin" or target.status != "ACTIVE":
        return
    if role == "System_Admin" and status == "ACTIVE":
        return
    other = await session.scalar(select(User.id).where(
        User.id != target.id, User.role == "System_Admin", User.status == "ACTIVE",
        User.email_verified.is_(True),
    ).limit(1))
    if other is None:
        raise HTTPException(409)


def audit(session, request_id, actor, target, action, details, now):
    event_id = uuid4()
    metadata = {"target_id": str(target.id), **details}
    payload = {
        "event_id": str(event_id), "request_id": str(request_id), "actor_id": str(actor.id),
        "event_type": action.value, "result": "SUCCESS", "occurred_at": now.isoformat(),
        "metadata_redacted": metadata,
    }
    digest = sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    session.add(SecurityEvent(
        event_id=event_id, request_id=request_id, actor_id=actor.id, event_type=action.value,
        result="SUCCESS", occurred_at=now, metadata_redacted=metadata,
    ))
    return AuditOutbox(event_id=event_id, payload_hash=digest)


async def change_user(sessions, actor, token, target_id, action, requested, proof, request_id):
    require(actor, action)
    verified = sessions.tokens.verify(token)
    if verified is None:
        raise HTTPException(401)
    _, claims = verified
    async with sessions.database.transaction() as session:
        # I serialize changes across admins, so two demotions at the same time can't leave us with zero active admins.
        await session.execute(text("SELECT pg_advisory_xact_lock(523927104)"))
        bound = await sessions.mfa.bind(session, proof.challenge_id, proof.ticket.get_secret_value(), MFA_VERIFIED)
        if not bound:
            raise HTTPException(403)
        current, challenge = bound
        if current.id != actor.id or int(challenge.created_at.timestamp()) < claims["iat"]:
            raise HTTPException(403)
        if current.auth_version != actor.auth_version or not await sessions.store.contains(claims["jti"], token):
            raise HTTPException(401)
        require(current, action)
        target = await session.get(User, target_id, with_for_update=True)
        if target is None:
            raise HTTPException(404)

        details = {}
        if action == Permission.CHANGE_ROLE:
            if requested != "Customer" and target.status != "ACTIVE":
                raise HTTPException(409)
            await keep_an_admin(session, target, requested, target.status)
            details = {"previous_role": target.role, "role": requested}
            target.role = requested
        elif action == Permission.CHANGE_STATUS:
            status = requested
            if requested == "ACTIVE":
                credential = await session.get(MfaCredential, target.id)
                if not target.email_verified:
                    status = "PENDING_EMAIL"
                elif credential is None or credential.enabled_at is None:
                    status = "MFA_ENROLLMENT_REQUIRED"
            await keep_an_admin(session, target, target.role, status)
            details = {"previous_status": target.status, "status": status}
            target.status = status
        elif action != Permission.REVOKE_SESSIONS:
            raise ValueError("Unknown admin mutation")

        now = datetime.now(UTC)
        if now >= challenge.expires_at:
            raise HTTPException(403)
        target.auth_version += 1
        challenge.consumed_at = now
        outbox = audit(session, request_id, current, target, action, details, now)
        await session.flush()
        session.add(outbox)
        return target
