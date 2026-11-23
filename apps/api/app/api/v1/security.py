from datetime import UTC, datetime
from typing import Annotated

from anyio.to_thread import run_sync
from fastapi import APIRouter, Request, Response
from pydantic import Field, SecretStr
from sqlalchemy import select
from starlette.exceptions import HTTPException

from app.api.v1.auth import limit
from app.api.v1.customer import Actor
from app.api.v1.mfa import Ticket
from app.api.v1.sessions import bearer, service, unavailable
from app.integrations.redis.sessions import SessionUnavailable
from app.modules.email_verification.challenges import MFA_PURPOSES, MFA_VERIFIED
from app.modules.identity.models import MfaCredential, OidcIdentity, SecurityEvent

router = APIRouter(prefix="/me")


class PasswordChange(Ticket):
    password: Annotated[SecretStr, Field(min_length=12, max_length=128)]


def index_owner(actor):
    return f"{actor.id}:{actor.auth_version}"


@router.get("/security-summary")
async def summary(request: Request, actor: Actor):
    sessions = service(request)
    try:
        members = await sessions.store.members(index_owner(actor))
    except SessionUnavailable:
        raise unavailable(request) from None
    async with sessions.database.transaction() as db:
        mfa = await db.get(MfaCredential, actor.id)
        google = await db.scalar(select(OidcIdentity.id).where(
            OidcIdentity.user_id == actor.id, OidcIdentity.provider == "google",
        ))
    return {"data": {"email_verified": actor.email_verified, "mfa_enabled": bool(mfa and mfa.enabled_at),
                     "google_linked": google is not None, "active_sessions": len(members)}}


async def own_sessions(request, actor):
    sessions = service(request)
    verified = sessions.tokens.verify(bearer(request))
    if not verified:
        raise HTTPException(401)
    _, claims = verified
    try:
        return sessions.store, claims["jti"], await sessions.store.members(index_owner(actor))
    except SessionUnavailable:
        raise unavailable(request) from None


@router.get("/sessions")
async def sessions_list(request: Request, actor: Actor):
    _, current, members = await own_sessions(request, actor)
    return {"data": [{"id": jti, "expires_at": expires, "current": jti == current} for jti, expires in members]}


async def revoke(request, actor, session_id=None):
    store, current, members = await own_sessions(request, actor)
    ids = [jti for jti, _ in members if jti != current and (session_id is None or jti == session_id)]
    if session_id is not None and not ids:
        raise HTTPException(404)
    try:
        await store.revoke_owned(index_owner(actor), ids)
    except SessionUnavailable:
        raise unavailable(request) from None
    return Response(status_code=204)


@router.delete("/sessions")
async def revoke_others(request: Request, actor: Actor):
    return await revoke(request, actor)


@router.delete("/sessions/{session_id}")
async def revoke_session(session_id: str, request: Request, actor: Actor):
    return await revoke(request, actor, session_id)


@router.get("/security-events")
async def events(request: Request, actor: Actor):
    async with request.app.state.database.transaction() as db:
        rows = await db.execute(select(SecurityEvent.event_type, SecurityEvent.result, SecurityEvent.occurred_at)
                                .where(SecurityEvent.actor_id == actor.id)
                                .order_by(SecurityEvent.occurred_at.desc(), SecurityEvent.event_id).limit(25))
        return {"data": [dict(row) for row in rows.mappings()]}


@router.post("/change-password", status_code=204)
async def change_password(form: PasswordChange, request: Request, actor: Actor):
    sessions = service(request)
    auth = sessions.mfa.auth
    await limit(auth, request, "change-password", str(actor.id))
    token = bearer(request)
    verified = sessions.tokens.verify(token)
    if not verified:
        raise HTTPException(401)
    _, claims = verified
    encoded = await run_sync(auth.hasher.hash, form.password.get_secret_value(), limiter=auth.slots)
    async with sessions.database.transaction() as db:
        bound = await sessions.mfa.bind(db, form.challenge_id, form.ticket.get_secret_value(), MFA_VERIFIED)
        if not bound or bound[0].id != actor.id or bound[0].auth_version != actor.auth_version:
            raise HTTPException(403)
        user, challenge = bound
        if int(challenge.created_at.timestamp()) < claims["iat"]:
            raise HTTPException(403)
        try:
            if not await sessions.store.contains(claims["jti"], token):
                raise HTTPException(401)
        except SessionUnavailable:
            raise unavailable(request) from None
        now = datetime.now(UTC)
        user.password_hash, user.password_changed_at = encoded, now
        user.auth_version += 1
        challenge.consumed_at = now
        await auth.challenges.invalidate(db, user.id, MFA_PURPOSES, now)
        db.add(SecurityEvent(actor_id=user.id, request_id=request.state.request_id,
                             event_type="PASSWORD_CHANGED", result="SUCCESS"))
    return Response(status_code=204)
