from datetime import UTC, datetime
from secrets import token_hex
from typing import Annotated

from fastapi import APIRouter, Request, Response
from pydantic import BaseModel, Field, SecretStr
from sqlalchemy import delete, select
from starlette.exceptions import HTTPException

from app.api.dependencies import Actor
from app.api.v1.auth import Result, limit
from app.api.v1.mfa import Ticket
from app.api.v1.sessions import bearer, service, unavailable
from app.integrations.redis.sessions import SessionUnavailable
from app.modules.audit.service import record
from app.modules.email_verification.challenges import MFA_PURPOSES
from app.modules.identity.models import (
    MfaCredential,
    MfaRecoveryCode,
    OidcIdentity,
    SecurityEvent,
)
from app.modules.mfa.step_up import check

router = APIRouter(prefix="/me")


class SessionView(BaseModel):
    id: str
    issued_at: int
    expires_at: int
    current: bool


class OwnEvent(BaseModel):
    event_type: str
    result: str
    occurred_at: datetime


class SecuritySummary(BaseModel):
    email_verified: bool
    mfa_enabled: bool
    google_linked: bool
    active_sessions: int
    google_available: bool
    mfa_replacement_available: bool = False
    recovery_regeneration_available: bool = True


class PasswordChange(Ticket):
    password: Annotated[SecretStr, Field(min_length=12, max_length=128)]


def index_owner(actor):
    return f"{actor.id}:{actor.auth_version}"


@router.get("/security-summary")
async def summary(request: Request, actor: Actor) -> Result[SecuritySummary]:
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
                     "google_linked": google is not None, "active_sessions": len(members),
                     "google_available": getattr(request.app.state, "google", None) is not None}}


async def own_sessions(request, actor):
    sessions = service(request)
    verified = sessions.tokens.verify(bearer(request))
    if not verified:
        raise HTTPException(401)
    _, claims = verified
    try:
        return claims["jti"], await sessions.store.members(index_owner(actor))
    except SessionUnavailable:
        raise unavailable(request) from None


@router.get("/sessions")
async def sessions_list(request: Request, actor: Actor) -> Result[list[SessionView]]:
    current, members = await own_sessions(request, actor)
    return {"data": [{"id": jti, "issued_at": expires - 900, "expires_at": expires, "current": jti == current} for jti, expires in members]}


async def revoke(request, actor, session_id=None):
    current, members = await own_sessions(request, actor)
    ids = [jti for jti, _ in members if jti != current and (session_id is None or jti == session_id)]
    if session_id is not None and not ids:
        raise HTTPException(404)
    try:
        await service(request).revoke(request.state.request_id, actor.id, ids, index_owner(actor))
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
async def events(request: Request, actor: Actor) -> Result[list[OwnEvent]]:
    async with request.app.state.database.transaction() as db:
        rows = await db.execute(select(SecurityEvent.event_type, SecurityEvent.result, SecurityEvent.occurred_at)
                                .where((SecurityEvent.actor_id == actor.id) | (SecurityEvent.subject_id == actor.id))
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
    encoded = await auth.password_work(auth.hasher.hash, form.password.get_secret_value())
    async with sessions.database.transaction() as db:
        user, challenge = await check(sessions, db, actor, claims, token, "change_password",
                                      actor.id, form.password.get_secret_value(), form)
        now = datetime.now(UTC)
        user.password_hash, user.password_changed_at = encoded, now
        user.auth_version += 1
        challenge.consumed_at = now
        await auth.challenges.invalidate(db, user.id, MFA_PURPOSES, now)
        await record(db, request.state.request_id, "PASSWORD_CHANGED", user.id, subject_id=user.id)
    return Response(status_code=204)


class RecoveryCodes(BaseModel):
    recovery_codes: list[str]


@router.post("/recovery-codes/regenerate")
async def regenerate_recovery_codes(form: Ticket, request: Request, actor: Actor) -> Result[RecoveryCodes]:
    sessions = service(request)
    await limit(sessions.mfa.auth, request, "regenerate-recovery", str(actor.id))
    token = bearer(request)
    verified = sessions.tokens.verify(token)
    if not verified:
        raise HTTPException(401)
    _, claims = verified
    async with sessions.database.transaction() as db:
        try:
            user, proof = await check(sessions, db, actor, claims, token,
                                      "regenerate_recovery_codes", actor.id, None, form)
        except SessionUnavailable:
            raise unavailable(request) from None
        raw = [token_hex(16) for _ in range(8)]
        await db.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id))
        db.add_all(MfaRecoveryCode(user_id=user.id, code_hash=sessions.mfa.recovery_digest(user.id, code),
                                  key_version=sessions.mfa.recovery_version)
                   for code in raw)
        proof.consumed_at = datetime.now(UTC)
        await record(db, request.state.request_id, "RECOVERY_CODES_REGENERATED", user.id, subject_id=user.id)
    return Result(data=RecoveryCodes(recovery_codes=["-".join(code[i:i + 8] for i in range(0, 32, 8)) for code in raw]))
