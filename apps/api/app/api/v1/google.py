import json
from datetime import UTC, datetime
from secrets import token_urlsafe
from typing import Annotated
from uuid import UUID

import httpx
from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, StringConstraints
from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from starlette.exceptions import HTTPException

from app.api.dependencies import Actor
from app.api.v1.auth import limit
from app.api.v1.mfa import Ticket
from app.api.v1.sessions import bearer, service, unavailable
from app.deployment import source_ip
from app.integrations.redis.sessions import fingerprint
from app.modules.audit.service import record
from app.modules.email_verification.challenges import MFA_LOGIN, MFA_VERIFIED
from app.modules.identity.models import MfaCredential, OidcIdentity, User
from app.modules.mfa.step_up import check

router = APIRouter()


class Callback(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    state: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{43}$")]
    code: Annotated[str, StringConstraints(min_length=1, max_length=2048)]


def settings(request):
    google, sessions = getattr(request.app.state, "google", None), service(request)
    if not google or not sessions:
        raise HTTPException(503)
    return google, sessions


def state_key(state):
    return "securefin:google:" + fingerprint(state)


async def start(google, sessions, binding=None):
    state, nonce, verifier = token_urlsafe(32), token_urlsafe(32), token_urlsafe(32)
    data = json.dumps({"nonce": nonce, "verifier": verifier, "binding": binding})
    try:
        if not await sessions.store.redis.set(state_key(state), data, ex=300, nx=True):
            raise HTTPException(503)
    except RedisError:
        raise HTTPException(503) from None
    return {"data": {"url": google.authorize(state, nonce, verifier), "state": state}}


@router.post("/auth/google/start")
async def login_start(request: Request):
    google, sessions = settings(request)
    await limit(sessions.mfa.auth, request, "google-login", source_ip(request))
    return await start(google, sessions)


@router.post("/me/google/link/start")
async def link_start(form: Ticket, request: Request, actor: Actor):
    google, sessions = settings(request)
    await limit(sessions.mfa.auth, request, "google-link", str(actor.id))
    token = bearer(request)
    checked = sessions.tokens.verify(token)
    if checked is None:
        raise HTTPException(401)
    _, claims = checked
    async with sessions.database.transaction() as db:
        user, challenge = await check(sessions, db, actor, claims, token, "google_link",
                                      actor.id, None, form)
        challenge.consumed_at = datetime.now(UTC)
        binding = {"id": str(user.id), "version": user.auth_version, "jti": claims["jti"], "fingerprint": fingerprint(token)}
    return await start(google, sessions, binding)


@router.post("/auth/google/callback")
async def callback(form: Callback, request: Request):
    google, sessions = settings(request)
    await limit(sessions.mfa.auth, request, "google-callback", fingerprint(form.state))
    try:
        raw = await sessions.store.redis.getdel(state_key(form.state))
    except RedisError:
        raise unavailable(request) from None
    if raw is None:
        raise HTTPException(401)
    state = json.loads(raw)
    try:
        subject = await google.subject(form.code, state["nonce"], state["verifier"])
    except httpx.HTTPError:
        raise HTTPException(503) from None
    if not subject:
        raise HTTPException(401)

    binding = state["binding"]
    async with sessions.database.transaction() as db:
        if binding:
            user = await db.get(User, UUID(binding["id"]), with_for_update=True)
            if not user or user.status != "ACTIVE" or user.auth_version != binding["version"]:
                raise HTTPException(401)
            try:
                marker = await sessions.store.redis.get(sessions.store.key(binding["jti"]))
            except RedisError:
                raise unavailable(request) from None
            if marker != binding["fingerprint"].encode("ascii"):
                raise HTTPException(401)
            db.add(OidcIdentity(user_id=user.id, provider="google", provider_sub=subject))
            await record(db, request.state.request_id, "GOOGLE_LINKED", user.id, subject_id=user.id)
            try:
                await db.flush()
            except IntegrityError:
                raise HTTPException(409) from None
            return {"data": {"status": "LINKED"}}
        owner = select(OidcIdentity.user_id).where(OidcIdentity.provider == "google", OidcIdentity.provider_sub == subject)
        user = await db.scalar(select(User).where(User.id == owner.scalar_subquery()).with_for_update())
        if not user or user.status != "ACTIVE" or not user.email_verified:
            raise HTTPException(401)
        credential = await db.get(MfaCredential, user.id)
        if not credential or not credential.enabled_at:
            raise HTTPException(401)
        auth = sessions.mfa.auth
        await auth.challenges.invalidate(db, user.id, (MFA_VERIFIED,), datetime.now(UTC))
        challenge_id, ticket = await auth.challenges.issue(db, user, MFA_LOGIN)
        return {"data": {"status": "MFA_PENDING", "purpose": "MFA_LOGIN", "challenge_id": challenge_id, "ticket": ticket}}


@router.post("/me/google/unlink")
async def unlink(form: Ticket, request: Request, actor: Actor):
    _, sessions = settings(request)
    token = bearer(request)
    verified = sessions.tokens.verify(token)
    if not verified:
        raise HTTPException(401)
    _, claims = verified
    await limit(sessions.mfa.auth, request, "google-unlink", str(actor.id))
    async with sessions.database.transaction() as db:
        user, challenge = await check(sessions, db, actor, claims, token, "google_unlink",
                                      actor.id, None, form)
        identity = await db.scalar(select(OidcIdentity).where(
            OidcIdentity.user_id == user.id, OidcIdentity.provider == "google"))
        if identity is None:
            raise HTTPException(404)
        await db.delete(identity)
        challenge.consumed_at = datetime.now(UTC)
        user.auth_version += 1
        await record(db, request.state.request_id, "GOOGLE_UNLINKED", user.id, subject_id=user.id)
    return {"data": {"status": "UNLINKED"}}
