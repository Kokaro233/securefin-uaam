import logging
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel
from starlette.exceptions import HTTPException

from app.api.v1.auth import Result, limit
from app.api.v1.mfa import Ticket
from app.api.v1.schemas import ErrorResponse, PublicUser
from app.deployment import cloud
from app.integrations.redis.sessions import SessionUnavailable

log = logging.getLogger("securefin.sessions")
router = APIRouter(responses={code: {"model": ErrorResponse} for code in (401, 422, 429, 503)})


class IssuedSession(BaseModel):
    token: str
    expires_at: int


def service(request):
    return getattr(request.app.state, "sessions", None)


def bearer(request):
    if cloud():
        headers = request.headers.getlist("x-securefin-user-token")
        return headers[0] if len(headers) == 1 and headers[0] else None
    headers = request.headers.getlist("Authorization")
    if len(headers) != 1:
        return None
    scheme, _, value = headers[0].partition(" ")
    return value if scheme.lower() == "bearer" and value else None


def unavailable(request):
    log.warning("Session store unavailable for request %s", request.state.request_id)
    return HTTPException(503)


async def current_user(request: Request):
    sessions, token = service(request), bearer(request)
    if not sessions or not token:
        raise HTTPException(401)
    try:
        user = await sessions.current(token)
    except SessionUnavailable:
        raise unavailable(request) from None
    if user is None:
        raise HTTPException(401)
    request.state.actor_id = user.id
    return user


@router.post("/auth/session/exchange")
async def exchange(form: Ticket, request: Request) -> Result[IssuedSession]:
    sessions = service(request)
    if sessions is None:
        raise HTTPException(503)
    await limit(sessions.mfa.auth, request, "session-exchange", str(form.challenge_id))
    try:
        issued = await sessions.exchange(form.challenge_id, form.ticket.get_secret_value(), request.state.request_id)
    except SessionUnavailable:
        raise unavailable(request) from None
    if issued is None:
        raise HTTPException(401)
    return Result(data=IssuedSession(**issued))


@router.get("/me")
async def me(user: Annotated[object, Depends(current_user)]) -> Result[PublicUser]:
    return Result(data=PublicUser.model_validate(user))


@router.post("/auth/logout", status_code=204)
async def logout(request: Request) -> Response:
    sessions, token = service(request), bearer(request)
    if sessions is None:
        raise HTTPException(503)
    if token:
        try:
            await sessions.logout(token, request.state.request_id)
        except SessionUnavailable:
            raise unavailable(request) from None
    return Response(status_code=204)
