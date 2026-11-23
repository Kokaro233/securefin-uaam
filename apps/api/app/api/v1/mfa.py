from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StringConstraints
from starlette.exceptions import HTTPException

from app.api.v1.auth import Result, limit
from app.api.v1.schemas import ErrorResponse

router = APIRouter(responses={
    code: {"model": ErrorResponse} for code in (401, 422, 429, 500, 503)
})


class Ticket(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    challenge_id: UUID
    ticket: Annotated[SecretStr, Field(min_length=43, max_length=43)]


class Totp(Ticket):
    code: Annotated[str, StringConstraints(pattern=r"^[0-9]{6}$")]


class Recovery(Ticket):
    code: Annotated[str, StringConstraints(pattern=r"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{8}){3}$")]


class Enrollment(BaseModel):
    secret: str
    otpauth_uri: str
    qr_png_base64: str


class Enrolled(BaseModel):
    status: Literal["MFA_ENROLLED"] = "MFA_ENROLLED"
    recovery_codes: list[str]


class FactorVerified(BaseModel):
    status: Literal["MFA_VERIFIED"]
    challenge_id: UUID
    ticket: str


async def get_mfa(request, form, action):
    mfa = getattr(request.app.state, "mfa", None)
    if mfa is None:
        raise HTTPException(503)
    await limit(mfa.auth, request, action, str(form.challenge_id))
    return mfa


@router.post("/mfa/enroll/start")
async def enroll_start(form: Ticket, request: Request) -> Result[Enrollment]:
    mfa = await get_mfa(request, form, "mfa-enroll-start")
    result = await mfa.start(form.challenge_id, form.ticket.get_secret_value())
    if result is None:
        raise HTTPException(401)
    return Result(data=Enrollment(**result))


@router.post("/mfa/enroll/confirm")
async def enroll_confirm(form: Totp, request: Request) -> Result[Enrolled]:
    mfa = await get_mfa(request, form, "mfa-enroll-confirm")
    codes = await mfa.confirm(form.challenge_id, form.ticket.get_secret_value(), form.code, request.state.request_id)
    if codes is None:
        raise HTTPException(401)
    return Result(data=Enrolled(recovery_codes=codes))


async def verify(form, request, *, recovery):
    mfa = await get_mfa(request, form, "mfa-recovery" if recovery else "mfa-login")
    result = await mfa.verify(
        form.challenge_id, form.ticket.get_secret_value(),
        form.code, request.state.request_id, recovery=recovery,
    )
    if result is None:
        raise HTTPException(401)
    return Result(data=FactorVerified(**result))


@router.post("/auth/login/mfa")
async def verify_totp(form: Totp, request: Request) -> Result[FactorVerified]:
    return await verify(form, request, recovery=False)


@router.post("/mfa/recovery/verify")
async def verify_recovery(form: Recovery, request: Request) -> Result[FactorVerified]:
    return await verify(form, request, recovery=True)


@router.get("/me")
async def me():
    # M4 adds the only credential accepted for this route: a verified session.
    raise HTTPException(401)
