import logging
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, BackgroundTasks, Depends, Request
from pydantic import BaseModel, Field, SecretStr, StringConstraints
from starlette.exceptions import HTTPException

from app.api.v1.schemas import (
    EmailRequest,
    ErrorResponse,
    IdentityRequest,
    RegisterRequest,
)
from app.deployment import source_ip
from app.modules.authentication.service import Authentication
from app.modules.email_verification.challenges import EMAIL_OTP, RESET

log = logging.getLogger("securefin.auth")
router = APIRouter(prefix="/auth", responses={
    code: {"model": ErrorResponse} for code in (400, 401, 413, 415, 422, 429, 500, 503)
})


class VerifyEmail(EmailRequest):
    code: Annotated[str, StringConstraints(pattern=r"^[0-9]{6}$")]
    password: Annotated[SecretStr, Field(min_length=12, max_length=128)]


class ResetPassword(EmailRequest):
    token: Annotated[SecretStr, Field(min_length=43, max_length=43)]
    password: Annotated[SecretStr, Field(min_length=12, max_length=128)]


class Status(BaseModel):
    status: Literal["ACCEPTED", "EMAIL_VERIFIED", "PASSWORD_RESET"]


class MfaPending(BaseModel):
    status: Literal["MFA_PENDING"]
    purpose: Literal["MFA_LOGIN", "MFA_ENROLL"]
    challenge_id: UUID
    ticket: str


class Result[T](BaseModel):
    data: T


def get_auth(request: Request) -> Authentication:
    auth = getattr(request.app.state, "auth", None)
    if auth is None:
        raise HTTPException(503)
    return auth


Auth = Annotated[Authentication, Depends(get_auth)]


async def limit(auth, request, action, email):
    try:
        await auth.limiter.check(action, source_ip(request), email)
    except HTTPException as exc:
        if exc.status_code == 503:
            log.warning("Auth rate limiter unavailable for request %s", request.state.request_id)
        raise


def queue_mail(auth, tasks, request, email, result, purpose):
    if result:
        expires_at, secret = result
        tasks.add_task(auth.mailer.deliver, email, purpose, secret, expires_at, request.state.request_id)


@router.post("/register", status_code=202)
async def register(form: RegisterRequest, request: Request, tasks: BackgroundTasks, auth: Auth) -> Result[Status]:
    if not auth.mailer.ready(EMAIL_OTP):
        raise HTTPException(503)
    await limit(auth, request, "register", form.email)
    result = await auth.register(form.email, form.full_name)
    queue_mail(auth, tasks, request, form.email, result, EMAIL_OTP)
    return Result(data=Status(status="ACCEPTED"))


@router.post("/email-otp/send", status_code=202)
async def send_otp(form: EmailRequest, request: Request, tasks: BackgroundTasks, auth: Auth) -> Result[Status]:
    if not auth.mailer.ready(EMAIL_OTP):
        raise HTTPException(503)
    await limit(auth, request, "otp-send", form.email)
    result = await auth.request_email(form.email, EMAIL_OTP)
    queue_mail(auth, tasks, request, form.email, result, EMAIL_OTP)
    return Result(data=Status(status="ACCEPTED"))


@router.post("/email-otp/verify")
async def verify_otp(form: VerifyEmail, request: Request, auth: Auth) -> Result[Status]:
    await limit(auth, request, "otp-verify", form.email)
    if not await auth.verify_email(form.email, form.code, form.password.get_secret_value(), request.state.request_id):
        raise HTTPException(400)
    return Result(data=Status(status="EMAIL_VERIFIED"))


@router.post("/login/password")
async def login(form: IdentityRequest, request: Request, auth: Auth) -> Result[Status | MfaPending]:
    await limit(auth, request, "login", form.email)
    result = await auth.login(form.email, form.password.get_secret_value(), request.state.request_id)
    if result is None:
        raise HTTPException(401)
    data = MfaPending.model_validate(result) if result["status"] == "MFA_PENDING" else Status.model_validate(result)
    return Result(data=data)


@router.post("/password-reset/request", status_code=202)
async def request_reset(form: EmailRequest, request: Request, tasks: BackgroundTasks, auth: Auth) -> Result[Status]:
    if not auth.mailer.ready(RESET):
        raise HTTPException(503)
    await limit(auth, request, "reset-send", form.email)
    result = await auth.request_email(form.email, RESET)
    queue_mail(auth, tasks, request, form.email, result, RESET)
    return Result(data=Status(status="ACCEPTED"))


@router.post("/password-reset/confirm")
async def confirm_reset(form: ResetPassword, request: Request, auth: Auth) -> Result[Status]:
    await limit(auth, request, "reset-confirm", form.email)
    if not await auth.reset(form.email, form.token.get_secret_value(), form.password.get_secret_value(),
                            request.state.request_id):
        raise HTTPException(400)
    return Result(data=Status(status="PASSWORD_RESET"))
