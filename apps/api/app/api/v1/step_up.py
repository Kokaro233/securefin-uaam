from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StringConstraints

from app.api.dependencies import Actor
from app.api.v1.auth import Result, limit
from app.api.v1.sessions import bearer, service, unavailable
from app.integrations.redis.sessions import SessionUnavailable
from app.modules.mfa.step_up import issue

router = APIRouter()


class StepUp(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    action: Literal["change_role", "change_status", "revoke_sessions", "change_password", "google_link", "google_unlink", "regenerate_recovery_codes"]
    target_id: UUID
    value: Annotated[SecretStr, Field(max_length=128)] | None = None
    password: Annotated[SecretStr, Field(min_length=1, max_length=128)]
    code: Annotated[str, StringConstraints(pattern=r"^[0-9]{6}$")]


class IssuedProof(BaseModel):
    challenge_id: UUID
    ticket: str


@router.post("/me/step-up")
async def step_up(form: StepUp, request: Request, actor: Actor) -> Result[IssuedProof]:
    sessions = service(request)
    await limit(sessions.mfa.auth, request, "step-up", str(actor.id))
    try:
        result = await issue(sessions, actor, bearer(request), form.action, form.target_id,
                             form.value.get_secret_value() if form.value else None,
                             form.password.get_secret_value(), form.code, request.state.request_id)
    except SessionUnavailable:
        raise unavailable(request) from None
    return Result(data=IssuedProof(**result))
