from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel, ConfigDict, EmailStr, Field
from starlette.exceptions import HTTPException

from app.api.dependencies import Actor
from app.api.v1.auth import Result, limit
from app.api.v1.mfa import Ticket
from app.api.v1.schemas import Page, PageParams
from app.api.v1.sessions import bearer, service, unavailable
from app.integrations.redis.sessions import SessionUnavailable
from app.modules.authorization.admin import change_user
from app.modules.authorization.policy import Permission, require
from app.modules.identity.models import AuditOutbox, SecurityEvent, User
from app.modules.identity.repository import admin_directory, event_summary, page

router = APIRouter(prefix="/admin")


class AdminUser(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    email: EmailStr = Field(validation_alias="email_normalized")
    full_name: str
    role: str
    status: str
    email_verified: bool


class AuditEvent(BaseModel):
    event_id: UUID
    request_id: UUID
    actor_id: UUID | None
    subject_id: UUID | None
    event_type: str
    result: str
    occurred_at: datetime
    archive_status: Literal["NOT_QUEUED", "PENDING", "RETRYING", "STORED", "ARCHIVED", "RETENTION_ENDED", "UNVERIFIED"]


class AuditDetail(AuditEvent):
    metadata_redacted: dict
    version_id: str | None
    archive_checksum: str | None
    retention_mode: str | None
    retain_until: datetime | None


class UserPage(PageParams):
    role: Literal["Customer", "Support_Staff", "System_Admin"] | None = None
    status: Literal["PENDING_EMAIL", "MFA_ENROLLMENT_REQUIRED", "ACTIVE", "DISABLED"] | None = None
    email: Annotated[str, Field(max_length=254)] | None = None


class AuditPage(PageParams):
    request_id: UUID | None = None


class AdminAction(BaseModel):
    model_config = ConfigDict(extra="forbid")
    step_up: Ticket


class RoleChange(AdminAction):
    role: Literal["Customer", "Support_Staff", "System_Admin"]


class StatusChange(AdminAction):
    status: Literal["ACTIVE", "DISABLED"]


@router.get("/users")
async def users(request: Request, actor: Actor, params: Annotated[UserPage, Query()]) -> Page[AdminUser]:
    require(actor, Permission.LIST_USERS)
    async with request.app.state.database.transaction() as session:
        query = admin_directory()
        if params.role:
            query = query.where(User.role == params.role)
        if params.status:
            query = query.where(User.status == params.status)
        if params.email:
            query = query.where(User.email_normalized == params.email.lower())
        rows, total = await page(session, query, params, User.id)
        return Page(data=[AdminUser.model_validate(row) for row in rows], page=params.page, size=params.size, total=total)


@router.get("/users/{user_id}")
async def user_detail(user_id: UUID, request: Request, actor: Actor) -> Result[AdminUser]:
    require(actor, Permission.LIST_USERS)
    async with request.app.state.database.transaction() as session:
        row = (await session.execute(admin_directory().where(User.id == user_id))).mappings().one_or_none()
        if row is None:
            raise HTTPException(404)
        return Result(data=AdminUser.model_validate(row))


@router.get("/audit-events")
async def events(request: Request, actor: Actor, params: Annotated[AuditPage, Query()]) -> Page[AuditEvent]:
    require(actor, Permission.VIEW_AUDIT)
    query = event_summary()
    if params.request_id is not None:
        query = query.where(SecurityEvent.request_id == params.request_id)
    async with request.app.state.database.transaction() as session:
        rows, total = await page(
            session, query, params, SecurityEvent.occurred_at.desc(), SecurityEvent.event_id,
        )
        return Page(data=[AuditEvent.model_validate(row) for row in rows], page=params.page, size=params.size, total=total)


@router.get("/audit-events/{event_id}")
async def audit_detail(event_id: UUID, request: Request, actor: Actor) -> Result[AuditDetail]:
    require(actor, Permission.VIEW_AUDIT)
    query = event_summary().add_columns(
        SecurityEvent.metadata_redacted, AuditOutbox.version_id, AuditOutbox.archive_checksum,
        AuditOutbox.retention_mode, AuditOutbox.retain_until,
    ).where(SecurityEvent.event_id == event_id)
    async with request.app.state.database.transaction() as db:
        row = (await db.execute(query)).mappings().one_or_none()
        if row is None:
            raise HTTPException(404)
        return Result(data=AuditDetail.model_validate(row))


async def mutate(request, actor, target_id, permission, value, proof):
    require(actor, permission)
    sessions = service(request)
    await limit(sessions.mfa.auth, request, "admin-" + permission.value, str(actor.id))
    try:
        target = await change_user(
            sessions, actor, bearer(request), target_id, permission, value, proof, request.state.request_id,
        )
    except SessionUnavailable:
        raise unavailable(request) from None
    return Result(data=AdminUser.model_validate(target))


@router.patch("/users/{user_id}/role")
async def set_role(user_id: UUID, form: RoleChange, request: Request, actor: Actor) -> Result[AdminUser]:
    return await mutate(request, actor, user_id, Permission.CHANGE_ROLE, form.role, form.step_up)


@router.patch("/users/{user_id}/status")
async def set_status(user_id: UUID, form: StatusChange, request: Request, actor: Actor) -> Result[AdminUser]:
    return await mutate(request, actor, user_id, Permission.CHANGE_STATUS, form.status, form.step_up)


@router.post("/users/{user_id}/sessions/revoke")
async def revoke_sessions(user_id: UUID, form: AdminAction, request: Request, actor: Actor) -> Result[AdminUser]:
    return await mutate(request, actor, user_id, Permission.REVOKE_SESSIONS, None, form.step_up)
