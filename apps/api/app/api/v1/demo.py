from datetime import timedelta
from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel, ConfigDict
from starlette.exceptions import HTTPException

from app.api.dependencies import Actor
from app.api.v1.admin import AdminAction, AuditPage, RoleChange, StatusChange, UserPage
from app.api.v1.auth import Result, limit
from app.api.v1.schemas import PageParams
from app.api.v1.sessions import bearer, service, unavailable
from app.api.v1.step_up import StepUp
from app.integrations.redis.sessions import SessionUnavailable
from app.modules.authorization.policy import Permission
from app.modules.demo.service import Demo, actor_view, now, seed
from app.modules.identity.models import AuditOutbox, DemoSandbox, SecurityEvent
from app.modules.identity.repository import event_summary

router = APIRouter(prefix="/demo")


class SelectActor(BaseModel):
    model_config = ConfigDict(extra="forbid")
    actor_id: UUID


async def context(request: Request, root: Actor):
    demo = Demo(service(request))
    token = request.headers.get("x-securefin-demo-session")
    if not token or len(token) > 4096:
        raise HTTPException(401)
    try:
        async with demo.context(root, bearer(request), token) as ctx:
            ctx.request_id = request.state.request_id
            yield demo, ctx
    except SessionUnavailable:
        raise unavailable(request) from None


Context = Annotated[tuple, Depends(context)]


@router.post("/enter")
async def enter(request: Request, root: Actor):
    demo = Demo(service(request))
    await limit(demo.sessions.mfa.auth, request, "demo-enter", str(root.id))
    try:
        async with demo.context(root, bearer(request)) as ctx:
            ctx.request_id = request.state.request_id
            if not ctx.box:
                ctx.box = DemoSandbox(id=uuid4(), owner_user_id=root.id, expires_at=now() + timedelta(days=30), state=seed())
                ctx.db.add(ctx.box)
                ctx.state = ctx.box.state
            if ctx.box.expires_at <= now():
                raise HTTPException(409)
            return Result(data=await demo.issue(ctx, next(row for row in ctx.state["actors"] if row["full_name"] == "Nat")))
    except SessionUnavailable:
        raise unavailable(request) from None


@router.get("/context")
async def current(context: Context):
    demo, ctx = context
    return Result(data=demo.view(ctx))


@router.post("/switch")
async def switch(form: SelectActor, request: Request, context: Context):
    demo, ctx = context
    await limit(demo.sessions.mfa.auth, request, "demo-switch", str(ctx.root.id))
    return Result(data=await demo.issue(ctx, demo.target(ctx, form.actor_id)))


@router.post("/exit", status_code=204)
async def exit(context: Context):
    demo, ctx = context
    ctx.child["revoked"] = True
    await demo.store.revoke(ctx.child["id"])
    await demo.event(ctx, "EXITED")
    return Response(status_code=204)


@router.get("/me/security-summary")
async def summary(context: Context):
    _, ctx = context
    return Result(data={"email_verified": True, "mfa_enabled": True, "google_linked": False,
        "active_sessions": sum(row["actor_id"] == ctx.actor["id"] and not row["revoked"] and row["expires_at"] > now().timestamp() for row in ctx.state["sessions"]),
        "google_available": False, "mfa_replacement_available": False, "recovery_regeneration_available": False,
        "demo": True, "authentication_scope": "real_parent_account"})


@router.get("/me/demo-account")
async def account(context: Context):
    demo, ctx = context
    demo.permit(ctx, Permission.VIEW_DEMO_ACCOUNT)
    return Result(data={"id": ctx.actor["id"], "masked_account_no": "**** " + ctx.actor["code"][-4:], "demo_balance": ctx.actor["balance"]})


@router.get("/me/sessions")
async def sessions(context: Context):
    _, ctx = context
    return Result(data=[{"id": row["id"], "issued_at": row["issued_at"], "expires_at": row["expires_at"],
        "current": row["id"] == ctx.child["id"]} for row in ctx.state["sessions"]
        if row["actor_id"] == ctx.actor["id"] and not row["revoked"] and row["expires_at"] > now().timestamp()])


@router.delete("/me/sessions", status_code=204)
@router.delete("/me/sessions/{session_id}", status_code=204)
async def revoke_own(context: Context, session_id: str | None = None):
    demo, ctx = context
    rows = [row for row in ctx.state["sessions"] if row["actor_id"] == ctx.actor["id"]
            and (row["id"] == session_id if session_id else row["id"] != ctx.child["id"])]
    if session_id and not rows:
        raise HTTPException(404)
    for row in rows:
        row["revoked"] = True
        await demo.store.revoke(row["id"])
    await demo.event(ctx, "SESSION_REVOKED", ctx.actor["id"])
    return Response(status_code=204)


@router.get("/me/security-events")
async def own_events(context: Context):
    _, ctx = context
    return Result(data=[{key: row[key] for key in ("event_type", "result", "occurred_at")}
        for row in reversed(ctx.state["events"]) if ctx.actor["id"] in (row["actor_id"], row["subject_id"])][:25])


@router.get("/staff/customers")
async def customers(context: Context, params: Annotated[PageParams, Query()]):
    demo, ctx = context
    demo.permit(ctx, Permission.LOOKUP_CUSTOMERS)
    rows = sorted((row for row in ctx.state["actors"] if row["role"] == "Customer"), key=lambda row: row["code"])
    await demo.event(ctx, "CUSTOMER_DIRECTORY_VIEWED")
    offset = (params.page - 1) * params.size
    return {"data": [{"id": row["id"], "code": row["code"], "masked_email": row["email"][0] + "***@example.com",
                      "masked_name": row["full_name"][0] + "***", "status": row["status"]} for row in rows[offset:offset + params.size]],
            "page": params.page, "size": params.size, "total": len(rows)}


@router.get("/staff/customers/{actor_id}")
async def customer(actor_id: str, context: Context):
    demo, ctx = context
    demo.permit(ctx, Permission.LOOKUP_CUSTOMERS)
    row = demo.target(ctx, actor_id)
    if row["role"] != "Customer":
        raise HTTPException(404)
    await demo.event(ctx, "CUSTOMER_LOOKUP", row["id"])
    return Result(data={"id": row["id"], "masked_email": row["email"][0] + "***@example.com",
                        "masked_name": row["full_name"][0] + "***", "status": row["status"]})


@router.get("/admin/users")
async def users(context: Context, params: Annotated[UserPage, Query()]):
    demo, ctx = context
    demo.permit(ctx, Permission.LIST_USERS)
    rows = [actor_view(row) for row in ctx.state["actors"] if (not params.email or row["email"] == params.email.lower())
            and (not params.role or row["role"] == params.role) and (not params.status or row["status"] == params.status)]
    offset = (params.page - 1) * params.size
    return {"data": rows[offset:offset + params.size], "page": params.page, "size": params.size, "total": len(rows)}


@router.get("/admin/users/{actor_id}")
async def user(actor_id: UUID, context: Context):
    demo, ctx = context
    demo.permit(ctx, Permission.LIST_USERS)
    return Result(data=actor_view(demo.target(ctx, actor_id)))


@router.get("/admin/audit-events")
async def events(context: Context, params: Annotated[AuditPage, Query()]):
    demo, ctx = context
    demo.permit(ctx, Permission.VIEW_AUDIT)
    rows = [row for row in reversed(ctx.state["events"]) if not params.request_id or row["request_id"] == str(params.request_id)]
    offset = (params.page - 1) * params.size
    selected = rows[offset:offset + params.size]
    if selected:
        receipts = (await ctx.db.execute(event_summary().where(SecurityEvent.actor_id == ctx.root.id,
            SecurityEvent.event_id.in_([UUID(row["event_id"]) for row in selected])))).mappings().all()
        status = {str(row["event_id"]): row["archive_status"] for row in receipts}
        selected = [row | {"archive_status": status.get(row["event_id"], "UNVERIFIED")} for row in selected]
    return {"data": selected, "page": params.page, "size": params.size, "total": len(rows)}


@router.get("/admin/audit-events/{event_id}")
async def event(event_id: UUID, context: Context):
    demo, ctx = context
    demo.permit(ctx, Permission.VIEW_AUDIT)
    row = next((row for row in ctx.state["events"] if row["event_id"] == str(event_id)), None)
    if not row:
        raise HTTPException(404)
    receipt = (await ctx.db.execute(event_summary().add_columns(AuditOutbox.version_id, AuditOutbox.archive_checksum,
        AuditOutbox.retention_mode, AuditOutbox.retain_until).where(SecurityEvent.event_id == event_id,
        SecurityEvent.actor_id == ctx.root.id))).mappings().one_or_none()
    return Result(data=row | {"archive_status": receipt["archive_status"] if receipt else "UNVERIFIED",
        "metadata_redacted": {}, **{key: receipt[key] if receipt else None for key in
        ("version_id", "archive_checksum", "retention_mode", "retain_until")}})


@router.post("/me/step-up")
async def step_up(form: StepUp, request: Request, context: Context):
    demo, ctx = context
    if form.action not in ("change_role", "change_status", "revoke_sessions"):
        raise HTTPException(403)
    await limit(demo.sessions.mfa.auth, request, "demo-step-up", str(ctx.root.id))
    return Result(data=await demo.step_up(ctx, form))


@router.patch("/admin/users/{actor_id}/role")
async def role(actor_id: UUID, form: RoleChange, context: Context):
    demo, ctx = context
    return Result(data=await demo.mutate(ctx, actor_id, "change_role", form.role, form.step_up))


@router.patch("/admin/users/{actor_id}/status")
async def status(actor_id: UUID, form: StatusChange, context: Context):
    demo, ctx = context
    return Result(data=await demo.mutate(ctx, actor_id, "change_status", form.status, form.step_up))


@router.post("/admin/users/{actor_id}/sessions/revoke")
async def revoke(actor_id: UUID, form: AdminAction, context: Context):
    demo, ctx = context
    return Result(data=await demo.mutate(ctx, actor_id, "revoke_sessions", None, form.step_up))
