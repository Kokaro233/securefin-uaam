from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException

from app.api.dependencies import Actor
from app.api.v1.auth import Result
from app.api.v1.schemas import Page, PageParams
from app.modules.audit.service import record
from app.modules.authorization.policy import Permission, require
from app.modules.identity.models import User
from app.modules.identity.repository import customer_directory, page

router = APIRouter(prefix="/staff")


class StaffPage(PageParams):
    size: int = Field(default=10, ge=1, le=20)


class CustomerSummary(BaseModel):
    id: UUID
    masked_email: str
    masked_name: str
    status: str


def summary(row):
    local, _, domain = row.email_normalized.partition("@")
    return CustomerSummary(
        id=row.id, masked_email=f"{local[:1]}***@{domain}", masked_name=f"{row.full_name[:1]}***",
        status=row.status,
    )


@router.get("/customers")
async def customers(request: Request, actor: Actor, params: Annotated[StaffPage, Query()]) -> Page[CustomerSummary]:
    require(actor, Permission.LOOKUP_CUSTOMERS)
    async with request.app.state.database.transaction() as session:
        rows, total = await page(session, customer_directory(), params, User.id)
        await record(session, request.state.request_id, "CUSTOMER_DIRECTORY_VIEWED", actor.id)
        return Page(data=[summary(row) for row in rows], page=params.page, size=params.size, total=total)


@router.get("/customers/{user_id}")
async def customer(user_id: UUID, request: Request, actor: Actor) -> Result[CustomerSummary]:
    require(actor, Permission.LOOKUP_CUSTOMERS)
    async with request.app.state.database.transaction() as session:
        row = (await session.execute(customer_directory().where(User.id == user_id))).one_or_none()
        if row is None:
            raise HTTPException(404)
        await record(session, request.state.request_id, "CUSTOMER_LOOKUP", actor.id, subject_id=row.id)
        return Result(data=summary(row))
