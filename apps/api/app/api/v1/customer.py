from decimal import Decimal
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict
from starlette.exceptions import HTTPException

from app.api.v1.auth import Result
from app.api.v1.sessions import current_user
from app.modules.authorization.policy import Permission, permissions, require
from app.modules.identity.models import User
from app.modules.identity.repository import own_account

router = APIRouter(prefix="/me")
Actor = Annotated[User, Depends(current_user)]


class DemoAccountView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    masked_account_no: str
    demo_balance: Decimal


class PermissionView(BaseModel):
    permissions: list[Permission]


async def account(request, actor, account_id=None):
    require(actor, Permission.VIEW_DEMO_ACCOUNT)
    async with request.app.state.database.transaction() as session:
        found = await session.scalar(own_account(actor.id, account_id))
        if found is None:
            raise HTTPException(404)
        return Result(data=DemoAccountView.model_validate(found))


@router.get("/permissions")
async def my_permissions(actor: Actor) -> Result[PermissionView]:
    return Result(data=PermissionView(permissions=sorted(permissions(actor))))


@router.get("/demo-account")
async def my_account(request: Request, actor: Actor) -> Result[DemoAccountView]:
    return await account(request, actor)


@router.get("/demo-account/{account_id}")
async def account_by_id(account_id: UUID, request: Request, actor: Actor) -> Result[DemoAccountView]:
    return await account(request, actor, account_id)
