from sqlalchemy import func, select

from app.modules.identity.models import DemoAccount, SecurityEvent, User


def own_account(user_id, account_id=None):
    query = select(DemoAccount).where(DemoAccount.owner_user_id == user_id)
    if account_id is not None:
        query = query.where(DemoAccount.id == account_id)
    return query.order_by(DemoAccount.id).limit(1)


def customer_directory():
    return select(User.id, User.email_normalized, User.full_name, User.status).where(User.role == "Customer")


def admin_directory():
    return select(User.id, User.email_normalized, User.full_name, User.role, User.status, User.email_verified)


def event_summary():
    return select(SecurityEvent.event_id, SecurityEvent.request_id, SecurityEvent.actor_id,
                  SecurityEvent.event_type, SecurityEvent.result, SecurityEvent.occurred_at)


async def page(session, query, params, *order):
    total = await session.scalar(select(func.count()).select_from(query.subquery()))
    results = await session.execute(query.order_by(*order).offset((params.page - 1) * params.size).limit(params.size))
    return results.mappings().all(), total
