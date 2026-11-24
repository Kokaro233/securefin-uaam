from sqlalchemy import case, func, select

from app.modules.identity.models import AuditOutbox, DemoAccount, SecurityEvent, User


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
    archived = AuditOutbox.delivery_state == "DELIVERED"
    status = case(
        (AuditOutbox.event_id.is_(None), "NOT_QUEUED"),
        (AuditOutbox.delivery_state == "FAILED", "RETRYING"),
        (archived & AuditOutbox.version_id.like("pg:%") & AuditOutbox.etag.is_not(None)
         & AuditOutbox.archived_at.is_not(None), "STORED"),
        (archived & (AuditOutbox.retain_until.is_(None) | AuditOutbox.version_id.is_(None)
                     | AuditOutbox.etag.is_(None) | AuditOutbox.archived_at.is_(None)), "UNVERIFIED"),
        (archived & (AuditOutbox.retain_until <= func.now()), "RETENTION_ENDED"),
        (archived & (AuditOutbox.retention_mode == "COMPLIANCE") & AuditOutbox.archive_checksum.is_not(None), "ARCHIVED"),
        (archived, "UNVERIFIED"),
        else_="PENDING",
    ).label("archive_status")
    return select(SecurityEvent.event_id, SecurityEvent.request_id, SecurityEvent.actor_id,
                  SecurityEvent.subject_id, SecurityEvent.event_type, SecurityEvent.result, SecurityEvent.occurred_at,
                  status).outerjoin(AuditOutbox, AuditOutbox.event_id == SecurityEvent.event_id)


async def page(session, query, params, *order):
    total = await session.scalar(select(func.count()).select_from(query.subquery()))
    results = await session.execute(query.order_by(*order).offset((params.page - 1) * params.size).limit(params.size))
    return results.mappings().all(), total
