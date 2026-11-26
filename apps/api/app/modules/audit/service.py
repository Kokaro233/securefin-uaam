import json
from datetime import UTC, datetime
from hashlib import sha256
from uuid import uuid4

from sqlalchemy import insert

from app.modules.identity.models import AuditOutbox, SecurityEvent

ROLES = {"Customer", "Support_Staff", "System_Admin"}
STATUSES = {"PENDING_EMAIL", "MFA_ENROLLMENT_REQUIRED", "ACTIVE", "DISABLED"}


def encode(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def digest(payload):
    return sha256(payload.encode("utf-8")).hexdigest()


async def record(
    session, request_id, action, actor_id=None, *, subject_id=None, result="SUCCESS",
    roles=None, statuses=None, session_count=None, operation=None,
):
    details = {}
    if roles is not None:
        previous, current = roles
        if previous not in ROLES or current not in ROLES:
            raise ValueError("Invalid audit role")
        details.update(previous_role=previous, role=current)
    if statuses is not None:
        previous, current = statuses
        if previous not in STATUSES or current not in STATUSES:
            raise ValueError("Invalid audit status")
        details.update(previous_status=previous, status=current)
    if session_count is not None:
        details["session_count"] = session_count
    if operation is not None:
        details["operation"] = operation

    event = SecurityEvent(
        event_id=uuid4(), request_id=request_id or uuid4(), actor_id=actor_id,
        subject_id=subject_id, event_type=action, result=result, occurred_at=datetime.now(UTC), metadata_redacted=details,
    )
    payload = encode({
        "event_id": str(event.event_id),
        "request_id": str(event.request_id),
        "timestamp": event.occurred_at.isoformat(),
        "actor": str(actor_id) if actor_id is not None else None,
        "subject": str(subject_id) if subject_id is not None else None,
        "action": action,
        "result": result,
        "source": "API",
        "redacted_metadata": details,
    })
    session.add(event)
    await session.flush()
    await session.execute(insert(AuditOutbox).values(
        event_id=event.event_id, payload=payload, payload_hash=digest(payload),
    ))
    return event.event_id


def legacy_payload(event):
    return encode({
        "event_id": str(event.event_id),
        "request_id": str(event.request_id),
        "actor_id": str(event.actor_id),
        "event_type": event.event_type,
        "result": event.result,
        "occurred_at": event.occurred_at.astimezone(UTC).isoformat(),
        "metadata_redacted": event.metadata_redacted,
    })
