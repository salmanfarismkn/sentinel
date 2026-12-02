import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.db.models import AuditEvent


def record_audit_event(
    db: Session,
    *,
    action: str,
    resource_type: str,
    resource_id: uuid.UUID | str | None,
    actor_user_id: uuid.UUID | None,
    tenant_id: uuid.UUID | None = None,
    event_metadata: dict[str, Any] | None = None,
) -> None:
    db.add(
        AuditEvent(
            tenant_id=tenant_id,
            actor_user_id=actor_user_id,
            action=action,
            resource_type=resource_type,
            resource_id=str(resource_id) if resource_id is not None else None,
            event_metadata=event_metadata or {},
        )
    )
