import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Membership, Role, Tenant, User
from app.repositories.audit import record_audit_event


def create_tenant(db: Session, *, name: str, owner: User) -> Tenant:
    tenant = Tenant(name=name)
    db.add(tenant)
    db.flush()
    membership = Membership(tenant_id=tenant.id, user_id=owner.id, role=Role.OWNER)
    db.add(membership)
    record_audit_event(
        db,
        tenant_id=tenant.id,
        actor_user_id=owner.id,
        action="tenant.created",
        resource_type="tenant",
        resource_id=tenant.id,
    )
    db.commit()
    db.refresh(tenant)
    return tenant


def list_memberships(
    db: Session,
    *,
    tenant_id: uuid.UUID,
) -> list[tuple[Membership, str]]:
    rows = db.execute(
        select(Membership, User.email)
        .join(User, User.id == Membership.user_id)
        .where(Membership.tenant_id == tenant_id)
        .order_by(Membership.created_at, Membership.id)
    )
    return list(rows)
