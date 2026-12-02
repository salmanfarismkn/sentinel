import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Membership, Tenant, User


def get_membership(
    db: Session,
    *,
    tenant_id: uuid.UUID,
    user_id: uuid.UUID,
) -> Membership | None:
    return db.scalar(
        select(Membership).where(
            Membership.tenant_id == tenant_id,
            Membership.user_id == user_id,
        )
    )


def list_user_tenants(db: Session, user: User) -> list[Tenant]:
    return list(
        db.scalars(
            select(Tenant)
            .join(Membership, Membership.tenant_id == Tenant.id)
            .where(Membership.user_id == user.id)
            .order_by(Tenant.created_at, Tenant.id)
        )
    )
