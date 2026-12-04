from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.dependencies import (
    ADMIN_ROLES,
    get_current_user,
    get_tenant_membership,
    require_tenant_roles,
)
from app.db.models import AuditEvent, Membership, Role, Tenant, User
from app.db.session import get_db
from app.repositories.tenants import list_user_tenants
from app.repositories.users import get_user_by_email
from app.schemas.repository import AuditEventResponse
from app.schemas.tenant import (
    MembershipCreateRequest,
    MembershipResponse,
    MembershipUpdateRequest,
    TenantCreateRequest,
    TenantResponse,
)
from app.services.tenants import create_tenant, list_memberships
from app.repositories.audit import record_audit_event

router = APIRouter(prefix="/api/v1", tags=["tenants"])


def lock_tenant_for_membership_change(db: Session, tenant_id: UUID) -> None:
    tenant = db.scalar(select(Tenant).where(Tenant.id == tenant_id).with_for_update())
    if tenant is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tenant not found")


def lock_and_get_actor_membership(
    db: Session,
    *,
    tenant_id: UUID,
    user_id: UUID,
) -> Membership:
    lock_tenant_for_membership_change(db, tenant_id)
    membership = db.scalar(
        select(Membership).where(
            Membership.tenant_id == tenant_id,
            Membership.user_id == user_id,
        )
    )
    if membership is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tenant not found")
    if membership.role not in ADMIN_ROLES:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient role")
    return membership


@router.post("/tenants", response_model=TenantResponse, status_code=status.HTTP_201_CREATED)
def register_tenant(
    payload: TenantCreateRequest,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> TenantResponse:
    tenant = create_tenant(db, name=payload.name, owner=current_user)
    return TenantResponse(id=tenant.id, name=tenant.name, created_at=tenant.created_at)


@router.get("/tenants", response_model=list[TenantResponse])
def list_tenants(
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> list[TenantResponse]:
    return [
        TenantResponse(id=tenant.id, name=tenant.name, created_at=tenant.created_at)
        for tenant in list_user_tenants(db, current_user)
    ]


@router.post(
    "/tenants/{tenant_id}/memberships",
    response_model=MembershipResponse,
    status_code=status.HTTP_201_CREATED,
)
def add_membership(
    payload: MembershipCreateRequest,
    tenant_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> MembershipResponse:
    actor_membership = lock_and_get_actor_membership(
        db,
        tenant_id=tenant_id,
        user_id=current_user.id,
    )
    if actor_membership.role == Role.ADMIN and payload.role in {Role.OWNER, Role.ADMIN}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only an owner can grant owner or admin roles",
        )

    user = get_user_by_email(db, str(payload.email))
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    existing = db.scalar(
        select(Membership).where(
            Membership.tenant_id == tenant_id,
            Membership.user_id == user.id,
        )
    )
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="User is already a tenant member")

    membership = Membership(tenant_id=tenant_id, user_id=user.id, role=payload.role)
    db.add(membership)
    try:
        db.flush()
        record_audit_event(
            db,
            tenant_id=tenant_id,
            actor_user_id=current_user.id,
            action="membership.created",
            resource_type="membership",
            resource_id=membership.id,
            event_metadata={"role": payload.role.value, "user_id": str(user.id)},
        )
        db.commit()
    except IntegrityError as error:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User is already a tenant member",
        ) from error
    db.refresh(membership)
    return MembershipResponse(
        id=membership.id,
        tenant_id=membership.tenant_id,
        user_id=membership.user_id,
        email=user.email,
        role=membership.role,
        created_at=membership.created_at,
    )


@router.get(
    "/tenants/{tenant_id}/memberships",
    response_model=list[MembershipResponse],
)
def get_memberships(
    tenant_id: UUID,
    _: Annotated[Membership, Depends(require_tenant_roles(*ADMIN_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> list[MembershipResponse]:
    return [
        MembershipResponse(
            id=membership.id,
            tenant_id=membership.tenant_id,
            user_id=membership.user_id,
            email=email,
            role=membership.role,
            created_at=membership.created_at,
        )
        for membership, email in list_memberships(db, tenant_id=tenant_id)
    ]


@router.get(
    "/tenants/{tenant_id}/memberships/me",
    response_model=MembershipResponse,
)
def get_current_membership(
    tenant_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    membership: Annotated[Membership, Depends(get_tenant_membership)],
) -> MembershipResponse:
    return MembershipResponse(
        id=membership.id,
        tenant_id=membership.tenant_id,
        user_id=membership.user_id,
        email=current_user.email,
        role=membership.role,
        created_at=membership.created_at,
    )


@router.patch(
    "/tenants/{tenant_id}/memberships/{membership_id}",
    response_model=MembershipResponse,
)
def update_membership(
    payload: MembershipUpdateRequest,
    tenant_id: UUID,
    membership_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> MembershipResponse:
    actor_membership = lock_and_get_actor_membership(
        db,
        tenant_id=tenant_id,
        user_id=current_user.id,
    )
    target = db.scalar(
        select(Membership).where(
            Membership.id == membership_id,
            Membership.tenant_id == tenant_id,
        )
    )
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Membership not found")
    if actor_membership.role == Role.ADMIN and (
        target.role in {Role.OWNER, Role.ADMIN}
        or payload.role in {Role.OWNER, Role.ADMIN}
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only an owner can manage owner or admin roles",
        )
    if target.role == Role.OWNER and payload.role != Role.OWNER:
        lock_tenant_for_membership_change(db, tenant_id)
        owner_count = db.scalar(
            select(func.count()).select_from(Membership).where(
                Membership.tenant_id == tenant_id,
                Membership.role == Role.OWNER,
            )
        )
        if owner_count <= 1:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A tenant must retain at least one owner",
            )
    if target.role != payload.role:
        previous_role = target.role
        target.role = payload.role
        record_audit_event(
            db,
            tenant_id=tenant_id,
            actor_user_id=current_user.id,
            action="membership.role_changed",
            resource_type="membership",
            resource_id=target.id,
            event_metadata={"from": previous_role.value, "to": payload.role.value},
        )
        db.commit()
        db.refresh(target)
    user = db.get(User, target.user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    return MembershipResponse(
        id=target.id,
        tenant_id=target.tenant_id,
        user_id=target.user_id,
        email=user.email,
        role=target.role,
        created_at=target.created_at,
    )


@router.delete(
    "/tenants/{tenant_id}/memberships/{membership_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def remove_membership(
    tenant_id: UUID,
    membership_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    actor_membership = lock_and_get_actor_membership(
        db,
        tenant_id=tenant_id,
        user_id=current_user.id,
    )
    target = db.scalar(
        select(Membership).where(
            Membership.id == membership_id,
            Membership.tenant_id == tenant_id,
        )
    )
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Membership not found")
    if actor_membership.role == Role.ADMIN and target.role in {Role.OWNER, Role.ADMIN}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only an owner can remove owner or admin memberships",
        )
    if target.role == Role.OWNER:
        lock_tenant_for_membership_change(db, tenant_id)
        owner_count = db.scalar(
            select(func.count()).select_from(Membership).where(
                Membership.tenant_id == tenant_id,
                Membership.role == Role.OWNER,
            )
        )
        if owner_count <= 1:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A tenant must retain at least one owner",
            )
    record_audit_event(
        db,
        tenant_id=tenant_id,
        actor_user_id=current_user.id,
        action="membership.removed",
        resource_type="membership",
        resource_id=target.id,
    )
    db.delete(target)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/tenants/{tenant_id}/audit-events",
    response_model=list[AuditEventResponse],
)
def get_audit_events(
    tenant_id: UUID,
    _: Annotated[
        Membership,
        Depends(require_tenant_roles(Role.OWNER, Role.ADMIN, Role.SECURITY_ANALYST)),
    ],
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[AuditEventResponse]:
    events = db.scalars(
        select(AuditEvent)
        .where(AuditEvent.tenant_id == tenant_id)
        .order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
        .limit(limit)
        .offset(offset)
    )
    return [AuditEventResponse.model_validate(event) for event in events]
