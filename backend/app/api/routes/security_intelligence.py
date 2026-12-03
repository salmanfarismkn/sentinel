from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.dependencies import ADMIN_ROLES, get_current_user, require_tenant_roles
from app.core.logging import get_logger
from app.db.models import (
    IntelligenceRefreshRequest,
    Membership,
    User,
)
from app.db.session import get_db
from app.repositories.audit import record_audit_event
from app.schemas.security_intelligence import (
    IntelligenceRefreshCreateRequest,
    IntelligenceRefreshListResponse,
    IntelligenceRefreshResponse,
)
from app.services.intelligence_refresh import create_manual_refresh_requests

router = APIRouter(
    prefix="/api/v1/tenants/{tenant_id}/security-intelligence",
    tags=["security-intelligence"],
)
logger = get_logger(__name__)


def _refresh_response(
    request: IntelligenceRefreshRequest,
) -> IntelligenceRefreshResponse:
    return IntelligenceRefreshResponse(
        id=request.id,
        provider=request.provider,
        request_source=request.request_source,
        state=request.state,
        attempt_count=request.attempt_count,
        last_error_code=request.last_error_code,
        created_at=request.created_at,
        completed_at=request.completed_at,
    )


@router.post(
    "/refresh",
    response_model=IntelligenceRefreshListResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def request_intelligence_refresh(
    tenant_id: UUID,
    payload: IntelligenceRefreshCreateRequest,
    current_user: Annotated[User, Depends(get_current_user)],
    _: Annotated[Membership, Depends(require_tenant_roles(*ADMIN_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> IntelligenceRefreshListResponse:
    providers = list(dict.fromkeys(payload.providers))
    try:
        requests = create_manual_refresh_requests(
            db,
            providers=providers,
            tenant_id=tenant_id,
            user_id=current_user.id,
        )
        record_audit_event(
            db,
            tenant_id=tenant_id,
            actor_user_id=current_user.id,
            action="security_intelligence.refresh_requested",
            resource_type="intelligence_refresh",
            resource_id=None,
            event_metadata={
                "providers": providers,
                "request_ids": [str(request.id) for request in requests],
            },
        )
        db.commit()
        for request in requests:
            db.refresh(request)
    except SQLAlchemyError as error:
        db.rollback()
        logger.error(
            "intelligence_refresh_request_persist_failed",
            tenant_id=str(tenant_id),
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Unable to queue security intelligence refresh",
        ) from error
    return IntelligenceRefreshListResponse(
        requests=[_refresh_response(request) for request in requests]
    )


@router.get(
    "/refresh",
    response_model=IntelligenceRefreshListResponse,
)
def list_intelligence_refresh_requests(
    tenant_id: UUID,
    _: Annotated[Membership, Depends(require_tenant_roles(*ADMIN_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> IntelligenceRefreshListResponse:
    requests = list(
        db.scalars(
            select(IntelligenceRefreshRequest)
            .where(
                IntelligenceRefreshRequest.requested_by_tenant_id == tenant_id,
                IntelligenceRefreshRequest.scan_id.is_(None),
            )
            .order_by(IntelligenceRefreshRequest.created_at.desc())
            .limit(100)
        )
    )
    return IntelligenceRefreshListResponse(
        requests=[_refresh_response(request) for request in requests]
    )
