from datetime import datetime, timezone
from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.dependencies import ADMIN_ROLES, get_current_user, require_tenant_roles
from app.core.logging import get_logger
from app.db.models import (
    CIRepositoryCredential,
    Membership,
    Repository,
    RepositoryStatus,
    User,
)
from app.db.session import get_db
from app.integrations.ci_credentials import issue_ci_token
from app.repositories.audit import record_audit_event
from app.schemas.ci import (
    CIRepositoryCredentialCreateRequest,
    CIRepositoryCredentialCreatedResponse,
    CIRepositoryCredentialListResponse,
    CIRepositoryCredentialResponse,
    CIScope,
)

router = APIRouter(
    prefix="/api/v1/tenants/{tenant_id}/repositories/{repository_id}/ci-credentials",
    tags=["GitHub Actions CI"],
)
logger = get_logger(__name__)


def _credential_response(
    credential: CIRepositoryCredential,
) -> CIRepositoryCredentialResponse:
    return CIRepositoryCredentialResponse(
        id=credential.id,
        repository_id=credential.repository_id,
        name=credential.name,
        scopes=[CIScope(scope) for scope in credential.scopes],
        expires_at=credential.expires_at,
        revoked_at=credential.revoked_at,
        created_at=credential.created_at,
    )


def _created_response(
    credential: CIRepositoryCredential,
    token: str,
) -> CIRepositoryCredentialCreatedResponse:
    return CIRepositoryCredentialCreatedResponse(
        id=credential.id,
        repository_id=credential.repository_id,
        name=credential.name,
        scopes=[CIScope(scope) for scope in credential.scopes],
        expires_at=credential.expires_at,
        revoked_at=credential.revoked_at,
        created_at=credential.created_at,
        token=token,
    )


def _active_repository(
    db: Session,
    *,
    tenant_id: UUID,
    repository_id: UUID,
) -> Repository:
    repository = db.scalar(
        select(Repository).where(
            Repository.id == repository_id,
            Repository.tenant_id == tenant_id,
            Repository.status == RepositoryStatus.ACTIVE,
        )
    )
    if repository is None:
        raise HTTPException(status_code=404, detail="Repository not found")
    return repository


@router.post(
    "",
    response_model=CIRepositoryCredentialCreatedResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_ci_credential(
    payload: CIRepositoryCredentialCreateRequest,
    tenant_id: UUID,
    repository_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    _: Annotated[Membership, Depends(require_tenant_roles(*ADMIN_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> CIRepositoryCredentialCreatedResponse:
    repository = _active_repository(db, tenant_id=tenant_id, repository_id=repository_id)
    if payload.expires_at is not None and payload.expires_at <= datetime.now(timezone.utc):
        raise HTTPException(status_code=422, detail="Credential expiry must be in the future")
    credential_id = uuid4()
    token, token_hash = issue_ci_token(credential_id)
    credential = CIRepositoryCredential(
        id=credential_id,
        tenant_id=tenant_id,
        repository_id=repository.id,
        name=payload.name,
        secret_hash=token_hash,
        scopes=[scope.value for scope in payload.scopes],
        expires_at=payload.expires_at,
        created_by_user_id=current_user.id,
    )
    db.add(credential)
    try:
        db.flush()
        record_audit_event(
            db,
            tenant_id=tenant_id,
            actor_user_id=current_user.id,
            action="ci_credential.created",
            resource_type="ci_repository_credential",
            resource_id=credential.id,
            event_metadata={
                "repository_id": str(repository.id),
                "scopes": credential.scopes,
                "expires_at": (
                    credential.expires_at.isoformat()
                    if credential.expires_at is not None
                    else None
                ),
            },
        )
        db.commit()
        db.refresh(credential)
    except IntegrityError as error:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="A CI credential with this name already exists",
        ) from error
    except SQLAlchemyError as error:
        db.rollback()
        logger.error("ci_credential_create_failed", tenant_id=str(tenant_id))
        raise HTTPException(status_code=503, detail="Unable to create CI credential") from error
    return _created_response(credential, token)


@router.get("", response_model=CIRepositoryCredentialListResponse)
def list_ci_credentials(
    tenant_id: UUID,
    repository_id: UUID,
    _: Annotated[Membership, Depends(require_tenant_roles(*ADMIN_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> CIRepositoryCredentialListResponse:
    _active_repository(db, tenant_id=tenant_id, repository_id=repository_id)
    credentials = list(
        db.scalars(
            select(CIRepositoryCredential)
            .where(
                CIRepositoryCredential.tenant_id == tenant_id,
                CIRepositoryCredential.repository_id == repository_id,
            )
            .order_by(CIRepositoryCredential.created_at.desc(), CIRepositoryCredential.id)
        )
    )
    return CIRepositoryCredentialListResponse(
        credentials=[_credential_response(item) for item in credentials]
    )


@router.post(
    "/{credential_id}/rotate",
    response_model=CIRepositoryCredentialCreatedResponse,
)
def rotate_ci_credential(
    tenant_id: UUID,
    repository_id: UUID,
    credential_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    _: Annotated[Membership, Depends(require_tenant_roles(*ADMIN_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> CIRepositoryCredentialCreatedResponse:
    _active_repository(db, tenant_id=tenant_id, repository_id=repository_id)
    credential = db.scalar(
        select(CIRepositoryCredential)
        .where(
            CIRepositoryCredential.id == credential_id,
            CIRepositoryCredential.tenant_id == tenant_id,
            CIRepositoryCredential.repository_id == repository_id,
        )
        .with_for_update()
    )
    if credential is None:
        raise HTTPException(status_code=404, detail="CI credential not found")
    if credential.revoked_at is not None:
        raise HTTPException(status_code=409, detail="Revoked credentials cannot be rotated")
    if credential.expires_at is not None:
        expires_at = credential.expires_at
        if expires_at.tzinfo is None or expires_at.utcoffset() is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if expires_at <= datetime.now(timezone.utc):
            raise HTTPException(
                status_code=409,
                detail="Expired credentials cannot be rotated; create a new credential",
            )

    token, credential.secret_hash = issue_ci_token(credential.id)
    credential.updated_at = datetime.now(timezone.utc)
    record_audit_event(
        db,
        tenant_id=tenant_id,
        actor_user_id=current_user.id,
        action="ci_credential.rotated",
        resource_type="ci_repository_credential",
        resource_id=credential.id,
        event_metadata={"repository_id": str(repository_id), "scopes": credential.scopes},
    )
    try:
        db.commit()
        db.refresh(credential)
    except SQLAlchemyError as error:
        db.rollback()
        logger.error("ci_credential_rotation_failed", tenant_id=str(tenant_id))
        raise HTTPException(status_code=503, detail="Unable to rotate CI credential") from error
    return _created_response(credential, token)


@router.delete(
    "/{credential_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def revoke_ci_credential(
    tenant_id: UUID,
    repository_id: UUID,
    credential_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    _: Annotated[Membership, Depends(require_tenant_roles(*ADMIN_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    credential = db.scalar(
        select(CIRepositoryCredential)
        .where(
            CIRepositoryCredential.id == credential_id,
            CIRepositoryCredential.tenant_id == tenant_id,
            CIRepositoryCredential.repository_id == repository_id,
        )
        .with_for_update()
    )
    if credential is None:
        raise HTTPException(status_code=404, detail="CI credential not found")
    if credential.revoked_at is None:
        credential.revoked_at = datetime.now(timezone.utc)
        record_audit_event(
            db,
            tenant_id=tenant_id,
            actor_user_id=current_user.id,
            action="ci_credential.revoked",
            resource_type="ci_repository_credential",
            resource_id=credential.id,
            event_metadata={"repository_id": str(repository_id)},
        )
        try:
            db.commit()
        except SQLAlchemyError as error:
            db.rollback()
            logger.error("ci_credential_revocation_failed", tenant_id=str(tenant_id))
            raise HTTPException(status_code=503, detail="Unable to revoke CI credential") from error
    return Response(status_code=status.HTTP_204_NO_CONTENT)
