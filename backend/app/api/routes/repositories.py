from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.dependencies import ADMIN_ROLES, READ_ROLES, get_current_user, require_tenant_roles
from app.db.models import Membership, Repository, User
from app.db.session import get_db
from app.repositories.repositories import get_repository, list_repositories
from app.schemas.repository import RepositoryCreateRequest, RepositoryResponse, RepositoryUpdateRequest
from app.services.repositories import (
    register_repository,
    remove_repository,
    update_repository,
)

router = APIRouter(prefix="/api/v1/tenants/{tenant_id}/repositories", tags=["repositories"])


def get_owned_repository(
    db: Session,
    *,
    tenant_id: UUID,
    repository_id: UUID,
) -> Repository:
    repository = get_repository(db, tenant_id=tenant_id, repository_id=repository_id)
    if repository is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found")
    return repository


@router.post("", response_model=RepositoryResponse, status_code=status.HTTP_201_CREATED)
def create_repository(
    payload: RepositoryCreateRequest,
    tenant_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    _: Annotated[Membership, Depends(require_tenant_roles(*ADMIN_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> RepositoryResponse:
    try:
        repository = register_repository(
            db,
            tenant_id=tenant_id,
            actor=current_user,
            provider=payload.provider,
            external_repository_id=payload.external_repository_id,
            full_name=payload.full_name,
            clone_url=payload.clone_url,
            default_branch=payload.default_branch,
            visibility=payload.visibility,
        )
    except IntegrityError as error:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Repository is already associated with this tenant",
        ) from error
    return RepositoryResponse.model_validate(repository)


@router.get("", response_model=list[RepositoryResponse])
def get_repositories(
    tenant_id: UUID,
    _: Annotated[Membership, Depends(require_tenant_roles(*READ_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> list[RepositoryResponse]:
    return [
        RepositoryResponse.model_validate(repository)
        for repository in list_repositories(db, tenant_id=tenant_id)
    ]


@router.get("/{repository_id}", response_model=RepositoryResponse)
def get_repository_by_id(
    tenant_id: UUID,
    repository_id: UUID,
    _: Annotated[Membership, Depends(require_tenant_roles(*READ_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> RepositoryResponse:
    repository = get_owned_repository(db, tenant_id=tenant_id, repository_id=repository_id)
    return RepositoryResponse.model_validate(repository)


@router.patch("/{repository_id}", response_model=RepositoryResponse)
def update_repository_by_id(
    payload: RepositoryUpdateRequest,
    tenant_id: UUID,
    repository_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    _: Annotated[Membership, Depends(require_tenant_roles(*ADMIN_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> RepositoryResponse:
    repository = get_owned_repository(db, tenant_id=tenant_id, repository_id=repository_id)
    try:
        repository = update_repository(
            db,
            repository=repository,
            actor=current_user,
            values=payload.model_dump(exclude_unset=True),
        )
    except IntegrityError as error:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Repository update conflicts with an existing association",
        ) from error
    return RepositoryResponse.model_validate(repository)


@router.delete("/{repository_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_repository(
    tenant_id: UUID,
    repository_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    _: Annotated[Membership, Depends(require_tenant_roles(*ADMIN_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    repository = get_owned_repository(db, tenant_id=tenant_id, repository_id=repository_id)
    remove_repository(db, repository=repository, actor=current_user)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
