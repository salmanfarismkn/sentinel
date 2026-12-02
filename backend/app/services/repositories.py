import uuid

from sqlalchemy.orm import Session

from app.db.models import (
    Repository,
    RepositoryProvider,
    RepositoryStatus,
    RepositoryVisibility,
    User,
)
from app.repositories.audit import record_audit_event
from app.repositories.repositories import get_repository, list_repositories


def register_repository(
    db: Session,
    *,
    tenant_id: uuid.UUID,
    actor: User,
    provider: RepositoryProvider,
    external_repository_id: str,
    full_name: str,
    clone_url: str,
    default_branch: str,
    visibility: RepositoryVisibility,
) -> Repository:
    repository = Repository(
        tenant_id=tenant_id,
        provider=provider,
        external_repository_id=external_repository_id,
        full_name=full_name,
        clone_url=clone_url,
        default_branch=default_branch,
        visibility=visibility,
        status=RepositoryStatus.ACTIVE,
    )
    db.add(repository)
    db.flush()
    record_audit_event(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor.id,
        action="repository.created",
        resource_type="repository",
        resource_id=repository.id,
        event_metadata={"provider": provider.value, "full_name": full_name},
    )
    db.commit()
    db.refresh(repository)
    return repository


def update_repository(
    db: Session,
    *,
    repository: Repository,
    actor: User,
    values: dict[str, str | RepositoryVisibility],
) -> Repository:
    for field, value in values.items():
        setattr(repository, field, value)
    record_audit_event(
        db,
        tenant_id=repository.tenant_id,
        actor_user_id=actor.id,
        action="repository.updated",
        resource_type="repository",
        resource_id=repository.id,
        event_metadata={"fields": sorted(values)},
    )
    db.commit()
    db.refresh(repository)
    return repository


def remove_repository(db: Session, *, repository: Repository, actor: User) -> None:
    repository.status = RepositoryStatus.REMOVED
    record_audit_event(
        db,
        tenant_id=repository.tenant_id,
        actor_user_id=actor.id,
        action="repository.removed",
        resource_type="repository",
        resource_id=repository.id,
    )
    db.commit()


__all__ = ["get_repository", "list_repositories", "register_repository", "remove_repository", "update_repository"]

