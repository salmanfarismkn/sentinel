import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Repository, RepositoryStatus


def get_repository(
    db: Session,
    *,
    tenant_id: uuid.UUID,
    repository_id: uuid.UUID,
    include_removed: bool = False,
) -> Repository | None:
    statement = select(Repository).where(
        Repository.id == repository_id,
        Repository.tenant_id == tenant_id,
    )
    if not include_removed:
        statement = statement.where(Repository.status == RepositoryStatus.ACTIVE)
    return db.scalar(statement)


def list_repositories(db: Session, *, tenant_id: uuid.UUID) -> list[Repository]:
    return list(
        db.scalars(
            select(Repository)
            .where(
                Repository.tenant_id == tenant_id,
                Repository.status == RepositoryStatus.ACTIVE,
            )
            .order_by(Repository.created_at, Repository.id)
        )
    )
