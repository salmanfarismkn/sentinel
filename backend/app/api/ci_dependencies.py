from datetime import datetime, timezone
from typing import Annotated, Callable

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import CIRepositoryCredential, Repository, RepositoryStatus
from app.db.session import get_db
from app.integrations.ci_credentials import parse_ci_token, verify_ci_secret

ci_bearer_scheme = HTTPBearer(auto_error=False)


def get_ci_credential(
    credentials: Annotated[
        HTTPAuthorizationCredentials | None,
        Depends(ci_bearer_scheme),
    ],
    db: Annotated[Session, Depends(get_db)],
) -> CIRepositoryCredential:
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired CI credential",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise unauthorized
    parsed = parse_ci_token(credentials.credentials)
    if parsed is None:
        raise unauthorized
    credential_id, provided_hash = parsed
    record = db.scalar(
        select(CIRepositoryCredential)
        .join(Repository, Repository.id == CIRepositoryCredential.repository_id)
        .where(
            CIRepositoryCredential.id == credential_id,
            CIRepositoryCredential.revoked_at.is_(None),
            CIRepositoryCredential.tenant_id == Repository.tenant_id,
            Repository.status == RepositoryStatus.ACTIVE,
        )
    )
    if record is None or not verify_ci_secret(provided_hash, record.secret_hash):
        raise unauthorized
    now = datetime.now(timezone.utc)
    expires_at = record.expires_at
    if expires_at is not None:
        if expires_at.tzinfo is None or expires_at.utcoffset() is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if expires_at <= now:
            raise unauthorized
    return record


def require_ci_scopes(*scopes: str) -> Callable[..., CIRepositoryCredential]:
    def dependency(
        credential: Annotated[CIRepositoryCredential, Depends(get_ci_credential)],
    ) -> CIRepositoryCredential:
        if not set(scopes).issubset(credential.scopes):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="CI credential scope is insufficient",
            )
        return credential

    return dependency
