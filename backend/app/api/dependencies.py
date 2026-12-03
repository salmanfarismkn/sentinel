from collections.abc import Callable
from typing import Annotated
from uuid import UUID

import jwt
from fastapi import Depends, HTTPException, Path, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Membership, Role, User
from app.db.session import get_db
from app.repositories.tenants import get_membership
from app.services.auth import TokenConfigurationError, decode_access_token

bearer_scheme = HTTPBearer(auto_error=False)


def get_current_user(
    credentials: Annotated[
        HTTPAuthorizationCredentials | None,
        Depends(bearer_scheme),
    ],
    db: Annotated[Session, Depends(get_db)],
) -> User:
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired access token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise unauthorized

    try:
        user_id = decode_access_token(credentials.credentials)
    except TokenConfigurationError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication is not configured",
        ) from error
    except jwt.InvalidTokenError:
        raise unauthorized

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise unauthorized
    return user


def get_tenant_membership(
    tenant_id: Annotated[UUID, Path()],
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> Membership:
    membership = get_membership(db, tenant_id=tenant_id, user_id=current_user.id)
    if membership is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tenant not found")
    return membership


def require_tenant_roles(*roles: Role) -> Callable[..., Membership]:
    def dependency(
        membership: Annotated[Membership, Depends(get_tenant_membership)],
        db: Annotated[Session, Depends(get_db)],
    ) -> Membership:
        locked_membership = db.scalar(
            select(Membership)
            .where(Membership.id == membership.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if locked_membership is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tenant not found")
        if locked_membership.role not in roles:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient role")
        return locked_membership

    return dependency


READ_ROLES = tuple(Role)
ADMIN_ROLES = (Role.OWNER, Role.ADMIN)
