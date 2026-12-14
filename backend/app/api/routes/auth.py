from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.db.models import User
from app.db.session import get_db
from app.repositories.audit import record_audit_event
from app.repositories.users import get_user_by_email
from app.schemas.auth import TokenRequest, TokenResponse, UserRegisterRequest, UserResponse
from app.services.auth import (
    InvalidCredentialsError,
    TokenConfigurationError,
    authenticate_user,
    hash_password,
    issue_access_token,
)
from app.services.auth_rate_limit import (
    AuthRateLimitUnavailable,
    enforce_auth_rate_limit,
)

router = APIRouter(prefix="/api/v1/auth", tags=["authentication"])


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register_user(
    payload: UserRegisterRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> UserResponse:
    try:
        enforce_auth_rate_limit(
            request,
            action="registration",
            account_identifier=str(payload.email),
        )
    except AuthRateLimitUnavailable as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication is temporarily unavailable",
        ) from error

    existing = get_user_by_email(db, str(payload.email))
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email is already registered")

    user = User(email=str(payload.email), password_hash=hash_password(payload.password))
    db.add(user)
    try:
        db.flush()
        record_audit_event(
            db,
            actor_user_id=user.id,
            action="user.registered",
            resource_type="user",
            resource_id=user.id,
        )
        db.commit()
    except IntegrityError as error:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email is already registered",
        ) from error
    db.refresh(user)
    return UserResponse(id=user.id, email=user.email)


@router.post("/token", response_model=TokenResponse)
def create_access_token(
    payload: TokenRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> TokenResponse:
    try:
        enforce_auth_rate_limit(
            request,
            action="login",
            account_identifier=str(payload.email),
        )
    except AuthRateLimitUnavailable as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication is temporarily unavailable",
        ) from error

    try:
        user = authenticate_user(db, email=str(payload.email), password=payload.password)
    except InvalidCredentialsError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        token, expires_in = issue_access_token(user.id)
    except TokenConfigurationError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication is not configured",
        ) from error
    return TokenResponse(access_token=token, expires_in=expires_in)


@router.get("/me", response_model=UserResponse)
def get_me(
    current_user: Annotated[User, Depends(get_current_user)],
) -> UserResponse:
    return UserResponse(id=current_user.id, email=current_user.email)
