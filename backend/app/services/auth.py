from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from sqlalchemy.orm import Session

from app.core import config
from app.db.models import User
from app.repositories.audit import record_audit_event
from app.repositories.users import get_user_by_email

_password_hasher = PasswordHasher(time_cost=2, memory_cost=19_456, parallelism=1)
_dummy_password_hash = _password_hasher.hash("not-a-real-user-password")


class InvalidCredentialsError(Exception):
    pass


class TokenConfigurationError(Exception):
    pass


def hash_password(password: str) -> str:
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _password_hasher.verify(password_hash, password)
    except (InvalidHashError, VerificationError, VerifyMismatchError):
        return False


def get_token_secret() -> str:
    secret = config.get_settings().jwt_secret_key
    if secret is None or len(secret.get_secret_value()) < 32:
        raise TokenConfigurationError("A JWT signing secret of at least 32 characters is required")
    return secret.get_secret_value()


def authenticate_user(db: Session, *, email: str, password: str) -> User:
    user = get_user_by_email(db, email)
    password_hash = user.password_hash if user is not None else _dummy_password_hash
    valid_password = verify_password(password, password_hash)

    if user is None or not user.is_active or not valid_password:
        record_audit_event(
            db,
            action="auth.login_failed",
            resource_type="user",
            resource_id=None,
            actor_user_id=None,
            event_metadata={"email": email},
        )
        db.commit()
        raise InvalidCredentialsError

    record_audit_event(
        db,
        action="auth.login_succeeded",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
    )
    db.commit()
    return user


def issue_access_token(user_id: UUID) -> tuple[str, int]:
    settings = config.get_settings()
    expires_in = settings.jwt_access_token_minutes * 60
    now = datetime.now(timezone.utc)
    payload = {
        "iss": settings.jwt_issuer,
        "sub": str(user_id),
        "iat": now,
        "exp": now + timedelta(seconds=expires_in),
        "jti": str(uuid4()),
        "token_use": "access",
    }
    token = jwt.encode(payload, get_token_secret(), algorithm="HS256")
    return token, expires_in


def decode_access_token(token: str) -> UUID:
    settings = config.get_settings()
    payload = jwt.decode(
        token,
        get_token_secret(),
        algorithms=["HS256"],
        issuer=settings.jwt_issuer,
        options={"require": ["exp", "iat", "sub", "iss", "jti", "token_use"]},
    )
    if payload.get("token_use") != "access":
        raise jwt.InvalidTokenError("Unexpected token type")
    try:
        return UUID(payload["sub"])
    except (ValueError, TypeError) as error:
        raise jwt.InvalidTokenError("Invalid token subject") from error
