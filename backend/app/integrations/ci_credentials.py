import hashlib
import hmac
import secrets
from uuid import UUID

TOKEN_PREFIX = "snt_ci_"


def issue_ci_token(credential_id: UUID) -> tuple[str, str]:
    secret = secrets.token_urlsafe(32)
    token = f"{TOKEN_PREFIX}{credential_id.hex}.{secret}"
    return token, hash_ci_secret(secret)


def hash_ci_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def parse_ci_token(token: str) -> tuple[UUID, str] | None:
    if not token.startswith(TOKEN_PREFIX):
        return None
    credential_reference, separator, secret = token[len(TOKEN_PREFIX) :].partition(".")
    if not separator or not secret or len(secret) > 128:
        return None
    try:
        credential_id = UUID(hex=credential_reference)
    except ValueError:
        return None
    return credential_id, hash_ci_secret(secret)


def verify_ci_secret(provided_hash: str, stored_hash: str) -> bool:
    return hmac.compare_digest(provided_hash, stored_hash)
