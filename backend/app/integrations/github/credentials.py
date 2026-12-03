import uuid
from typing import Protocol

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import config
from app.db.models import GitHubConnection


class GitHubCredentialError(Exception):
    pass


class GitHubTokenProvider(Protocol):
    def get_token(self) -> str: ...


def _fernet() -> Fernet:
    key = config.get_settings().github_token_encryption_key
    if key is None:
        raise GitHubCredentialError("GitHub token encryption is not configured")
    try:
        return Fernet(key.get_secret_value().encode("ascii"))
    except (ValueError, UnicodeEncodeError) as error:
        raise GitHubCredentialError("GitHub token encryption is not configured correctly") from error


def encrypt_token(token: str) -> str:
    try:
        return _fernet().encrypt(token.encode("utf-8")).decode("ascii")
    except (ValueError, UnicodeEncodeError) as error:
        raise GitHubCredentialError("GitHub token could not be encrypted") from error


class StaticGitHubTokenProvider:
    def __init__(self, token: str) -> None:
        self._token = token

    def get_token(self) -> str:
        return self._token


class PersonalAccessTokenProvider:
    def __init__(self, db: Session, *, tenant_id: uuid.UUID) -> None:
        self._db = db
        self._tenant_id = tenant_id

    def get_token(self) -> str:
        connection = self._db.scalar(
            select(GitHubConnection).where(GitHubConnection.tenant_id == self._tenant_id)
        )
        if connection is None:
            raise GitHubCredentialError("GitHub connection is unavailable")
        try:
            return _fernet().decrypt(connection.encrypted_token.encode("ascii")).decode("utf-8")
        except (InvalidToken, ValueError, UnicodeEncodeError) as error:
            raise GitHubCredentialError("GitHub connection credentials are unavailable") from error

