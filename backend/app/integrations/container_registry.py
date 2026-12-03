import json

from cryptography.fernet import Fernet, InvalidToken

from app.core.config import get_settings


class RegistryCredentialError(Exception):
    error_code = "registry_credentials_unavailable"


def _fernet() -> Fernet:
    key = get_settings().registry_credentials_encryption_key
    if key is None:
        raise RegistryCredentialError
    try:
        return Fernet(key.get_secret_value().encode("ascii"))
    except (ValueError, UnicodeEncodeError) as error:
        raise RegistryCredentialError from error


def encrypt_registry_credentials(username: str, password: str) -> str:
    try:
        payload = json.dumps(
            {"username": username, "password": password},
            separators=(",", ":"),
        ).encode("utf-8")
        return _fernet().encrypt(payload).decode("ascii")
    except (TypeError, ValueError, UnicodeEncodeError) as error:
        raise RegistryCredentialError from error


def decrypt_registry_credentials(ciphertext: str) -> tuple[str, str]:
    try:
        payload = json.loads(_fernet().decrypt(ciphertext.encode("ascii")))
        if (
            not isinstance(payload, dict)
            or not isinstance(payload.get("username"), str)
            or not isinstance(payload.get("password"), str)
            or not payload["username"]
            or not payload["password"]
        ):
            raise RegistryCredentialError
        return payload["username"], payload["password"]
    except (InvalidToken, UnicodeDecodeError, UnicodeEncodeError, ValueError) as error:
        raise RegistryCredentialError from error
