from functools import lru_cache

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_",
        env_file=".env",
        extra="ignore",
    )

    database_url: str = "postgresql+psycopg://sentinel:sentinel-local-only@localhost:5432/sentinel"
    redis_url: str = "redis://localhost:6379/0"
    log_level: str = "INFO"
    service_name: str = "sentinel"
    jwt_secret_key: SecretStr | None = None
    jwt_access_token_minutes: int = Field(default=15, ge=1, le=1440)
    jwt_issuer: str = "sentinel"
    github_webhook_secret: SecretStr | None = None
    github_token_encryption_key: SecretStr | None = None
    github_api_url: str = "https://api.github.com"


@lru_cache
def get_settings() -> Settings:
    return Settings()
