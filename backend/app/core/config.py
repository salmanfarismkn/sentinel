from functools import lru_cache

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


@lru_cache
def get_settings() -> Settings:
    return Settings()
