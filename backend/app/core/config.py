from functools import lru_cache

from pydantic import Field, SecretStr, model_validator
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
    scan_job_execution_timeout_seconds: int = Field(default=900, ge=1, le=86400)
    scan_job_max_attempts: int = Field(default=3, ge=1, le=10)
    scan_job_retry_base_seconds: int = Field(default=5, ge=1, le=3600)
    scan_job_retry_max_seconds: int = Field(default=300, ge=1, le=86400)
    scan_job_recovery_grace_seconds: int = Field(default=60, ge=1, le=3600)
    scan_outbox_poll_interval_seconds: int = Field(default=2, ge=1, le=60)
    scan_outbox_batch_size: int = Field(default=100, ge=1, le=1000)
    scan_worker_heartbeat_interval_seconds: int = Field(default=10, ge=1, le=300)
    scan_worker_heartbeat_ttl_seconds: int = Field(default=30, ge=2, le=900)
    scan_workspace_dir: str | None = None
    sbom_artifact_dir: str | None = None
    git_executable: str = "git"
    syft_executable: str = "syft"
    grype_executable: str = "grype"
    scan_git_timeout_seconds: int = Field(default=300, ge=1, le=3600)
    scan_syft_timeout_seconds: int = Field(default=600, ge=1, le=3600)
    scan_grype_timeout_seconds: int = Field(default=600, ge=1, le=3600)
    scan_max_repository_size_bytes: int = Field(default=1_073_741_824, ge=1)
    scan_max_sbom_size_bytes: int = Field(default=104_857_600, ge=1)
    scan_max_grype_output_bytes: int = Field(default=104_857_600, ge=1)
    scan_max_sbom_components: int = Field(default=250_000, ge=1)
    scan_max_sbom_dependencies: int = Field(default=500_000, ge=1)
    scan_tool_parallelism: int = Field(default=2, ge=1, le=32)

    @model_validator(mode="after")
    def validate_worker_heartbeat_timing(self) -> "Settings":
        if self.scan_worker_heartbeat_ttl_seconds <= self.scan_worker_heartbeat_interval_seconds:
            raise ValueError("Worker heartbeat TTL must exceed its write interval")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
