from functools import lru_cache
from ipaddress import ip_network
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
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
    auth_trusted_proxy_cidrs: str = "172.16.0.0/12"
    auth_login_ip_limit: int = Field(default=60, ge=1)
    auth_login_account_limit: int = Field(default=10, ge=1)
    auth_login_window_seconds: int = Field(default=900, ge=1)
    auth_registration_ip_limit: int = Field(default=30, ge=1)
    auth_registration_account_limit: int = Field(default=5, ge=1)
    auth_registration_window_seconds: int = Field(default=3600, ge=1)
    github_webhook_secret: SecretStr | None = None
    github_token_encryption_key: SecretStr | None = None
    github_attestation_token: SecretStr | None = None
    github_attestation_executable: str = "gh"
    github_attestation_timeout_seconds: int = Field(default=120, ge=1, le=600)
    github_attestation_verifier_version: str = "2.97.0"
    provenance_trusted_workflows: list[str] = Field(default_factory=list)
    github_api_url: str = "https://api.github.com"
    scan_job_execution_timeout_seconds: int = Field(default=1200, ge=1, le=86400)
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
    scanner_runner_url: str | None = None
    scanner_runner_token: SecretStr | None = None
    scanner_execution_mode: Literal["runner", "local"] = "runner"
    scanner_runner_timeout_seconds: int = Field(default=1200, ge=1, le=7200)
    scanner_runner_max_input_bytes: int = Field(
        default=1_073_741_824,
        ge=1,
        le=1_073_741_824,
    )
    scanner_runner_max_output_bytes: int = Field(
        default=104_857_600,
        ge=1,
        le=104_857_600,
    )
    scanner_runner_host: str = "0.0.0.0"
    scanner_runner_port: int = Field(default=8081, ge=1, le=65535)
    scanner_runner_scanner_image: str | None = None
    scanner_runner_docker_host: str | None = None
    scanner_runner_docker_bin: str = "docker"
    scanner_runner_staging_dir: str = "/var/lib/sentinel/scanner-runner"
    scanner_runner_egress_network: str | None = None
    scanner_runner_egress_proxy_url: str | None = None
    git_executable: str = "git"
    syft_executable: str = "syft"
    grype_executable: str = "grype"
    gitleaks_executable: str = "gitleaks"
    trivy_executable: str = "trivy"
    container_registry_allowed_hosts: set[str] = Field(
        default_factory=lambda: {
            "docker.io",
            "gcr.io",
            "ghcr.io",
            "index.docker.io",
            "mcr.microsoft.com",
            "nvcr.io",
            "public.ecr.aws",
            "quay.io",
            "registry-1.docker.io",
            "registry.gitlab.com",
            "registry.k8s.io",
            "us-docker.pkg.dev",
        }
    )
    grype_db_cache_dir: str | None = None
    grype_db_init_timeout_seconds: int = Field(default=360, ge=1, le=1800)
    grype_db_init_max_attempts: int = Field(default=2, ge=1, le=5)
    grype_db_retry_delay_seconds: float = Field(default=1, ge=0, le=30)
    registry_credentials_encryption_key: SecretStr | None = None
    scan_git_timeout_seconds: int = Field(default=300, ge=1, le=3600)
    scan_syft_timeout_seconds: int = Field(default=600, ge=1, le=3600)
    scan_grype_timeout_seconds: int = Field(default=600, ge=1, le=3600)
    scan_gitleaks_timeout_seconds: int = Field(default=600, ge=1, le=3600)
    scan_trivy_timeout_seconds: int = Field(default=900, ge=1, le=7200)
    scan_trivy_max_output_bytes: int = Field(default=104_857_600, ge=1)
    scan_trivy_max_image_size_bytes: int = Field(default=1_073_741_824, ge=1)
    container_scan_max_attempts: int = Field(default=3, ge=1, le=10)
    scan_max_gitleaks_output_bytes: int = Field(default=104_857_600, ge=1)
    scan_gitleaks_history_profiles: str = "history,full"
    scan_max_repository_size_bytes: int = Field(default=1_073_741_824, ge=1)
    scan_max_sbom_size_bytes: int = Field(default=104_857_600, ge=1)
    scan_max_grype_output_bytes: int = Field(default=104_857_600, ge=1)
    scan_max_sbom_components: int = Field(default=250_000, ge=1)
    scan_max_sbom_dependencies: int = Field(default=500_000, ge=1)
    scan_tool_parallelism: int = Field(default=2, ge=1, le=32)
    osv_api_url: str = "https://api.osv.dev"
    cisa_kev_catalog_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    intelligence_http_timeout_seconds: int = Field(default=15, ge=1, le=120)
    intelligence_http_max_retries: int = Field(default=3, ge=1, le=10)
    intelligence_retry_base_seconds: int = Field(default=1, ge=0, le=60)
    intelligence_retry_max_seconds: int = Field(default=30, ge=1, le=300)
    intelligence_cache_ttl_seconds: int = Field(default=21600, ge=60, le=604800)
    intelligence_osv_sync_interval_seconds: int = Field(default=21600, ge=60, le=604800)
    intelligence_kev_sync_interval_seconds: int = Field(default=86400, ge=60, le=604800)
    intelligence_max_stale_kev_seconds: int = Field(default=172800, ge=60, le=1209600)
    intelligence_batch_size: int = Field(default=100, ge=1, le=1000)
    intelligence_max_response_bytes: int = Field(default=32_000_000, ge=1024)
    intelligence_max_detail_fetches: int = Field(default=500, ge=1, le=5000)
    intelligence_refresh_max_attempts: int = Field(default=3, ge=1, le=10)
    intelligence_refresh_lease_seconds: int = Field(default=3600, ge=60, le=14400)

    @field_validator("auth_trusted_proxy_cidrs")
    @classmethod
    def validate_auth_trusted_proxy_cidrs(cls, value: str) -> str:
        for cidr in value.split(","):
            if cidr.strip():
                ip_network(cidr.strip(), strict=False)
        return value

    @model_validator(mode="after")
    def validate_worker_heartbeat_timing(self) -> "Settings":
        if self.scan_worker_heartbeat_ttl_seconds <= self.scan_worker_heartbeat_interval_seconds:
            raise ValueError("Worker heartbeat TTL must exceed its write interval")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
