import hashlib
import re
from pathlib import Path
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from app.core import config
from app.core.logging import get_logger
from app.db.models import (
    RepositoryProvider,
    ScanSBOM,
    ScanSBOMComponent,
    ScanSBOMDependency,
)
from app.integrations.github.client import GitHubAPIClient, GitHubAPIError
from app.integrations.github.credentials import (
    GitHubCredentialError,
    PersonalAccessTokenProvider,
    StaticGitHubTokenProvider,
)
from app.scanners.adapters.git import GitCheckoutAdapter
from app.scanners.adapters.grype import GrypeAdapter
from app.scanners.adapters.gitleaks import GitleaksAdapter
from app.scanners.adapters.syft import SyftAdapter
from app.services.dependency_analysis import create_dependency_comparison
from app.services.secret_detection import (
    profile_scans_git_history,
    scan_repository_for_secrets,
)
from app.services.sbom_artifacts import (
    ArtifactStorageError,
    delete_sbom_artifact,
    store_sbom_artifact,
)
from app.services.sbom_validation import NormalizedSBOM, normalize_sbom
from app.services.vulnerability_analysis import analyze_vulnerabilities
from app.services.scan_execution import ScanExecutionContext, ScanJobSnapshot

logger = get_logger(__name__)
_REPOSITORY_PART = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")


class ScanPipelineError(Exception):
    error_code = "scan_pipeline_failed"


class GitHubCredentialsUnavailable(ScanPipelineError):
    error_code = "github_credentials_unavailable"


class GitHubRateLimited(ScanPipelineError):
    error_code = "github_rate_limited"


class GitHubRepositoryUnavailable(ScanPipelineError):
    error_code = "github_repository_unavailable"


class RepositoryTooLargeError(ScanPipelineError):
    error_code = "repository_too_large"


class SBOMPersistenceError(ScanPipelineError):
    error_code = "sbom_persistence_failed"


def _repository_identity(full_name: str) -> tuple[str, str]:
    parts = full_name.split("/")
    if (
        len(parts) != 2
        or any(part in {".", ".."} or not _REPOSITORY_PART.fullmatch(part) for part in parts)
    ):
        raise GitHubRepositoryUnavailable
    return parts[0], parts[1]


def _get_github_token(context: ScanExecutionContext, tenant_id: UUID) -> str:
    try:
        with context.session_factory() as db:
            return PersonalAccessTokenProvider(db, tenant_id=tenant_id).get_token()
    except GitHubCredentialError as error:
        raise GitHubCredentialsUnavailable from error


def _check_github_repository(
    *,
    full_name: str,
    external_repository_id: str,
    token: str,
    max_repository_size_bytes: int,
) -> None:
    owner, repository = _repository_identity(full_name)
    try:
        with GitHubAPIClient(StaticGitHubTokenProvider(token)) as client:
            metadata = client.get_repository(owner, repository)
    except GitHubAPIError as error:
        if error.rate_limited:
            raise GitHubRateLimited from error
        if error.status_code == 401:
            raise GitHubCredentialsUnavailable from error
        raise GitHubRepositoryUnavailable from error

    if (
        str(metadata.get("id")) != external_repository_id
        or not isinstance(metadata.get("full_name"), str)
        or metadata["full_name"].casefold() != full_name.casefold()
    ):
        raise GitHubRepositoryUnavailable
    size_kb = metadata.get("size")
    if isinstance(size_kb, bool) or not isinstance(size_kb, int) or size_kb < 0:
        raise GitHubRepositoryUnavailable
    if size_kb * 1024 > max_repository_size_bytes:
        raise RepositoryTooLargeError


def _persist_sbom(
    *,
    context: ScanExecutionContext,
    job: ScanJobSnapshot,
    content: bytes,
    normalized: NormalizedSBOM,
) -> UUID:
    try:
        artifact_key, sha256, artifact_created = store_sbom_artifact(
            tenant_id=job.tenant_id,
            repository_id=job.repository_id,
            scan_job_id=job.id,
            content=content,
        )
    except ArtifactStorageError as error:
        raise SBOMPersistenceError from error

    previous_artifact_key: str | None = None
    persisted_sbom_id: UUID | None = None
    try:
        with context.session_factory() as db:
            existing = db.scalar(select(ScanSBOM).where(ScanSBOM.scan_job_id == job.id))
            if existing is not None and existing.sha256 == sha256:
                db.rollback()
                return existing.id

            if existing is not None:
                previous_artifact_key = existing.artifact_key
                db.delete(existing)
                db.flush()

            sbom = ScanSBOM(
                tenant_id=job.tenant_id,
                repository_id=job.repository_id,
                scan_job_id=job.id,
                commit_sha=job.commit_sha,
                generated_at=normalized.generated_at,
                format="CycloneDX",
                sha256=sha256,
                artifact_key=artifact_key,
                artifact_size_bytes=len(content),
                component_count=len(normalized.components),
                dependency_count=len(normalized.dependencies),
                tool_name="syft",
                tool_version=normalized.tool_version,
            )
            db.add(sbom)
            db.flush()

            db.add_all(
                [
                    ScanSBOMComponent(
                        scan_sbom_id=sbom.id,
                        component_key=component.component_key,
                        bom_ref=component.bom_ref,
                        name=component.name,
                        version=component.version,
                        type=component.type,
                        purl=component.purl,
                        scope=component.scope,
                        supplier=component.supplier,
                        licenses=component.licenses,
                        hashes=component.hashes,
                    )
                    for component in normalized.components
                ]
            )
            db.add_all(
                [
                    ScanSBOMDependency(
                        scan_sbom_id=sbom.id,
                        source_key=hashlib.sha256(source_ref.encode("utf-8")).hexdigest(),
                        target_key=hashlib.sha256(target_ref.encode("utf-8")).hexdigest(),
                        source_ref=source_ref,
                        target_ref=target_ref,
                    )
                    for source_ref, target_ref in normalized.dependencies
                ]
            )
            persisted_sbom_id = sbom.id
            db.commit()
    except SQLAlchemyError as error:
        if artifact_created:
            try:
                delete_sbom_artifact(artifact_key)
            except ArtifactStorageError:
                logger.error("sbom_orphan_artifact_cleanup_failed", scan_job_id=str(job.id))
        raise SBOMPersistenceError from error

    if previous_artifact_key is not None and previous_artifact_key != artifact_key:
        try:
            delete_sbom_artifact(previous_artifact_key)
        except ArtifactStorageError:
            logger.error("sbom_orphan_artifact_cleanup_failed", scan_job_id=str(job.id))
    if persisted_sbom_id is None:
        raise SBOMPersistenceError
    return persisted_sbom_id


def execute_scan_job(job: ScanJobSnapshot, context: ScanExecutionContext) -> None:
    settings = config.get_settings()
    if job.repository_provider != RepositoryProvider.GITHUB:
        raise GitHubRepositoryUnavailable

    include_git_history = profile_scans_git_history(job.scan_profile)
    repository_path: list[Path] = []

    def checkout(_: Path) -> None:
        credential = _get_github_token(context, job.tenant_id)
        _check_github_repository(
            full_name=job.repository_full_name,
            external_repository_id=job.external_repository_id,
            token=credential,
            max_repository_size_bytes=settings.scan_max_repository_size_bytes,
        )
        repository_path.append(
            GitCheckoutAdapter().checkout(
                full_name=job.repository_full_name,
                commit_sha=job.commit_sha,
                token=credential,
                workspace=context.workspace,
                include_history=include_git_history,
            )
        )

    context.run_stage("checkout", checkout)
    context.run_stage(
        "secret_detection",
        lambda workspace: scan_repository_for_secrets(
            job=job,
            repository_path=repository_path[0],
            workspace=workspace,
            session_factory=context.session_factory,
            include_history=include_git_history,
            adapter=GitleaksAdapter(),
        ),
    )

    sbom_ids: list[UUID] = []

    def generate_and_persist(_: Path) -> None:
        content = SyftAdapter().generate(
            repository_path=repository_path[0],
            output_path=context.workspace / "sbom.cdx.json",
        )
        normalized = normalize_sbom(
            content,
            max_components=settings.scan_max_sbom_components,
            max_dependencies=settings.scan_max_sbom_dependencies,
        )
        sbom_ids.append(
            _persist_sbom(
                context=context,
                job=job,
                content=content,
                normalized=normalized,
            )
        )

    context.run_stage("sbom", generate_and_persist)
    if sbom_ids:
        context.run_stage(
            "dependency_analysis",
            lambda _: create_dependency_comparison(
                sbom_ids[0],
                session_factory=context.session_factory,
            ),
        )
        context.run_stage(
            "vulnerabilities",
            lambda workspace: analyze_vulnerabilities(
                job=job,
                sbom_id=sbom_ids[0],
                workspace=workspace,
                session_factory=context.session_factory,
                adapter=GrypeAdapter(),
            ),
        )
