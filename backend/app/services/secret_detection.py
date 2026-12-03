from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.db.models import (
    Repository,
    RepositoryStatus,
    ScanJob,
    ScanJobState,
    SecretFinding,
    SecretFindingOccurrence,
    SecretFindingStatus,
)
from app.scanners.adapters.gitleaks import GitleaksAdapter
from app.services.scan_execution import ScanJobSnapshot
from app.services.secret_normalization import (
    InvalidGitleaksOutput,
    NormalizedSecretFinding,
    normalize_gitleaks_output,
)


class SecretDetectionError(Exception):
    error_code = "secret_detection_failed"


class SecretScanInputError(SecretDetectionError):
    error_code = "secret_scan_input_invalid"


class SecretPersistenceError(SecretDetectionError):
    error_code = "secret_persistence_failed"


class SecretInvalidOutput(SecretDetectionError):
    error_code = "gitleaks_invalid_output"


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _validate_scan_scope(
    db: Session,
    *,
    job: ScanJobSnapshot,
) -> None:
    record = db.execute(
        select(ScanJob, Repository)
        .join(Repository, Repository.id == ScanJob.repository_id)
        .where(
            ScanJob.id == job.id,
            ScanJob.tenant_id == job.tenant_id,
            ScanJob.repository_id == job.repository_id,
            ScanJob.commit_sha == job.commit_sha,
            ScanJob.scan_profile == job.scan_profile,
            ScanJob.state == ScanJobState.RUNNING,
            Repository.tenant_id == job.tenant_id,
            Repository.status == RepositoryStatus.ACTIVE,
        )
        .with_for_update()
    ).first()
    if record is None:
        raise SecretScanInputError


def _persist_findings(
    *,
    job: ScanJobSnapshot,
    findings: list[NormalizedSecretFinding],
    session_factory: sessionmaker[Session],
) -> None:
    findings_by_fingerprint: dict[str, list[NormalizedSecretFinding]] = {}
    for finding in findings:
        findings_by_fingerprint.setdefault(finding.fingerprint, []).append(finding)

    try:
        with session_factory() as db:
            _validate_scan_scope(db, job=job)
            existing_findings: dict[str, SecretFinding] = {}
            if findings_by_fingerprint:
                existing_findings = {
                    finding.fingerprint: finding
                    for finding in db.scalars(
                        select(SecretFinding)
                        .where(
                            SecretFinding.repository_id == job.repository_id,
                            SecretFinding.scan_profile == job.scan_profile,
                            SecretFinding.branch == job.branch,
                            SecretFinding.fingerprint.in_(findings_by_fingerprint),
                        )
                        .with_for_update()
                    )
                }

            seen_ids: set[UUID] = set()
            for fingerprint, occurrences in findings_by_fingerprint.items():
                finding = existing_findings.get(fingerprint)
                if finding is None:
                    first = occurrences[0]
                    finding = SecretFinding(
                        tenant_id=job.tenant_id,
                        repository_id=job.repository_id,
                        scan_profile=job.scan_profile,
                        branch=job.branch,
                        finding_type=first.finding_type,
                        file_path=first.file_path,
                        line_number=first.line_number,
                        rule_id=first.rule_id,
                        redacted_evidence=first.redacted_evidence,
                        fingerprint=fingerprint,
                        status=SecretFindingStatus.NEW,
                        first_seen_at=min(item.detected_at for item in occurrences),
                        last_seen_at=max(item.detected_at for item in occurrences),
                    )
                    db.add(finding)
                    db.flush()
                else:
                    seen_in_job = db.scalar(
                        select(SecretFindingOccurrence.id).where(
                            SecretFindingOccurrence.finding_id == finding.id,
                            SecretFindingOccurrence.scan_job_id == job.id,
                        )
                    )
                    if seen_in_job is None:
                        finding.status = (
                            SecretFindingStatus.NEW
                            if finding.status == SecretFindingStatus.RESOLVED
                            else SecretFindingStatus.ACTIVE
                        )
                    finding.file_path = occurrences[0].file_path
                    finding.line_number = occurrences[0].line_number
                    finding.rule_id = occurrences[0].rule_id
                    finding.redacted_evidence = occurrences[0].redacted_evidence
                    finding.last_seen_at = max(
                        _as_utc(finding.last_seen_at),
                        max(_as_utc(item.detected_at) for item in occurrences),
                    )
                seen_ids.add(finding.id)

                existing_occurrences = {
                    item.commit_sha: item
                    for item in db.scalars(
                        select(SecretFindingOccurrence).where(
                            SecretFindingOccurrence.finding_id == finding.id,
                            SecretFindingOccurrence.scan_job_id == job.id,
                        )
                    )
                }
                for occurrence in occurrences:
                    existing = existing_occurrences.get(occurrence.commit_sha)
                    if existing is None:
                        db.add(
                            SecretFindingOccurrence(
                                finding_id=finding.id,
                                scan_job_id=job.id,
                                commit_sha=occurrence.commit_sha,
                                file_path=occurrence.file_path,
                                line_number=occurrence.line_number,
                                redacted_evidence=occurrence.redacted_evidence,
                                detected_at=occurrence.detected_at,
                            )
                        )

            stale_query = select(SecretFinding).where(
                SecretFinding.repository_id == job.repository_id,
                SecretFinding.scan_profile == job.scan_profile,
                SecretFinding.branch == job.branch,
                SecretFinding.status.in_(
                    (SecretFindingStatus.NEW, SecretFindingStatus.ACTIVE)
                ),
            )
            if seen_ids:
                stale_query = stale_query.where(SecretFinding.id.not_in(seen_ids))
            for stale_finding in db.scalars(stale_query.with_for_update()):
                stale_finding.status = SecretFindingStatus.RESOLVED
            db.commit()
    except SQLAlchemyError as error:
        raise SecretPersistenceError from error


def scan_repository_for_secrets(
    *,
    job: ScanJobSnapshot,
    repository_path: Path,
    workspace: Path,
    session_factory: sessionmaker[Session],
    include_history: bool,
    adapter: GitleaksAdapter | None = None,
) -> int:
    try:
        with session_factory() as db:
            _validate_scan_scope(db, job=job)
    except SQLAlchemyError as error:
        raise SecretPersistenceError from error

    scanner = adapter or GitleaksAdapter()
    modes = (False, True) if include_history else (False,)
    findings: list[NormalizedSecretFinding] = []
    try:
        for include_git_history in modes:
            output_path = workspace / (
                "gitleaks-history.json" if include_git_history else "gitleaks-content.json"
            )
            content = scanner.scan(
                repository_path=repository_path,
                output_path=output_path,
                workspace=workspace,
                include_history=include_git_history,
            )
            findings.extend(
                normalize_gitleaks_output(
                    content,
                    repository_id=job.repository_id,
                    default_commit_sha=job.commit_sha,
                )
            )
    except InvalidGitleaksOutput as error:
        raise SecretInvalidOutput from error

    deduplicated = {
        (finding.fingerprint, finding.commit_sha): finding
        for finding in findings
    }
    normalized_findings = sorted(
        deduplicated.values(),
        key=lambda item: (
            item.file_path,
            item.line_number,
            item.rule_id,
            item.commit_sha,
        ),
    )
    _persist_findings(
        job=job,
        findings=normalized_findings,
        session_factory=session_factory,
    )
    return len(normalized_findings)


def profile_scans_git_history(scan_profile: str) -> bool:
    configured_profiles = {
        value.strip().casefold()
        for value in get_settings().scan_gitleaks_history_profiles.split(",")
        if value.strip()
    }
    return scan_profile.strip().casefold() in configured_profiles
