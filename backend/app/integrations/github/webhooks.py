import json
import re
import uuid
from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.models import (
    GitHubDeliveryScanJob,
    GitHubWebhookDelivery,
    GitHubWebhookDeliveryState,
    Repository,
    RepositoryProvider,
    RepositoryStatus,
    ScanJob,
    ScanJobState,
)
from app.db.models.scan_job import DEFAULT_SCAN_PROFILE
from app.repositories.audit import record_audit_event

_COMMIT_SHA = re.compile(r"^[0-9a-fA-F]{40}$")
_PULL_REQUEST_ACTIONS = {"opened", "reopened", "synchronize"}


class InvalidWebhookPayload(Exception):
    pass


class UnsupportedGitHubEvent(Exception):
    pass


@dataclass(frozen=True)
class WebhookResult:
    delivery_id: str
    accepted: bool
    duplicate: bool
    scan_job_ids: tuple[uuid.UUID, ...]
    dispatch_pending: bool

    @property
    def scan_job_id(self) -> uuid.UUID | None:
        return self.scan_job_ids[0] if self.scan_job_ids else None


@dataclass(frozen=True)
class _ScanTarget:
    repository_external_id: str
    commit_sha: str | None
    branch: str | None
    event_type: str
    action: str | None
    pull_request_number: int | None
    ignored_metadata: dict[str, Any]


def parse_scan_target(event_type: str, raw_body: bytes) -> _ScanTarget:
    from app.integrations.github.schemas import GitHubPullRequestEvent, GitHubPushEvent

    try:
        payload = json.loads(raw_body)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise InvalidWebhookPayload from error
    if not isinstance(payload, dict):
        raise InvalidWebhookPayload

    if event_type == "push":
        try:
            event = GitHubPushEvent.model_validate(payload)
        except ValidationError as error:
            raise InvalidWebhookPayload from error
        prefix = "refs/heads/"
        branch = event.ref[len(prefix) :] if event.ref.startswith(prefix) else ""
        if not branch or len(branch) > 255:
            return _ScanTarget(
                str(event.repository.id), None, None, event_type, None, None, {"ref": event.ref}
            )
        if event.deleted:
            return _ScanTarget(
                str(event.repository.id), None, branch, event_type, None, None, {"ref": event.ref}
            )
        if not _COMMIT_SHA.fullmatch(event.after):
            raise InvalidWebhookPayload
        return _ScanTarget(
            repository_external_id=str(event.repository.id),
            commit_sha=event.after.lower(),
            branch=branch,
            event_type=event_type,
            action=None,
            pull_request_number=None,
            ignored_metadata={"ref": event.ref, "commit_sha": event.after.lower()},
        )

    if event_type == "pull_request":
        try:
            event = GitHubPullRequestEvent.model_validate(payload)
        except ValidationError as error:
            raise InvalidWebhookPayload from error
        branch = event.pull_request.head.ref
        commit_sha = event.pull_request.head.sha
        if event.action not in _PULL_REQUEST_ACTIONS:
            return _ScanTarget(
                str(event.repository.id),
                None,
                None,
                event_type,
                event.action,
                event.pull_request.number,
                {"action": event.action, "pull_request_number": event.pull_request.number},
            )
        if not branch or len(branch) > 255 or not _COMMIT_SHA.fullmatch(commit_sha):
            raise InvalidWebhookPayload
        return _ScanTarget(
            repository_external_id=str(event.repository.id),
            commit_sha=commit_sha.lower(),
            branch=branch,
            event_type=event_type,
            action=event.action,
            pull_request_number=event.pull_request.number,
            ignored_metadata={
                "action": event.action,
                "branch": branch,
                "commit_sha": commit_sha.lower(),
                "pull_request_number": event.pull_request.number,
            },
        )

    raise UnsupportedGitHubEvent


def receive_webhook(
    db: Session,
    *,
    delivery_id: str,
    event_type: str,
    target: _ScanTarget,
) -> WebhookResult:
    existing = db.get(GitHubWebhookDelivery, delivery_id)
    if existing is not None:
        job_ids = _delivery_scan_job_ids(db, existing)
        return WebhookResult(
            delivery_id=delivery_id,
            accepted=existing.state == GitHubWebhookDeliveryState.ACCEPTED,
            duplicate=True,
            scan_job_ids=job_ids,
            dispatch_pending=_has_pending_jobs(db, job_ids),
        )

    repositories = list(db.scalars(
        select(Repository).where(
            Repository.provider == RepositoryProvider.GITHUB,
            Repository.external_repository_id == target.repository_external_id,
            Repository.status == RepositoryStatus.ACTIVE,
        ).order_by(Repository.id)
    ))
    state = GitHubWebhookDeliveryState.IGNORED
    scan_jobs: list[ScanJob] = []

    if target.commit_sha is not None and target.branch is not None:
        for repository in repositories:
            scan_job = _get_or_create_scan_job(
                db,
                repository=repository,
                commit_sha=target.commit_sha,
                branch=target.branch,
                event_type=event_type,
                pull_request_number=target.pull_request_number,
            )
            scan_jobs.append(scan_job)
        if scan_jobs:
            state = GitHubWebhookDeliveryState.ACCEPTED

    delivery = GitHubWebhookDelivery(
        delivery_id=delivery_id,
        event_type=event_type,
        action=target.action,
        repository_external_id=target.repository_external_id,
        state=state,
        scan_job_id=scan_jobs[0].id if scan_jobs else None,
        event_metadata=target.ignored_metadata,
    )
    db.add(delivery)
    db.flush()
    for scan_job in scan_jobs:
        db.add(
            GitHubDeliveryScanJob(
                delivery_id=delivery_id,
                scan_job_id=scan_job.id,
            )
        )
    for repository in repositories:
        scan_job = next(
            (job for job in scan_jobs if job.repository_id == repository.id),
            None,
        )
        record_audit_event(
            db,
            tenant_id=repository.tenant_id,
            actor_user_id=None,
            action="github.webhook_received",
            resource_type="github_webhook_delivery",
            resource_id=delivery_id,
            event_metadata={
                "event_type": event_type,
                "state": state.value,
                "scan_job_id": str(scan_job.id) if scan_job is not None else None,
            },
        )
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        existing = db.get(GitHubWebhookDelivery, delivery_id)
        if existing is None:
            raise
        job_ids = _delivery_scan_job_ids(db, existing)
        return WebhookResult(
            delivery_id=delivery_id,
            accepted=existing.state == GitHubWebhookDeliveryState.ACCEPTED,
            duplicate=True,
            scan_job_ids=job_ids,
            dispatch_pending=_has_pending_jobs(db, job_ids),
        )

    return WebhookResult(
        delivery_id=delivery_id,
        accepted=bool(scan_jobs),
        duplicate=False,
        scan_job_ids=tuple(job.id for job in scan_jobs),
        dispatch_pending=any(job.state == ScanJobState.PENDING for job in scan_jobs),
    )


def _delivery_scan_job_ids(
    db: Session,
    delivery: GitHubWebhookDelivery,
) -> tuple[uuid.UUID, ...]:
    job_ids = tuple(
        db.scalars(
            select(GitHubDeliveryScanJob.scan_job_id)
            .where(GitHubDeliveryScanJob.delivery_id == delivery.delivery_id)
            .order_by(GitHubDeliveryScanJob.scan_job_id)
        )
    )
    if job_ids or delivery.scan_job_id is None:
        if delivery.scan_job_id is not None and job_ids and job_ids[0] != delivery.scan_job_id:
            return (delivery.scan_job_id, *(job_id for job_id in job_ids if job_id != delivery.scan_job_id))
        return job_ids
    return (delivery.scan_job_id,)


def _has_pending_jobs(db: Session, job_ids: tuple[uuid.UUID, ...]) -> bool:
    if not job_ids:
        return False
    return db.scalar(
        select(ScanJob.id).where(
            ScanJob.id.in_(job_ids),
            ScanJob.state == ScanJobState.PENDING,
        ).limit(1)
    ) is not None


def _get_or_create_scan_job(
    db: Session,
    *,
    repository: Repository,
    commit_sha: str,
    branch: str,
    event_type: str,
    pull_request_number: int | None,
) -> ScanJob:
    query = select(ScanJob).where(
        ScanJob.repository_id == repository.id,
        ScanJob.commit_sha == commit_sha,
        ScanJob.scan_profile == DEFAULT_SCAN_PROFILE,
    )
    existing = db.scalar(query)
    if existing is not None:
        return existing

    candidate = ScanJob(
        tenant_id=repository.tenant_id,
        repository_id=repository.id,
        commit_sha=commit_sha,
        branch=branch,
        scan_profile=DEFAULT_SCAN_PROFILE,
        source_event=event_type,
        pull_request_number=pull_request_number,
        state=ScanJobState.PENDING,
    )
    try:
        with db.begin_nested():
            db.add(candidate)
            db.flush()
        return candidate
    except IntegrityError:
        existing = db.scalar(query)
        if existing is None:
            raise
        return existing
