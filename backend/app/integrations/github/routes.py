import hashlib
import hmac
import re
from collections.abc import Callable
from typing import Annotated
from uuid import UUID

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from redis.exceptions import RedisError
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.api.dependencies import ADMIN_ROLES, get_current_user, require_tenant_roles
from app.core import config
from app.core.logging import get_logger
from app.db.models import (
    GitHubConnection,
    GitHubCredentialType,
    Membership,
    Repository,
    RepositoryProvider,
    RepositoryStatus,
    ScanJob,
    ScanJobState,
    User,
)
from app.db.session import get_db
from app.integrations.github.client import GitHubAPIClient, GitHubAPIError
from app.integrations.github.credentials import (
    GitHubCredentialError,
    PersonalAccessTokenProvider,
    StaticGitHubTokenProvider,
    encrypt_token,
)
from app.integrations.github.dependencies import get_github_transport
from app.integrations.github.metadata import parse_repository_metadata
from app.integrations.github.schemas import (
    GitHubIntegrationResponse,
    GitHubTokenRequest,
    GitHubWebhookResponse,
)
from app.integrations.github.webhooks import (
    InvalidWebhookPayload,
    UnsupportedGitHubEvent,
    WebhookResult,
    parse_scan_target,
    receive_webhook,
)
from app.repositories.audit import record_audit_event
from app.schemas.repository import RepositoryResponse
from app.workers.tasks import enqueue_scan_job

logger = get_logger(__name__)
router = APIRouter(tags=["github"])
_SIGNATURE_PATTERN = re.compile(r"^sha256=[0-9a-fA-F]{64}$")
_SUPPORTED_EVENTS = {"push", "pull_request"}
_MAX_WEBHOOK_BODY_BYTES = 5_000_000


def _raise_github_api_error(error: GitHubAPIError) -> None:
    if error.status_code == 401:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="GitHub rejected the token; it may be revoked or expired",
        ) from error
    if error.rate_limited:
        retry_after = error.retry_after
        headers = (
            {"Retry-After": retry_after}
            if retry_after is not None and retry_after.isdigit() and len(retry_after) <= 6
            else None
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="GitHub API rate limit reached",
            headers=headers,
        ) from error
    if error.status_code == 403:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="GitHub token does not have access to this resource",
        ) from error
    if error.status_code == 404:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="GitHub resource not found or not accessible",
        ) from error
    raise HTTPException(
        status_code=status.HTTP_502_BAD_GATEWAY,
        detail="GitHub API is unavailable",
    ) from error


async def _read_webhook_body(request: Request) -> bytes:
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > _MAX_WEBHOOK_BODY_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="Webhook payload too large",
            )
    return bytes(body)


def _dispatch_pending_jobs(
    db: Session,
    *,
    result: WebhookResult,
    enqueuer: Callable[[UUID], None],
) -> None:
    if not result.dispatch_pending:
        return
    for scan_job_id in result.scan_job_ids:
        job_is_pending = db.scalar(
            select(ScanJob.id).where(
                ScanJob.id == scan_job_id,
                ScanJob.state == ScanJobState.PENDING,
            )
        )
        if job_is_pending is None:
            continue
        enqueuer(scan_job_id)
        db.execute(
            update(ScanJob)
            .where(
                ScanJob.id == scan_job_id,
                ScanJob.state == ScanJobState.PENDING,
            )
            .values(state=ScanJobState.ENQUEUED)
        )
        db.commit()


@router.post(
    "/api/v1/tenants/{tenant_id}/integrations/github/token",
    response_model=GitHubIntegrationResponse,
)
def connect_github_token(
    payload: GitHubTokenRequest,
    tenant_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    _: Annotated[Membership, Depends(require_tenant_roles(*ADMIN_ROLES))],
    db: Annotated[Session, Depends(get_db)],
    transport: Annotated[httpx.BaseTransport | None, Depends(get_github_transport)],
) -> GitHubIntegrationResponse:
    token = payload.token.get_secret_value()
    try:
        with GitHubAPIClient(StaticGitHubTokenProvider(token), transport=transport) as client:
            github_user = client.get_authenticated_user()
    except GitHubAPIError as error:
        _raise_github_api_error(error)

    try:
        encrypted_token = encrypt_token(token)
    except GitHubCredentialError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GitHub credential storage is not configured",
        ) from error

    connection = db.scalar(
        select(GitHubConnection).where(GitHubConnection.tenant_id == tenant_id)
    )
    if connection is None:
        connection = GitHubConnection(
            tenant_id=tenant_id,
            credential_type=GitHubCredentialType.PERSONAL_ACCESS_TOKEN,
            encrypted_token=encrypted_token,
            github_user_id=str(github_user["id"]),
            github_login=str(github_user["login"]),
            created_by_user_id=current_user.id,
        )
        db.add(connection)
    else:
        connection.credential_type = GitHubCredentialType.PERSONAL_ACCESS_TOKEN
        connection.encrypted_token = encrypted_token
        connection.github_user_id = str(github_user["id"])
        connection.github_login = str(github_user["login"])

    record_audit_event(
        db,
        tenant_id=tenant_id,
        actor_user_id=current_user.id,
        action="github.token_connected",
        resource_type="github_connection",
        resource_id=connection.id,
        event_metadata={"github_login": str(github_user["login"])},
    )
    try:
        db.commit()
    except IntegrityError as error:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="GitHub connection could not be saved",
        ) from error
    return GitHubIntegrationResponse(
        connected=True,
        github_login=str(github_user["login"]),
    )


@router.post(
    "/api/v1/tenants/{tenant_id}/integrations/github/repositories/{owner}/{repository}/sync",
    response_model=RepositoryResponse,
)
def synchronize_github_repository(
    tenant_id: UUID,
    owner: str,
    repository: str,
    current_user: Annotated[User, Depends(get_current_user)],
    _: Annotated[Membership, Depends(require_tenant_roles(*ADMIN_ROLES))],
    db: Annotated[Session, Depends(get_db)],
    transport: Annotated[httpx.BaseTransport | None, Depends(get_github_transport)],
) -> RepositoryResponse:
    connection_exists = db.scalar(
        select(GitHubConnection.id).where(GitHubConnection.tenant_id == tenant_id)
    )
    if connection_exists is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="GitHub integration is not connected",
        )

    try:
        provider = PersonalAccessTokenProvider(db, tenant_id=tenant_id)
        with GitHubAPIClient(provider, transport=transport) as client:
            metadata = parse_repository_metadata(client.get_repository(owner, repository))
        visibility = metadata.normalized_visibility()
    except GitHubAPIError as error:
        _raise_github_api_error(error)
    except GitHubCredentialError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GitHub integration credentials are unavailable",
        ) from error
    except ValueError as error:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="GitHub returned invalid repository metadata",
        ) from error

    external_id = str(metadata.id)
    existing = db.scalar(
        select(Repository).where(
            Repository.tenant_id == tenant_id,
            Repository.provider == RepositoryProvider.GITHUB,
            Repository.external_repository_id == external_id,
        )
    )
    if existing is None:
        existing = Repository(
            tenant_id=tenant_id,
            provider=RepositoryProvider.GITHUB,
            external_repository_id=external_id,
            full_name=metadata.full_name,
            clone_url=metadata.clone_url,
            default_branch=metadata.default_branch,
            visibility=visibility,
            status=RepositoryStatus.ACTIVE,
        )
        db.add(existing)
        action = "github.repository_registered"
    else:
        existing.full_name = metadata.full_name
        existing.clone_url = metadata.clone_url
        existing.default_branch = metadata.default_branch
        existing.visibility = visibility
        existing.status = RepositoryStatus.ACTIVE
        action = "github.repository_synchronized"

    record_audit_event(
        db,
        tenant_id=tenant_id,
        actor_user_id=current_user.id,
        action=action,
        resource_type="repository",
        resource_id=existing.id,
        event_metadata={"provider": "github", "full_name": metadata.full_name},
    )
    try:
        db.commit()
    except IntegrityError as error:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="GitHub repository association conflicts with an existing repository",
        ) from error
    db.refresh(existing)
    return RepositoryResponse.model_validate(existing)


@router.post("/api/v1/webhooks/github", response_model=GitHubWebhookResponse, status_code=202)
async def receive_github_webhook(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    signature: Annotated[str | None, Header(alias="X-Hub-Signature-256")] = None,
    event_type: Annotated[str | None, Header(alias="X-GitHub-Event")] = None,
    delivery_id: Annotated[str | None, Header(alias="X-GitHub-Delivery")] = None,
) -> GitHubWebhookResponse:
    settings = config.get_settings()
    secret = settings.github_webhook_secret
    if secret is None or not secret.get_secret_value():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GitHub webhook verification is not configured",
        )
    if signature is None or not _SIGNATURE_PATTERN.fullmatch(signature):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid webhook signature")

    content_length = request.headers.get("content-length")
    if (
        content_length is not None
        and content_length.isdigit()
        and int(content_length) > _MAX_WEBHOOK_BODY_BYTES
    ):
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="Webhook payload too large")
    raw_body = await _read_webhook_body(request)

    expected_signature = "sha256=" + hmac.new(
        secret.get_secret_value().encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected_signature, signature.lower()):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid webhook signature")
    if event_type not in _SUPPORTED_EVENTS:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Unsupported GitHub event")
    if delivery_id is None or not delivery_id.strip() or len(delivery_id) > 128:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid GitHub delivery ID")

    try:
        target = parse_scan_target(event_type, raw_body)
    except UnsupportedGitHubEvent as error:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Unsupported GitHub event") from error
    except InvalidWebhookPayload as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid GitHub webhook payload") from error

    result = await run_in_threadpool(
        receive_webhook,
        db,
        delivery_id=delivery_id.strip(),
        event_type=event_type,
        target=target,
    )
    try:
        await run_in_threadpool(
            _dispatch_pending_jobs,
            db,
            result=result,
            enqueuer=enqueue_scan_job,
        )
    except (RedisError, OSError) as error:
        logger.warning(
            "github_scan_job_enqueue_failed",
            delivery_id=result.delivery_id,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Scan job queue is temporarily unavailable",
            headers={"Retry-After": "5"},
        ) from error

    return GitHubWebhookResponse(
        delivery_id=result.delivery_id,
        accepted=result.accepted,
        duplicate=result.duplicate,
        scan_job_id=str(result.scan_job_id) if result.scan_job_id else None,
        scan_job_ids=[str(job_id) for job_id in result.scan_job_ids],
    )
