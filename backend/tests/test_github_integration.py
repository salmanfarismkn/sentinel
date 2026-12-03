import hashlib
import hmac
import json
import uuid

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.models import (
    GitHubConnection,
    GitHubWebhookDelivery,
    Membership,
    Repository,
    RepositoryProvider,
    RepositoryStatus,
    RepositoryVisibility,
    Role,
    ScanJob,
    ScanJobState,
    Tenant,
    User,
)
from app.integrations.github.dependencies import get_github_transport
from app.services.auth import hash_password, issue_access_token

WEBHOOK_SECRET = "test-webhook-secret-that-is-at-least-32-characters"
GITHUB_TOKEN = "ghp_example_token_that_must_never_be_returned"
COMMIT_A = "a" * 40
COMMIT_B = "b" * 40


def create_tenant_repository(
    database_engine,
    *,
    external_repository_id: str = "98765",
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID, dict[str, str]]:
    with Session(database_engine) as db:
        user = User(email=f"owner-{uuid.uuid4()}@example.com", password_hash=hash_password("test-password"))
        tenant = Tenant(name="GitHub integration")
        db.add_all([user, tenant])
        db.flush()
        db.add(Membership(tenant_id=tenant.id, user_id=user.id, role=Role.OWNER))
        repository = Repository(
            tenant_id=tenant.id,
            provider=RepositoryProvider.GITHUB,
            external_repository_id=external_repository_id,
            full_name="acme/service",
            clone_url="https://github.com/acme/service.git",
            default_branch="main",
            visibility=RepositoryVisibility.PRIVATE,
            status=RepositoryStatus.ACTIVE,
        )
        db.add(repository)
        db.commit()
        user_id, tenant_id, repository_id = user.id, tenant.id, repository.id

    token, _ = issue_access_token(user_id)
    return user_id, tenant_id, repository_id, {"Authorization": f"Bearer {token}"}


def push_payload(commit_sha: str = COMMIT_A) -> dict:
    return {
        "ref": "refs/heads/main",
        "after": commit_sha,
        "deleted": False,
        "repository": {"id": 98765},
    }


def post_webhook(
    client: TestClient,
    *,
    delivery_id: str,
    payload: dict,
    event_type: str = "push",
    signature_secret: str = WEBHOOK_SECRET,
) -> httpx.Response:
    body = json.dumps(payload, separators=(",", ":")).encode()
    signature = hmac.new(signature_secret.encode(), body, hashlib.sha256).hexdigest()
    return client.post(
        "/api/v1/webhooks/github",
        content=body,
        headers={
            "Content-Type": "application/json",
            "X-Hub-Signature-256": f"sha256={signature}",
            "X-GitHub-Event": event_type,
            "X-GitHub-Delivery": delivery_id,
        },
    )


def test_valid_push_delivery_is_deduplicated_and_new_commit_queues_new_job(
    client: TestClient,
    database_engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    create_tenant_repository(database_engine)
    queued: list[uuid.UUID] = []
    from app.integrations.github import routes

    monkeypatch.setattr(routes, "enqueue_scan_job", queued.append)

    first = post_webhook(client, delivery_id="delivery-push-a", payload=push_payload())
    assert first.status_code == 202, first.text
    first_result = first.json()
    assert first_result["accepted"] is True
    assert first_result["duplicate"] is False
    assert first_result["scan_job_id"]
    assert len(queued) == 1

    replay = post_webhook(client, delivery_id="delivery-push-a", payload=push_payload())
    assert replay.status_code == 202, replay.text
    assert replay.json()["duplicate"] is True
    assert replay.json()["scan_job_id"] == first_result["scan_job_id"]
    assert len(queued) == 1

    with Session(database_engine) as db:
        assert db.scalar(select(func.count()).select_from(ScanJob)) == 1
        delivery = db.get(GitHubWebhookDelivery, "delivery-push-a")
        assert delivery is not None
        assert delivery.scan_job_id == uuid.UUID(first_result["scan_job_id"])
        job = db.get(ScanJob, delivery.scan_job_id)
        assert job is not None
        assert job.commit_sha == COMMIT_A
        assert job.branch == "main"
        assert job.scan_profile == "default"
        assert job.state == ScanJobState.ENQUEUED

    different_commit = post_webhook(
        client,
        delivery_id="delivery-push-b",
        payload=push_payload(COMMIT_B),
    )
    assert different_commit.status_code == 202, different_commit.text
    assert different_commit.json()["scan_job_id"] != first_result["scan_job_id"]
    assert len(queued) == 2
    with Session(database_engine) as db:
        assert db.scalar(select(func.count()).select_from(ScanJob)) == 2


def test_invalid_signature_is_rejected_without_recording_delivery(
    client: TestClient,
    database_engine,
) -> None:
    create_tenant_repository(database_engine)
    response = post_webhook(
        client,
        delivery_id="delivery-invalid-signature",
        payload=push_payload(),
        signature_secret="incorrect webhook secret",
    )
    assert response.status_code == 401
    with Session(database_engine) as db:
        assert db.scalar(select(func.count()).select_from(GitHubWebhookDelivery)) == 0
        assert db.scalar(select(func.count()).select_from(ScanJob)) == 0


@pytest.mark.parametrize(
    ("event_type", "payload"),
    [
        ("issues", {"action": "opened"}),
        ("push", {"ref": "refs/heads/main", "repository": {"id": 98765}}),
    ],
)
def test_unsupported_or_malformed_webhooks_are_rejected(
    client: TestClient,
    event_type: str,
    payload: dict,
) -> None:
    response = post_webhook(
        client,
        delivery_id=f"delivery-invalid-{event_type}",
        payload=payload,
        event_type=event_type,
    )
    assert response.status_code in {400, 422}


def test_pull_request_webhook_extracts_head_commit_and_branch(
    client: TestClient,
    database_engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    create_tenant_repository(database_engine)
    queued: list[uuid.UUID] = []
    from app.integrations.github import routes

    monkeypatch.setattr(routes, "enqueue_scan_job", queued.append)
    payload = {
        "action": "synchronize",
        "number": 42,
        "repository": {"id": 98765},
        "pull_request": {
            "number": 42,
            "head": {"sha": COMMIT_A, "ref": "feature/security"},
        },
    }
    response = post_webhook(
        client,
        delivery_id="delivery-pull-request",
        payload=payload,
        event_type="pull_request",
    )
    assert response.status_code == 202, response.text
    with Session(database_engine) as db:
        job = db.get(ScanJob, uuid.UUID(response.json()["scan_job_id"]))
        assert job is not None
        assert job.commit_sha == COMMIT_A
        assert job.branch == "feature/security"
        assert job.pull_request_number == 42
        assert job.source_event == "pull_request"
    assert len(queued) == 1


def test_delivery_idempotency_also_deduplicates_distinct_deliveries_for_same_commit(
    client: TestClient,
    database_engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    create_tenant_repository(database_engine)
    queued: list[uuid.UUID] = []
    from app.integrations.github import routes

    monkeypatch.setattr(routes, "enqueue_scan_job", queued.append)
    first = post_webhook(client, delivery_id="delivery-same-commit-a", payload=push_payload())
    second = post_webhook(client, delivery_id="delivery-same-commit-b", payload=push_payload())
    assert first.status_code == 202
    assert second.status_code == 202
    assert second.json()["duplicate"] is False
    assert second.json()["scan_job_id"] == first.json()["scan_job_id"]
    assert len(queued) == 1
    with Session(database_engine) as db:
        assert db.scalar(select(func.count()).select_from(ScanJob)) == 1
        assert db.scalar(select(func.count()).select_from(GitHubWebhookDelivery)) == 2


def test_queue_failure_keeps_durable_job_pending_for_webhook_retry(
    client: TestClient,
    database_engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from redis.exceptions import ConnectionError as RedisConnectionError

    create_tenant_repository(database_engine)
    queued: list[uuid.UUID] = []
    attempts = 0

    def enqueue(scan_job_id: uuid.UUID) -> None:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise RedisConnectionError("redis unavailable")
        queued.append(scan_job_id)

    from app.integrations.github import routes

    monkeypatch.setattr(routes, "enqueue_scan_job", enqueue)
    first = post_webhook(client, delivery_id="delivery-retry", payload=push_payload())
    assert first.status_code == 503
    with Session(database_engine) as db:
        job = db.scalar(select(ScanJob))
        assert job is not None
        assert job.state == ScanJobState.PENDING

    retry = post_webhook(client, delivery_id="delivery-retry", payload=push_payload())
    assert retry.status_code == 202
    assert retry.json()["duplicate"] is True
    assert attempts == 2
    assert queued == [uuid.UUID(retry.json()["scan_job_id"])]
    with Session(database_engine) as db:
        job = db.scalar(select(ScanJob))
        assert job is not None
        assert job.state == ScanJobState.ENQUEUED


def test_deleted_branch_and_non_triggering_pull_request_are_recorded_without_jobs(
    client: TestClient,
    database_engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    create_tenant_repository(database_engine)
    queued: list[uuid.UUID] = []
    from app.integrations.github import routes

    monkeypatch.setattr(routes, "enqueue_scan_job", queued.append)
    deleted = post_webhook(
        client,
        delivery_id="delivery-branch-deleted",
        payload={
            "ref": "refs/heads/old-branch",
            "after": "0" * 40,
            "deleted": True,
            "repository": {"id": 98765},
        },
    )
    assert deleted.status_code == 202
    assert deleted.json()["accepted"] is False

    closed = post_webhook(
        client,
        delivery_id="delivery-pr-closed",
        event_type="pull_request",
        payload={
            "action": "closed",
            "repository": {"id": 98765},
            "pull_request": {
                "number": 7,
                "head": {"sha": COMMIT_A, "ref": "feature/closed"},
            },
        },
    )
    assert closed.status_code == 202
    assert closed.json()["accepted"] is False
    assert queued == []
    with Session(database_engine) as db:
        assert db.scalar(select(func.count()).select_from(ScanJob)) == 0
        assert db.scalar(select(func.count()).select_from(GitHubWebhookDelivery)) == 2


def test_webhook_fans_out_to_each_tenant_associated_with_github_repository(
    client: TestClient,
    database_engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, first_tenant_id, _, _ = create_tenant_repository(database_engine)
    with Session(database_engine) as db:
        second_tenant = Tenant(name="Second tenant")
        db.add(second_tenant)
        db.flush()
        db.add(
            Repository(
                tenant_id=second_tenant.id,
                provider=RepositoryProvider.GITHUB,
                external_repository_id="98765",
                full_name="acme/service",
                clone_url="https://github.com/acme/service.git",
                default_branch="main",
                visibility=RepositoryVisibility.PRIVATE,
                status=RepositoryStatus.ACTIVE,
            )
        )
        db.commit()
        second_tenant_id = second_tenant.id

    queued: list[uuid.UUID] = []
    from app.integrations.github import routes

    monkeypatch.setattr(routes, "enqueue_scan_job", queued.append)
    first = post_webhook(client, delivery_id="delivery-multi-tenant", payload=push_payload())
    assert first.status_code == 202, first.text
    result = first.json()
    assert result["accepted"] is True
    assert len(result["scan_job_ids"]) == 2
    assert result["scan_job_id"] == result["scan_job_ids"][0]
    assert len(queued) == 2

    replay = post_webhook(client, delivery_id="delivery-multi-tenant", payload=push_payload())
    assert replay.status_code == 202
    assert replay.json()["scan_job_ids"] == result["scan_job_ids"]
    assert len(queued) == 2

    with Session(database_engine) as db:
        jobs = list(db.scalars(select(ScanJob).order_by(ScanJob.tenant_id)))
        assert len(jobs) == 2
        assert {job.tenant_id for job in jobs} == {first_tenant_id, second_tenant_id}


def test_scan_job_database_constraint_rejects_duplicate_repository_commit_profile(
    client: TestClient,
    database_engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, tenant_id, repository_id, _ = create_tenant_repository(database_engine)
    from app.integrations.github import routes

    monkeypatch.setattr(routes, "enqueue_scan_job", lambda _job_id: None)
    response = post_webhook(client, delivery_id="delivery-db-constraint", payload=push_payload())
    assert response.status_code == 202
    with Session(database_engine) as db:
        db.add(
            ScanJob(
                tenant_id=tenant_id,
                repository_id=repository_id,
                commit_sha=COMMIT_A,
                branch="duplicate-branch",
                scan_profile="default",
                source_event="push",
            )
        )
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()


def test_github_token_is_encrypted_and_repository_metadata_is_synchronized(
    client: TestClient,
    database_engine,
) -> None:
    _, tenant_id, _, headers = create_tenant_repository(database_engine)
    github_requests: list[tuple[str, str | None]] = []
    repo_responses = [
        {
            "id": 98765,
            "full_name": "acme/service",
            "clone_url": "https://github.com/acme/service.git",
            "default_branch": "main",
            "visibility": "private",
            "private": True,
        },
        {
            "id": 98765,
            "full_name": "acme/service",
            "clone_url": "https://github.com/acme/service.git",
            "default_branch": "trunk",
            "visibility": "internal",
            "private": True,
        },
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        github_requests.append((request.url.path, request.headers.get("Authorization")))
        if request.url.path == "/user":
            return httpx.Response(200, json={"id": 101, "login": "sentinel-bot"})
        return httpx.Response(200, json=repo_responses.pop(0))

    from app.integrations.github.dependencies import get_github_transport

    client.app.dependency_overrides[get_github_transport] = lambda: httpx.MockTransport(handler)
    connected = client.post(
        f"/api/v1/tenants/{tenant_id}/integrations/github/token",
        headers=headers,
        json={"token": GITHUB_TOKEN},
    )
    assert connected.status_code == 200, connected.text
    assert connected.json() == {"connected": True, "github_login": "sentinel-bot"}
    assert GITHUB_TOKEN not in connected.text

    with Session(database_engine) as db:
        connection = db.scalar(
            select(GitHubConnection).where(GitHubConnection.tenant_id == tenant_id)
        )
        assert connection is not None
        assert GITHUB_TOKEN not in connection.encrypted_token
        assert connection.github_login == "sentinel-bot"

    sync_url = f"/api/v1/tenants/{tenant_id}/integrations/github/repositories/acme/service/sync"
    first = client.post(sync_url, headers=headers)
    second = client.post(sync_url, headers=headers)
    assert first.status_code == 200, first.text
    assert second.status_code == 200, second.text
    assert first.json()["id"] == second.json()["id"]
    assert first.json()["default_branch"] == "main"
    assert second.json()["default_branch"] == "trunk"
    assert second.json()["visibility"] == "internal"
    assert github_requests == [
        ("/user", f"Bearer {GITHUB_TOKEN}"),
        ("/repos/acme/service", f"Bearer {GITHUB_TOKEN}"),
        ("/repos/acme/service", f"Bearer {GITHUB_TOKEN}"),
    ]
    with Session(database_engine) as db:
        assert db.scalar(
            select(func.count()).select_from(Repository).where(
                Repository.tenant_id == tenant_id,
                Repository.provider == RepositoryProvider.GITHUB,
                Repository.external_repository_id == "98765",
            )
        ) == 1


def test_revoked_github_token_and_api_rate_limit_are_reported_safely(
    client: TestClient,
    database_engine,
) -> None:
    _, tenant_id, _, headers = create_tenant_repository(database_engine)

    def unauthorized(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"message": "Bad credentials"})

    client.app.dependency_overrides[get_github_transport] = lambda: httpx.MockTransport(unauthorized)
    revoked = client.post(
        f"/api/v1/tenants/{tenant_id}/integrations/github/token",
        headers=headers,
        json={"token": GITHUB_TOKEN},
    )
    assert revoked.status_code == 401
    assert GITHUB_TOKEN not in revoked.text
    with Session(database_engine) as db:
        assert db.scalar(select(func.count()).select_from(GitHubConnection)) == 0

    def github_response(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/user":
            return httpx.Response(200, json={"id": 101, "login": "sentinel-bot"})
        return httpx.Response(
            403,
            headers={"X-RateLimit-Remaining": "0", "Retry-After": "17"},
            json={"message": "API rate limit exceeded"},
        )

    client.app.dependency_overrides[get_github_transport] = lambda: httpx.MockTransport(github_response)
    connected = client.post(
        f"/api/v1/tenants/{tenant_id}/integrations/github/token",
        headers=headers,
        json={"token": GITHUB_TOKEN},
    )
    assert connected.status_code == 200
    limited = client.post(
        f"/api/v1/tenants/{tenant_id}/integrations/github/repositories/acme/service/sync",
        headers=headers,
    )
    assert limited.status_code == 429
    assert limited.headers["retry-after"] == "17"
    assert GITHUB_TOKEN not in limited.text
