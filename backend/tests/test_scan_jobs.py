from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from threading import Barrier
import uuid
import os

import pytest
from dramatiq.threading import Interrupt
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.db.models import (
    Membership,
    Repository,
    RepositoryProvider,
    RepositoryStatus,
    RepositoryVisibility,
    Role,
    ScanJob,
    ScanJobOutbox,
    ScanJobStage,
    ScanJobStageState,
    ScanJobState,
    Tenant,
    User,
)
from app.services.auth import hash_password, issue_access_token
from app.services.scan_execution import process_scan_job
from app.services.scan_jobs import (
    dispatch_due_outbox,
    get_or_create_scan_job,
    recover_abandoned_jobs,
    utc_now,
)
from app.services.scan_workspaces import create_scan_workspace

COMMIT = "e" * 40


def create_repository(database_engine, *, role: Role = Role.OWNER):
    with Session(database_engine) as db:
        user = User(email=f"scan-{uuid.uuid4()}@example.com", password_hash=hash_password("test-password"))
        tenant = Tenant(name="Scan jobs")
        db.add_all([user, tenant])
        db.flush()
        db.add(Membership(tenant_id=tenant.id, user_id=user.id, role=role))
        repository = Repository(
            tenant_id=tenant.id,
            provider=RepositoryProvider.GITHUB,
            external_repository_id=str(uuid.uuid4()),
            full_name="acme/scan",
            clone_url="https://github.com/acme/scan.git",
            default_branch="main",
            visibility=RepositoryVisibility.PRIVATE,
            status=RepositoryStatus.ACTIVE,
        )
        db.add(repository)
        db.commit()
        values = user.id, tenant.id, repository.id
    token, _ = issue_access_token(values[0])
    return (*values, {"Authorization": f"Bearer {token}"})


def post_job(client, tenant_id, repository_id, headers, *, sha: str = COMMIT):
    return client.post(
        f"/api/v1/tenants/{tenant_id}/repositories/{repository_id}/scan-jobs",
        headers=headers,
        json={"commit_sha": sha, "branch": "main"},
    )


def session_factory(database_engine):
    return sessionmaker(bind=database_engine, autoflush=False, expire_on_commit=False)


def test_job_creation_execution_stages_and_duplicate_delivery_are_idempotent(
    client,
    database_engine,
) -> None:
    _, tenant_id, repository_id, headers = create_repository(database_engine)
    created = post_job(client, tenant_id, repository_id, headers)
    assert created.status_code == 201, created.text
    job_id = uuid.UUID(created.json()["id"])
    assert created.json()["state"] == "queued"

    duplicate = post_job(client, tenant_id, repository_id, headers)
    assert duplicate.status_code == 200
    assert duplicate.json()["id"] == str(job_id)

    with Session(database_engine) as db:
        assert db.scalar(select(func.count()).select_from(ScanJob)) == 1
        assert db.scalar(select(func.count()).select_from(ScanJobOutbox)) == 1

    workspace_paths: list[Path] = []
    executions = 0

    def successful_executor(_job, context) -> None:
        nonlocal executions
        executions += 1
        workspace_paths.append(context.workspace)
        if os.name != "nt":
            assert context.workspace.stat().st_mode & 0o777 == 0o700
        context.run_stage("checkout", lambda path: (path / "marker").write_text("temporary"))
        context.run_stage("sbom", lambda _path: None)

    factory = session_factory(database_engine)
    process_scan_job(job_id, session_factory=factory, executor=successful_executor)
    process_scan_job(job_id, session_factory=factory, executor=successful_executor)

    status_response = client.get(
        f"/api/v1/tenants/{tenant_id}/scan-jobs/{job_id}",
        headers=headers,
    )
    assert status_response.status_code == 200
    assert status_response.json()["state"] == "completed"
    assert status_response.json()["attempt_count"] == 1
    assert [stage["state"] for stage in status_response.json()["stages"]] == [
        "completed",
        "completed",
    ]
    assert executions == 1
    assert workspace_paths and all(not path.exists() for path in workspace_paths)


def test_failed_job_records_safe_error_and_can_be_retried_with_authorization(
    client,
    database_engine,
) -> None:
    settings = get_settings()
    settings.scan_job_max_attempts = 1
    _, tenant_id, repository_id, headers = create_repository(database_engine)
    created = post_job(client, tenant_id, repository_id, headers)
    job_id = uuid.UUID(created.json()["id"])

    def failing_executor(_job, _context) -> None:
        raise RuntimeError("sensitive exception details")

    process_scan_job(
        job_id,
        session_factory=session_factory(database_engine),
        executor=failing_executor,
    )
    result = client.get(f"/api/v1/tenants/{tenant_id}/scan-jobs/{job_id}", headers=headers)
    assert result.json()["state"] == "failed"
    assert result.json()["last_error_code"] == "execution_failed"
    assert "sensitive exception details" not in result.text

    retried = client.post(
        f"/api/v1/tenants/{tenant_id}/scan-jobs/{job_id}/retry",
        headers=headers,
    )
    assert retried.status_code == 202
    assert retried.json()["state"] == "queued"
    assert retried.json()["attempt_count"] == 1
    assert retried.json()["max_attempts"] == 2
    with Session(database_engine) as db:
        assert db.scalar(select(func.count()).select_from(ScanJobOutbox)) == 2

    def successful_retry(_job, context) -> None:
        context.run_stage("checkout", lambda _path: None)

    process_scan_job(
        job_id,
        session_factory=session_factory(database_engine),
        executor=successful_retry,
    )
    after_retry = client.get(
        f"/api/v1/tenants/{tenant_id}/scan-jobs/{job_id}",
        headers=headers,
    )
    assert after_retry.json()["state"] == "completed"
    assert after_retry.json()["stages"][0]["attempt_number"] == 2


def test_execution_failure_retries_with_bounded_attempts_and_backoff(
    client,
    database_engine,
) -> None:
    settings = get_settings()
    settings.scan_job_max_attempts = 2
    _, tenant_id, repository_id, headers = create_repository(database_engine)
    job_id = uuid.UUID(post_job(client, tenant_id, repository_id, headers).json()["id"])
    factory = session_factory(database_engine)
    published: list[uuid.UUID] = []
    assert dispatch_due_outbox(factory, enqueue=published.append) == 1

    def failing_executor(_job, _context) -> None:
        raise OSError("scanner unavailable")

    process_scan_job(job_id, session_factory=factory, executor=failing_executor)
    with Session(database_engine) as db:
        job = db.get(ScanJob, job_id)
        assert job is not None
        assert job.state == ScanJobState.RETRYING
        assert job.attempt_count == 1
        assert job.next_attempt_at is not None
        retry_outbox = db.scalar(
            select(ScanJobOutbox)
            .where(ScanJobOutbox.scan_job_id == job_id, ScanJobOutbox.published_at.is_(None))
        )
        assert retry_outbox is not None
        retry_at = utc_now() - timedelta(seconds=1)
        retry_outbox.available_at = retry_at
        job.next_attempt_at = retry_at
        db.commit()

    assert dispatch_due_outbox(factory, enqueue=published.append) == 1
    process_scan_job(job_id, session_factory=factory, executor=lambda _job, _ctx: None)
    with Session(database_engine) as db:
        job = db.get(ScanJob, job_id)
        assert job is not None
        assert job.state == ScanJobState.COMPLETED
        assert job.attempt_count == 2
        assert db.scalar(
            select(func.count()).select_from(ScanJobOutbox).where(
                ScanJobOutbox.scan_job_id == job_id,
                ScanJobOutbox.published_at.is_not(None),
            )
        ) == 2


def test_abandoned_running_job_is_recovered_after_worker_crash(
    client,
    database_engine,
) -> None:
    _, tenant_id, repository_id, headers = create_repository(database_engine)
    job_id = uuid.UUID(post_job(client, tenant_id, repository_id, headers).json()["id"])
    now = utc_now()
    abandoned_workspace = create_scan_workspace(job_id, 1)
    (abandoned_workspace / "partial-checkout").write_text("untrusted data")
    with Session(database_engine) as db:
        db.execute(
            update(ScanJob)
            .where(ScanJob.id == job_id)
            .values(
                state=ScanJobState.RUNNING,
                attempt_count=1,
                lease_expires_at=now - timedelta(seconds=1),
            )
        )
        db.commit()

    factory = session_factory(database_engine)
    assert recover_abandoned_jobs(factory, now=now) == 1
    assert not abandoned_workspace.exists()
    with Session(database_engine) as db:
        job = db.get(ScanJob, job_id)
        assert job is not None
        assert job.state == ScanJobState.RETRYING
        assert job.last_error_code == "worker_lost"
        message = db.scalar(
            select(ScanJobOutbox)
            .where(ScanJobOutbox.scan_job_id == job_id)
            .order_by(ScanJobOutbox.created_at.desc())
        )
        assert message is not None

    delivered: list[uuid.UUID] = []
    assert dispatch_due_outbox(factory, enqueue=delivered.append, now=now) == 1
    assert dispatch_due_outbox(
        factory,
        enqueue=delivered.append,
        now=now + timedelta(seconds=10),
    ) == 1
    assert job_id in delivered


def test_running_jobs_cannot_be_cancelled_but_queued_jobs_can(
    client,
    database_engine,
) -> None:
    _, tenant_id, repository_id, headers = create_repository(database_engine)
    job_id = uuid.UUID(post_job(client, tenant_id, repository_id, headers).json()["id"])
    cancel_url = f"/api/v1/tenants/{tenant_id}/scan-jobs/{job_id}/cancel"
    assert client.post(cancel_url, headers=headers).status_code == 200
    assert client.post(cancel_url, headers=headers).status_code == 409

    running_id = uuid.UUID(
        post_job(client, tenant_id, repository_id, headers, sha="f" * 40).json()["id"]
    )
    with Session(database_engine) as db:
        db.execute(
            update(ScanJob)
            .where(ScanJob.id == running_id)
            .values(state=ScanJobState.RUNNING)
        )
        db.commit()
    running_cancel = client.post(
        f"/api/v1/tenants/{tenant_id}/scan-jobs/{running_id}/cancel",
        headers=headers,
    )
    assert running_cancel.status_code == 409


def test_concurrent_job_creation_creates_one_job_and_one_outbox_message(
    client,
    database_engine,
) -> None:
    if database_engine.dialect.name != "postgresql":
        pytest.skip("Concurrent writer behavior is validated against PostgreSQL")
    _, tenant_id, repository_id, _ = create_repository(database_engine)
    barrier = Barrier(2)
    factory = session_factory(database_engine)

    def create_one() -> tuple[uuid.UUID, bool]:
        with factory() as db:
            repository = db.get(Repository, repository_id)
            assert repository is not None
            barrier.wait(timeout=5)
            job, created = get_or_create_scan_job(
                db,
                repository=repository,
                commit_sha=COMMIT,
                branch="main",
                scan_profile="default",
                source_event="manual",
            )
            db.commit()
            return job.id, created

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _index: create_one(), range(2)))
    assert results[0][0] == results[1][0]
    with Session(database_engine) as db:
        assert db.scalar(select(func.count()).select_from(ScanJob).where(ScanJob.tenant_id == tenant_id)) == 1
        assert db.scalar(select(func.count()).select_from(ScanJobOutbox)) == 1


def test_stage_failure_is_persisted_without_exception_text(client, database_engine) -> None:
    _, tenant_id, repository_id, headers = create_repository(database_engine)
    job_id = uuid.UUID(post_job(client, tenant_id, repository_id, headers).json()["id"])
    workspace_paths: list[Path] = []

    def failing_stage(_path: Path) -> None:
        raise RuntimeError("private token value")

    def executor(_job, context) -> None:
        workspace_paths.append(context.workspace)
        context.run_stage("gitleaks", failing_stage)

    process_scan_job(
        job_id,
        session_factory=session_factory(database_engine),
        executor=executor,
    )
    with Session(database_engine) as db:
        stage = db.scalar(select(ScanJobStage).where(ScanJobStage.scan_job_id == job_id))
        assert stage is not None
        assert stage.state == ScanJobStageState.FAILED
        assert stage.error_code == "stage_failed"
        assert "private token value" not in str(stage.error_code)
    assert workspace_paths and all(not path.exists() for path in workspace_paths)


def test_execution_timeout_is_persisted_and_retried(client, database_engine) -> None:
    _, tenant_id, repository_id, headers = create_repository(database_engine)
    job_id = uuid.UUID(post_job(client, tenant_id, repository_id, headers).json()["id"])

    def timed_out_executor(_job, _context) -> None:
        raise Interrupt()

    process_scan_job(
        job_id,
        session_factory=session_factory(database_engine),
        executor=timed_out_executor,
    )
    with Session(database_engine) as db:
        job = db.get(ScanJob, job_id)
        assert job is not None
        assert job.state == ScanJobState.RETRYING
        assert job.last_error_code == "execution_timeout"


def test_job_routes_enforce_tenant_ownership_and_write_permissions(
    client,
    database_engine,
) -> None:
    _, tenant_a, repository_a, headers_a = create_repository(database_engine)
    _, tenant_b, repository_b, headers_b = create_repository(database_engine)
    job_b = post_job(client, tenant_b, repository_b, headers_b)
    assert job_b.status_code == 201

    cross_tenant_create = post_job(client, tenant_a, repository_b, headers_a)
    assert cross_tenant_create.status_code == 404
    cross_tenant_status = client.get(
        f"/api/v1/tenants/{tenant_a}/scan-jobs/{job_b.json()['id']}",
        headers=headers_a,
    )
    assert cross_tenant_status.status_code == 404

    _, viewer_tenant, viewer_repository, viewer_headers = create_repository(
        database_engine,
        role=Role.VIEWER,
    )
    denied = post_job(client, viewer_tenant, viewer_repository, viewer_headers)
    assert denied.status_code == 403


def test_worker_health_endpoint_reports_live_worker_heartbeat(
    client,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.api.routes import health

    monkeypatch.setattr(health, "worker_heartbeat_count", lambda: 0)
    unavailable = client.get("/health/worker")
    assert unavailable.status_code == 503
    assert unavailable.json()["dependencies"]["worker"] == "unavailable"

    monkeypatch.setattr(health, "worker_heartbeat_count", lambda: 1)
    available = client.get("/health/worker")
    assert available.status_code == 200
    assert available.json()["dependencies"]["worker"] == "ok"
