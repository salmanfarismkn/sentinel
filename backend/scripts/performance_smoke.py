from __future__ import annotations

import argparse
import asyncio
import ctypes
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from uuid import UUID, uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["SENTINEL_JWT_SECRET_KEY"] = "sentinel-performance-only-test-signing-key-00000000"
os.environ["SENTINEL_JWT_ISSUER"] = "sentinel-performance-smoke"


def _positive_int(value: str) -> int:
    parsed = int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError("value must be positive")
    return parsed


def _percentile(values: list[float], percentile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int((len(ordered) - 1) * percentile)))
    return round(ordered[index], 3)


def _timings(values: list[float]) -> dict[str, float | None]:
    return {
        "p50_ms": _percentile(values, 0.50),
        "p95_ms": _percentile(values, 0.95),
        "max_ms": round(max(values), 3) if values else None,
    }


def _process_memory() -> dict[str, int | None]:
    if platform.system() == "Windows":
        from ctypes import wintypes

        class ProcessMemoryCounters(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
                ("PrivateUsage", ctypes.c_size_t),
            ]

        counters = ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(counters)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        psapi.GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(ProcessMemoryCounters),
            wintypes.DWORD,
        ]
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
        if not psapi.GetProcessMemoryInfo(
            kernel32.GetCurrentProcess(),
            ctypes.byref(counters),
            counters.cb,
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        return {
            "current_working_set_bytes": counters.WorkingSetSize,
            "peak_working_set_bytes": counters.PeakWorkingSetSize,
        }

    import resource

    peak_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if platform.system() != "Darwin":
        peak_rss *= 1024
    return {"current_working_set_bytes": None, "peak_working_set_bytes": peak_rss}


def _make_package_lock(component_count: int) -> bytes:
    package_names = [
        f"sentinel-perf-package-{index:06d}" for index in range(component_count)
    ]
    document = {
        "name": "sentinel-performance-fixture",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "requires": True,
        "packages": {
            "": {
                "name": "sentinel-performance-fixture",
                "version": "1.0.0",
                "dependencies": {name: "1.0.0" for name in package_names},
            },
            **{
                f"node_modules/{name}": {
                    "version": "1.0.0",
                    "license": "MIT",
                }
                for name in package_names
            },
        },
    }
    return json.dumps(document, separators=(",", ":")).encode("utf-8")


def _local_endpoints(database_url: str, redis_url: str) -> None:
    from sqlalchemy.engine import make_url

    database = make_url(database_url)
    if (
        database.drivername != "postgresql+psycopg"
        or database.host not in {"127.0.0.1", "localhost", "::1"}
        or database.database != "sentinel_perf"
    ):
        raise ValueError(
            "Database URL must use local PostgreSQL, psycopg, and database sentinel_perf"
        )
    redis = urlparse(redis_url)
    if redis.scheme != "redis" or redis.hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("Redis URL must use a local Redis instance")


def _run_syft_fixture(
    *,
    image: str,
    input_directory: Path,
    output_path: Path,
    timeout_seconds: int,
    max_output_bytes: int,
) -> tuple[bytes, float]:
    source = str(input_directory.resolve()).replace("\\", "/")
    command = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "--read-only",
        "--cpus=1",
        "--memory=768m",
        "--pids-limit=64",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
        "--mount",
        f"type=bind,source={source},target=/scan,readonly",
        "--entrypoint",
        "syft",
        image,
        "dir:/scan",
        "--output",
        "cyclonedx-json",
    ]
    started = time.perf_counter()
    try:
        with output_path.open("wb") as output:
            completed = subprocess.run(
                command,
                stdout=output,
                stderr=subprocess.PIPE,
                timeout=timeout_seconds,
                check=False,
            )
    except subprocess.TimeoutExpired as error:
        raise RuntimeError(f"Containerized Syft exceeded {timeout_seconds}s") from error
    elapsed_ms = (time.perf_counter() - started) * 1000
    if completed.returncode != 0:
        safe_stderr = (completed.stderr or b"")[:2000].decode("utf-8", errors="replace")
        raise RuntimeError(f"Containerized Syft exited {completed.returncode}: {safe_stderr}")
    if output_path.stat().st_size > max_output_bytes:
        raise RuntimeError(f"Containerized Syft output exceeded {max_output_bytes} bytes")
    raw_sbom = output_path.read_bytes()
    if not raw_sbom:
        raise RuntimeError("Containerized Syft returned an empty SBOM")
    return raw_sbom, elapsed_ms


def _build_grype_fixture(components: list[Any], vulnerability_count: int) -> bytes:
    candidates = [item for item in components if item.purl and item.version]
    if not candidates and vulnerability_count:
        raise RuntimeError("Syft returned no versioned PURL components for matching")
    matches = []
    for index in range(vulnerability_count):
        component = candidates[index % len(candidates)]
        matches.append(
            {
                "artifact": {
                    "name": component.name,
                    "version": component.version,
                    "purl": component.purl,
                },
                "vulnerability": {
                    "id": f"CVE-2026-{index + 1:06d}",
                    "dataSource": "https://fixture.invalid/advisories",
                    "severity": "High",
                    "affectedRange": "< 2.0.0",
                    "fix": {"versions": ["2.0.0"]},
                    "cvss": [
                        {
                            "version": "3.1",
                            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            "metrics": {"baseScore": 7.5},
                        }
                    ],
                    "urls": ["https://fixture.invalid/advisory"],
                },
            }
        )
    return json.dumps(
        {"descriptor": {"name": "grype", "version": "benchmark-fixture"}, "matches": matches},
        separators=(",", ":"),
    ).encode("utf-8")


def _benchmark_analysis(
    *,
    raw_sbom: bytes,
    component_count: int,
    vulnerability_count: int,
    policy_concurrency: int,
) -> tuple[dict[str, Any], list[Any]]:
    from app.db.models import ScanSBOMComponent
    from app.risk.engine import RiskAssessmentInput, score_vulnerability_risk
    from app.schemas.policy import PolicyDefinition
    from app.services.policy_engine import PolicyFact, evaluate_policy
    from app.services.sbom_validation import normalize_sbom
    from app.services.vulnerability_normalization import normalize_grype_output

    parse_started = time.perf_counter()
    normalized_sbom = normalize_sbom(
        raw_sbom,
        max_components=max(1000, component_count * 3),
        max_dependencies=max(1000, component_count * 10),
    )
    sbom_parse_ms = (time.perf_counter() - parse_started) * 1000
    fixture_component_count = sum(
        1
        for component in normalized_sbom.components
        if component.purl and "sentinel-perf-package-" in component.purl
    )
    if fixture_component_count != component_count:
        raise RuntimeError(
            f"Expected {component_count} synthetic packages in SBOM; found {fixture_component_count}"
        )

    tracemalloc.start()
    normalize_sbom(
        raw_sbom,
        max_components=max(1000, component_count * 3),
        max_dependencies=max(1000, component_count * 10),
    )
    _, peak_traced_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    sbom_id = uuid4()
    component_rows = [
        ScanSBOMComponent(
            id=uuid4(),
            scan_sbom_id=sbom_id,
            component_key=item.component_key,
            bom_ref=item.bom_ref,
            name=item.name,
            version=item.version,
            type=item.type,
            purl=item.purl,
            osv_query_key=None,
            scope=item.scope,
            supplier=item.supplier,
            licenses=item.licenses,
            hashes=item.hashes,
        )
        for item in normalized_sbom.components
        if item.purl
    ]
    grype_fixture_started = time.perf_counter()
    raw_grype = _build_grype_fixture(component_rows, vulnerability_count)
    grype_fixture_ms = (time.perf_counter() - grype_fixture_started) * 1000

    matching_started = time.perf_counter()
    report = normalize_grype_output(raw_grype, component_rows)
    matching_ms = (time.perf_counter() - matching_started) * 1000
    if len(report.findings) != vulnerability_count:
        raise RuntimeError(
            f"Expected {vulnerability_count} normalized fixture findings; found {len(report.findings)}"
        )

    assessed_at = datetime.now(timezone.utc)
    risk_started = time.perf_counter()
    assessments = [
        score_vulnerability_risk(
            RiskAssessmentInput(
                cvss_score=finding.cvss_score,
                vulnerability_id=finding.vulnerability_id,
                component_purl=finding.component_purl,
                original_cvss_severity=finding.severity,
                epss_probability=0.2,
                epss_checked_at=assessed_at,
                kev_listed=None,
                fix_available=bool(finding.fixed_versions),
                dependency_scope="runtime",
                is_direct=True,
                application_exposure="internal",
                assessed_at=assessed_at,
            )
        )
        for finding in report.findings
    ]
    risk_ms = (time.perf_counter() - risk_started) * 1000

    definition = PolicyDefinition.model_validate(
        {
            "name": "performance-fixture",
            "rules": [
                {
                    "id": "benchmark-risk",
                    "condition": {
                        "field": "risk_score",
                        "operator": "greater_than_or_equal",
                        "value": 0,
                    },
                    "action": "WARN",
                    "on_missing": "WARN",
                }
            ],
        }
    )
    facts = [
        PolicyFact(
            source="vulnerability",
            finding_id=UUID(int=index + 1),
            fields={"risk_score": assessment.score},
        )
        for index, assessment in enumerate(assessments)
    ]
    def evaluate_once() -> tuple[dict[str, Any], float]:
        started = time.perf_counter()
        result = evaluate_policy(
            definition,
            facts,
            evaluated_at=assessed_at,
        )
        return result, (time.perf_counter() - started) * 1000

    policy_started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=policy_concurrency) as pool:
        policy_results = [
            future.result()
            for future in (
                pool.submit(evaluate_once)
                for _ in range(policy_concurrency)
            )
        ]
    policy_ms = (time.perf_counter() - policy_started) * 1000
    decision = policy_results[0][0]
    if any(result != decision for result, _ in policy_results[1:]):
        raise RuntimeError("Concurrent policy evaluations were not deterministic")
    return (
        {
            "sbom_normalization_ms": round(sbom_parse_ms, 3),
            "sbom_python_traced_peak_bytes": peak_traced_bytes,
            "sbom_components_normalized": len(normalized_sbom.components),
            "fixture_packages_verified": fixture_component_count,
            "grype_fixture_generation_ms": round(grype_fixture_ms, 3),
            "grype_output_normalization_and_matching_ms": round(matching_ms, 3),
            "normalized_findings": len(report.findings),
            "risk_calculation_ms": round(risk_ms, 3),
            "risk_assessments": len(assessments),
            "policy_evaluation_ms": round(policy_ms, 3),
            "policy_evaluation_per_call_ms": _timings(
                [duration for _, duration in policy_results]
            ),
            "policy_evaluations": len(policy_results),
            "policy_evaluations_per_second": round(
                len(policy_results) / (policy_ms / 1000),
                3,
            )
            if policy_ms
            else 0,
            "policy_facts_per_evaluation": len(facts),
            "policy_decision": decision["decision"].value,
        },
        component_rows,
    )


def _create_database_fixture(engine: Any, repository_count: int) -> tuple[UUID, UUID, list[UUID]]:
    from sqlalchemy.orm import Session

    from app.db.models import (
        Membership,
        Repository,
        RepositoryProvider,
        RepositoryStatus,
        RepositoryVisibility,
        Role,
        Tenant,
        User,
    )

    tenant = Tenant(name="Performance smoke fixture")
    user = User(
        email=f"performance-{uuid4()}@example.invalid",
        password_hash="synthetic-benchmark-user",
    )
    with Session(engine) as db:
        db.add_all([tenant, user])
        db.flush()
        db.add(Membership(tenant_id=tenant.id, user_id=user.id, role=Role.OWNER))
        repositories = [
            Repository(
                tenant_id=tenant.id,
                provider=RepositoryProvider.GITHUB,
                external_repository_id=str(uuid4()),
                full_name=f"sentinel-perf/repository-{index}",
                clone_url=f"https://github.invalid/sentinel-perf/repository-{index}.git",
                default_branch="main",
                visibility=RepositoryVisibility.PRIVATE,
                status=RepositoryStatus.ACTIVE,
            )
            for index in range(repository_count)
        ]
        db.add_all(repositories)
        db.commit()
        return tenant.id, user.id, [item.id for item in repositories]


async def _submit(
    client: Any,
    *,
    tenant_id: UUID,
    repository_id: UUID,
    token: str,
    commit_sha: str,
) -> tuple[float, int, UUID | None]:
    started = time.perf_counter()
    response = await client.post(
        f"/api/v1/tenants/{tenant_id}/repositories/{repository_id}/scan-jobs",
        headers={"Authorization": f"Bearer {token}"},
        json={"commit_sha": commit_sha, "branch": "main", "scan_profile": "default"},
    )
    latency_ms = (time.perf_counter() - started) * 1000
    if response.status_code not in {200, 201}:
        return latency_ms, response.status_code, None
    return latency_ms, response.status_code, UUID(response.json()["id"])


async def _submit_batch(
    *,
    app: Any,
    session_factory: Any,
    tenant_id: UUID,
    repository_ids: list[UUID],
    user_id: UUID,
    concurrency: int,
    jobs_per_repository: int,
) -> tuple[list[UUID], list[float], list[int], dict[str, Any]]:
    import httpx

    from app.db.session import get_db
    from app.db.models import ScanJobOutbox
    from app.services.auth import issue_access_token
    from sqlalchemy import func, select

    def override_get_db():
        with session_factory() as db:
            yield db

    app.dependency_overrides[get_db] = override_get_db
    token, _ = issue_access_token(user_id)
    jobs = [
        (repository_id, hashlib.sha1(f"{uuid4()}:{index}".encode()).hexdigest())
        for index, repository_id in enumerate(
            repository_ids * jobs_per_repository
        )
    ]
    semaphore = asyncio.Semaphore(concurrency)
    transport = httpx.ASGITransport(app=app)
    latencies: list[float] = []
    statuses: list[int] = []
    job_ids: list[UUID] = []

    async with httpx.AsyncClient(transport=transport, base_url="http://sentinel.local") as client:
        async def submit_one(repository_id: UUID, commit_sha: str) -> None:
            async with semaphore:
                latency, status_code, job_id = await _submit(
                    client,
                    tenant_id=tenant_id,
                    repository_id=repository_id,
                    token=token,
                    commit_sha=commit_sha,
                )
            latencies.append(latency)
            statuses.append(status_code)
            if job_id is not None:
                job_ids.append(job_id)

        await asyncio.gather(
            *(
                submit_one(repository_id, commit_sha)
                for repository_id, commit_sha in jobs
            )
        )
    if len(job_ids) != len(jobs):
        raise RuntimeError(f"Only {len(job_ids)} of {len(jobs)} scan submissions succeeded")

    duplicate_sha = hashlib.sha1(b"sentinel-concurrent-duplicate-fixture").hexdigest()
    async with httpx.AsyncClient(transport=transport, base_url="http://sentinel.local") as client:
        duplicate_results = await asyncio.gather(
            *(
                _submit(
                    client,
                    tenant_id=tenant_id,
                    repository_id=repository_ids[0],
                    token=token,
                    commit_sha=duplicate_sha,
                )
                for _ in range(2)
            )
        )
    duplicate_ids = [item[2] for item in duplicate_results]
    duplicate_statuses = sorted(item[1] for item in duplicate_results)
    if (
        duplicate_ids[0] is None
        or duplicate_ids[0] != duplicate_ids[1]
        or duplicate_statuses != [200, 201]
    ):
        raise RuntimeError("Concurrent duplicate scan submissions were not idempotent")
    latencies.extend(item[0] for item in duplicate_results)
    statuses.extend(item[1] for item in duplicate_results)
    duplicate_id = duplicate_ids[0]
    with session_factory() as db:
        outbox_count = db.scalar(
            select(func.count())
            .select_from(ScanJobOutbox)
            .where(ScanJobOutbox.scan_job_id == duplicate_id)
        )
    if outbox_count != 1:
        raise RuntimeError(f"Expected one outbox record for duplicate submission; found {outbox_count}")
    job_ids.append(duplicate_id)
    return (
        job_ids,
        latencies,
        statuses,
        {
            "response_statuses": duplicate_statuses,
            "same_job_id": True,
            "single_outbox_record": True,
        },
    )


def _worker_and_reliability_metrics(
    *,
    engine: Any,
    session_factory: Any,
    redis_url: str,
    job_ids: list[UUID],
    worker_count: int,
    stage_delay_ms: int,
) -> dict[str, Any]:
    import dramatiq
    from dramatiq.brokers.redis import RedisBroker
    from dramatiq.middleware import (
        AgeLimit,
        Callbacks,
        Pipelines,
        Retries,
        ShutdownNotifications,
        TimeLimit,
    )
    from dramatiq.worker import Worker
    from sqlalchemy import select
    from sqlalchemy.exc import TimeoutError as SQLAlchemyTimeoutError
    from sqlalchemy.orm import Session

    from app.db.models import (
        ScanJob,
        ScanJobOutbox,
        ScanJobStage,
        ScanJobStageState,
        ScanJobState,
    )
    from app.services.scan_execution import process_scan_job
    from app.services.scan_jobs import dispatch_due_outbox, recover_abandoned_jobs, utc_now

    run_suffix = uuid4().hex[:12]
    queue_name = f"sentinel-performance-{run_suffix}"
    worker_middleware = [
        AgeLimit(),
        TimeLimit(),
        ShutdownNotifications(),
        Callbacks(),
        Pipelines(),
        Retries(),
    ]
    broker = RedisBroker(
        url=redis_url,
        namespace=queue_name,
        middleware=worker_middleware,
    )
    broker.client.ping()
    counters = {"delivered": 0, "executed": 0}
    counter_lock = threading.Lock()
    message_enqueue_times: dict[str, list[float]] = {}
    message_latencies: list[float] = []

    @dramatiq.actor(broker=broker, queue_name=queue_name, max_retries=0)
    def benchmark_scan_job(scan_job_id: str) -> None:
        with counter_lock:
            counters["delivered"] += 1
            enqueued = message_enqueue_times.get(scan_job_id)
            if enqueued:
                message_latencies.append(
                    (time.perf_counter() - enqueued.pop(0)) * 1000
                )

        def synthetic_executor(job: Any, context: Any) -> None:
            del job
            with counter_lock:
                counters["executed"] += 1

            def synthetic_stage(workspace: Path) -> None:
                del workspace
                time.sleep(stage_delay_ms / 1000)

            context.run_stage(
                "benchmark_noop",
                synthetic_stage,
            )

        process_scan_job(UUID(scan_job_id), session_factory=session_factory, executor=synthetic_executor)

    def enqueue_scan_job(job_id: UUID) -> None:
        message_id = str(job_id)
        with counter_lock:
            message_enqueue_times.setdefault(message_id, []).append(time.perf_counter())
        benchmark_scan_job.send(message_id)

    worker = Worker(broker, worker_threads=worker_count)
    worker.start()
    time.sleep(0.25)
    worker_started = time.perf_counter()
    dispatch_started = time.perf_counter()
    duplicate_delivery_count = 0
    work_completed_at: float | None = None
    try:
        dispatched = dispatch_due_outbox(
            session_factory,
            enqueue=enqueue_scan_job,
            limit=len(job_ids),
        )
        dispatch_ms = (time.perf_counter() - dispatch_started) * 1000
        if dispatched != len(job_ids):
            raise RuntimeError(f"Dispatched {dispatched} of {len(job_ids)} outbox messages")

        for job_id in job_ids:
            enqueue_scan_job(job_id)
            duplicate_delivery_count += 1

        deadline = worker_started + 120
        while time.perf_counter() < deadline:
            with Session(engine) as db:
                states = list(db.scalars(select(ScanJob.state).where(ScanJob.id.in_(job_ids))))
            if len(states) == len(job_ids) and all(
                state in {ScanJobState.COMPLETED, ScanJobState.FAILED, ScanJobState.CANCELLED}
                for state in states
            ) and counters["delivered"] >= len(job_ids) + len(job_ids):
                work_completed_at = time.perf_counter()
                break
            time.sleep(0.05)
    finally:
        worker.stop(timeout=10_000)
    worker_elapsed = (work_completed_at or time.perf_counter()) - worker_started

    with Session(engine) as db:
        jobs = list(db.scalars(select(ScanJob).where(ScanJob.id.in_(job_ids))))
        stages = list(db.scalars(select(ScanJobStage).where(ScanJobStage.scan_job_id.in_(job_ids))))
    completed = sum(job.state == ScanJobState.COMPLETED for job in jobs)
    job_claim_latencies = [
        max(0.0, ((job.started_at - job.queued_at).total_seconds() * 1000))
        for job in jobs
        if job.started_at is not None and job.queued_at is not None
    ]
    stage_latencies = [float(stage.duration_ms or 0) for stage in stages]

    outage_id = uuid4()
    from app.db.models import Repository
    from app.services.scan_jobs import get_or_create_scan_job

    with Session(engine) as db:
        repository = db.scalar(select(Repository).order_by(Repository.id).limit(1))
        if repository is None:
            raise RuntimeError("Benchmark repository fixture was not created")
        outage_job, _ = get_or_create_scan_job(
            db,
            repository=repository,
            commit_sha=hashlib.sha1(str(outage_id).encode()).hexdigest(),
            branch="main",
            scan_profile="default",
            source_event="performance-fixture",
        )
        outage_id = outage_job.id
        db.commit()

    unavailable_broker = RedisBroker(
        url="redis://127.0.0.1:1/0",
        namespace=f"sentinel-outage-{run_suffix}",
        middleware=[
            AgeLimit(),
            TimeLimit(),
            ShutdownNotifications(),
            Callbacks(),
            Pipelines(),
            Retries(),
        ],
    )

    @dramatiq.actor(broker=unavailable_broker, queue_name=f"sentinel-outage-{run_suffix}", max_retries=0)
    def unavailable_queue(scan_job_id: str) -> None:
        del scan_job_id
        return None

    outage_dispatch_started = time.perf_counter()
    outage_dispatched = dispatch_due_outbox(
        session_factory,
        enqueue=lambda job_id: unavailable_queue.send(str(job_id)),
        limit=1,
    )
    outage_detection_ms = (time.perf_counter() - outage_dispatch_started) * 1000
    if outage_dispatched != 0:
        raise RuntimeError("Unavailable Redis unexpectedly accepted a dispatch")
    with Session(engine) as db:
        outage_job = db.get(ScanJob, outage_id)
        outage_outbox = db.scalar(
            select(ScanJobOutbox).where(ScanJobOutbox.scan_job_id == outage_id)
        )
        if (
            outage_job is None
            or outage_job.state != ScanJobState.QUEUED
            or outage_outbox is None
            or outage_outbox.published_at is not None
            or outage_outbox.publish_attempts != 1
        ):
            raise RuntimeError("Redis outage did not preserve the queued job for retry")

    recovery_id = uuid4()
    workspace_path = None
    try:
        from app.services.scan_workspaces import create_scan_workspace

        with Session(engine) as db:
            repository = db.scalar(select(Repository).order_by(Repository.id).limit(1))
            if repository is None:
                raise RuntimeError("Benchmark repository fixture was not created")
            abandoned, _ = get_or_create_scan_job(
                db,
                repository=repository,
                commit_sha=hashlib.sha1(str(recovery_id).encode()).hexdigest(),
                branch="main",
                scan_profile="default",
                source_event="performance-fixture",
            )
            recovery_id = abandoned.id
            db.flush()
            abandoned.state = ScanJobState.RUNNING
            abandoned.attempt_count = 1
            abandoned.started_at = utc_now()
            abandoned.lease_expires_at = utc_now() - timedelta(seconds=1)
            original_outbox = db.scalar(
                select(ScanJobOutbox).where(ScanJobOutbox.scan_job_id == recovery_id)
            )
            if original_outbox is not None:
                original_outbox.published_at = utc_now()
            db.add(
                ScanJobStage(
                    scan_job_id=recovery_id,
                    attempt_number=1,
                    stage_name="benchmark_abandoned",
                    state=ScanJobStageState.RUNNING,
                    started_at=utc_now(),
                )
            )
            db.commit()
        workspace_path = create_scan_workspace(recovery_id, 1)
        recovery_started = time.perf_counter()
        recovered_count = recover_abandoned_jobs(session_factory, now=utc_now())
        recovery_ms = (time.perf_counter() - recovery_started) * 1000
        with Session(engine) as db:
            recovered_job = db.get(ScanJob, recovery_id)
            recovery_pending = db.scalar(
                select(ScanJobOutbox).where(
                    ScanJobOutbox.scan_job_id == recovery_id,
                    ScanJobOutbox.published_at.is_(None),
                )
            )
            if (
                recovered_count != 1
                or recovered_job is None
                or recovered_job.state != ScanJobState.RETRYING
                or recovery_pending is None
            ):
                raise RuntimeError("Expired worker lease was not recovered for retry")
    finally:
        if workspace_path is not None and workspace_path.exists():
            workspace_path.rmdir()
        unavailable_broker.client.connection_pool.disconnect()
        broker.client.connection_pool.disconnect()

    pool_connections = []
    pool_size = engine.pool.size()
    pool_started = time.perf_counter()
    pool_exhaustion_detected = False
    try:
        pool_connections = [engine.connect() for _ in range(pool_size)]
        try:
            connection = engine.connect()
        except SQLAlchemyTimeoutError:
            pool_exhaustion_detected = True
        else:
            connection.close()
    finally:
        for connection in pool_connections:
            connection.close()
    pool_exhaustion_ms = (time.perf_counter() - pool_started) * 1000
    if not pool_exhaustion_detected:
        raise RuntimeError("Configured database connection pool did not enforce its limit")

    if completed != len(job_ids) or counters["executed"] != len(job_ids):
        raise RuntimeError(
            f"Expected {len(job_ids)} completed, idempotent jobs; "
            f"completed={completed}, executions={counters['executed']}"
        )
    if counters["delivered"] < len(job_ids) + duplicate_delivery_count:
        raise RuntimeError("Dramatiq did not deliver all intentionally duplicated messages")

    return {
        "api_job_count": len(job_ids),
        "outbox_dispatch": {
            "messages": dispatched,
            "duration_ms": round(dispatch_ms, 3),
            "transport": "Redis/Dramatiq",
        },
        "dramatiq_worker_threads": worker_count,
        "dramatiq_delivered_messages_including_duplicates": counters["delivered"],
        "duplicate_messages_submitted": duplicate_delivery_count,
        "worker_executor_invocations": counters["executed"],
        "completed_jobs": completed,
        "job_failure_rate": round((len(job_ids) - completed) / len(job_ids), 4),
        "worker_elapsed_seconds": round(worker_elapsed, 3),
        "worker_throughput_jobs_per_second": round(completed / worker_elapsed, 3),
        "message_enqueue_to_actor_start_ms": _timings(message_latencies),
        "accepted_job_to_first_claim_ms": _timings(job_claim_latencies),
        "stage_latency_ms": _timings(stage_latencies),
        "redis_outage": {
            "job_preserved_queued": True,
            "outbox_retry_scheduled": True,
            "detection_ms": round(outage_detection_ms, 3),
        },
        "abandoned_worker_recovery": {
            "recovered_jobs": recovered_count,
            "state": "retrying",
            "recovery_ms": round(recovery_ms, 3),
        },
        "database_pool": {
            "size": pool_size,
            "exhaustion_detected": pool_exhaustion_detected,
            "exhaustion_timeout_ms": round(pool_exhaustion_ms, 3),
        },
    }


def _database_query_metrics(engine: Any, query_count: int) -> dict[str, Any]:
    from sqlalchemy import func, select
    from sqlalchemy.orm import Session

    from app.db.models import ScanJob

    timings = []
    for _ in range(query_count):
        started = time.perf_counter()
        with Session(engine) as db:
            db.scalar(select(func.count()).select_from(ScanJob))
        timings.append((time.perf_counter() - started) * 1000)
    return _timings(timings)


async def _run(args: argparse.Namespace) -> dict[str, Any]:
    _local_endpoints(args.database_url, args.redis_url)

    from dramatiq.brokers.redis import RedisBroker
    from sqlalchemy import create_engine, inspect
    from sqlalchemy.orm import sessionmaker

    from app.core.config import get_settings
    from app.db.base import Base
    from app.main import app

    broker_check = RedisBroker(url=args.redis_url, namespace=f"sentinel-perf-check-{uuid4().hex}")
    broker_check.client.ping()
    broker_check.client.connection_pool.disconnect()

    engine = create_engine(
        args.database_url,
        pool_size=max(8, min(32, args.concurrency + args.worker_count + 4)),
        max_overflow=0,
        pool_timeout=0.25,
        pool_pre_ping=True,
    )
    if inspect(engine).get_table_names():
        engine.dispose()
        raise ValueError("Database sentinel_perf must be empty; existing tables were left untouched")

    temporary_directory = tempfile.TemporaryDirectory(prefix="sentinel-perf-")
    root = Path(temporary_directory.name)
    workspace = root / "workspaces"
    workspace.mkdir()
    settings = get_settings()
    settings.scan_workspace_dir = str(workspace)
    created_schema = False
    started_wall = time.perf_counter()
    started_cpu = time.process_time()
    try:
        created_schema = True
        Base.metadata.create_all(engine)
        session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
        tenant_id, user_id, repository_ids = _create_database_fixture(
            engine,
            args.repositories,
        )
        total_jobs = args.repositories * args.jobs_per_repository
        if total_jobs > 500:
            raise ValueError("repositories × jobs-per-repository must not exceed 500")
        fixture_generation_started = time.perf_counter()
        input_directory = root / "synthetic-repository"
        input_directory.mkdir()
        (input_directory / "package-lock.json").write_bytes(
            _make_package_lock(args.components)
        )
        fixture_generation_ms = (time.perf_counter() - fixture_generation_started) * 1000
        output_path = root / "syft-sbom.json"
        raw_sbom, syft_ms = _run_syft_fixture(
            image=args.syft_image,
            input_directory=input_directory,
            output_path=output_path,
            timeout_seconds=args.syft_timeout_seconds,
            max_output_bytes=settings.scan_max_sbom_size_bytes,
        )
        from app.services.sbom_validation import normalize_sbom

        syft_bom = normalize_sbom(
            raw_sbom,
            max_components=max(1000, args.components * 3),
            max_dependencies=max(1000, args.components * 10),
        )
        syft_metrics = {
            "containerized_syft_wall_ms_including_container_startup": round(syft_ms, 3),
            "synthetic_package_lock_creation_ms": round(fixture_generation_ms, 3),
            "sbom_bytes": len(raw_sbom),
            "reported_tool_version": syft_bom.tool_version,
            "fixture_package_count": args.components,
        }
        analysis_metrics, _ = _benchmark_analysis(
            raw_sbom=raw_sbom,
            component_count=args.components,
            vulnerability_count=args.vulnerabilities,
            policy_concurrency=args.policy_concurrency,
        )
        job_ids, api_latencies, api_statuses, duplicate_submission = await _submit_batch(
            app=app,
            session_factory=session_factory,
            tenant_id=tenant_id,
            repository_ids=repository_ids,
            user_id=user_id,
            concurrency=args.concurrency,
            jobs_per_repository=args.jobs_per_repository,
        )
        app.dependency_overrides.clear()
        worker_metrics = _worker_and_reliability_metrics(
            engine=engine,
            session_factory=session_factory,
            redis_url=args.redis_url,
            job_ids=job_ids,
            worker_count=args.worker_count,
            stage_delay_ms=args.stage_delay_ms,
        )
        successful_submissions = sum(status in {200, 201} for status in api_statuses)
        if successful_submissions != len(api_statuses):
            raise RuntimeError("API response count does not match persisted scan jobs")
        query_metrics = _database_query_metrics(engine, query_count=min(30, max(10, len(job_ids))))
        total_wall = time.perf_counter() - started_wall
        total_cpu = time.process_time() - started_cpu

        return {
            "scope": "bounded local performance smoke test; synthetic repositories and findings only",
            "database": "local PostgreSQL; schema was empty before run and removed afterward",
            "queue": "isolated local Redis using a unique Dramatiq namespace",
            "api_transport": "in-process ASGI; excludes network and reverse-proxy latency",
            "worker_mode": "Dramatiq worker threads in the benchmark process",
            "syft_input": "generated npm package-lock fixture mounted read-only; container network disabled",
            "not_measured": [
                "real repository checkout",
                "Grype CLI/database scan; only Grype JSON normalization and component correlation were measured",
                "OSV/CISA network synchronization",
                "Trivy and Gitleaks execution",
                "independent worker processes",
                "production-scale capacity",
            ],
            "configuration": {
                "repositories": args.repositories,
                "components_per_sbom": args.components,
                "vulnerabilities_for_in_memory_fixture": args.vulnerabilities,
                "concurrent_api_requests": args.concurrency,
                "concurrent_policy_evaluations": args.policy_concurrency,
                "jobs_per_repository": args.jobs_per_repository,
                "worker_threads": args.worker_count,
                "synthetic_worker_stage_delay_ms": args.stage_delay_ms,
                "syft_image": args.syft_image,
            },
            "api_submission_latency_ms": _timings(api_latencies),
            "api_submission_failures": len(api_statuses) - successful_submissions,
            "concurrent_duplicate_submission": duplicate_submission,
            "syft_sbom_generation": syft_metrics,
            "analysis": analysis_metrics,
            "database_count_query_latency_ms": query_metrics,
            "worker_and_reliability": worker_metrics,
            "process": {
                "wall_seconds": round(total_wall, 3),
                "python_process_cpu_seconds": round(total_cpu, 3),
                "python_process_cpu_percent_of_one_core": round(
                    total_cpu / total_wall * 100,
                    2,
                )
                if total_wall
                else 0,
                "process_memory": _process_memory(),
                "python_traced_sbom_parse_peak_bytes": analysis_metrics[
                    "sbom_python_traced_peak_bytes"
                ],
                "scanner_container_memory_limit_bytes": 768 * 1024 * 1024,
            },
            "host": {"platform": platform.platform(), "python": platform.python_version()},
        }
    finally:
        app.dependency_overrides.clear()
        if created_schema:
            Base.metadata.drop_all(engine)
        engine.dispose()
        temporary_directory.cleanup()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run a bounded Sentinel API, PostgreSQL, Redis/Dramatiq, and parser benchmark."
    )
    parser.add_argument("--database-url", required=True)
    parser.add_argument("--redis-url", required=True)
    parser.add_argument("--repositories", type=_positive_int, default=2)
    parser.add_argument("--jobs-per-repository", type=_positive_int, default=2)
    parser.add_argument("--components", type=_positive_int, default=100)
    parser.add_argument("--vulnerabilities", type=int, default=100)
    parser.add_argument("--concurrency", type=_positive_int, default=4)
    parser.add_argument("--policy-concurrency", type=_positive_int)
    parser.add_argument("--worker-count", type=_positive_int, default=2)
    parser.add_argument("--stage-delay-ms", type=int, default=10)
    parser.add_argument("--syft-image", default="sentinel-worker:latest")
    parser.add_argument("--syft-timeout-seconds", type=_positive_int, default=180)
    args = parser.parse_args()
    if args.vulnerabilities < 0 or args.stage_delay_ms < 0:
        parser.error("vulnerabilities and stage delay must be non-negative")
    if args.repositories > 100 or args.components > 50_000 or args.vulnerabilities > 100_000:
        parser.error("bounded limits: repositories <= 100, components <= 50000, vulnerabilities <= 100000")
    if args.concurrency > 64 or args.worker_count > 16:
        parser.error("bounded limits: concurrency <= 64 and worker-count <= 16")
    if args.policy_concurrency is None:
        args.policy_concurrency = args.concurrency
    elif args.policy_concurrency > 64:
        parser.error("bounded limit: policy-concurrency <= 64")
    result = asyncio.run(_run(args))
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
