# Sentinel

Sentinel is an enterprise software supply-chain security and risk intelligence
platform. This repository contains the API, frontend, PostgreSQL, Redis,
Dramatiq workers, tenant-aware identity, repository registration, GitHub
integration, audit events, durable scan-job orchestration, and exact-commit
CycloneDX SBOM generation with Syft.

## Requirements

- Docker Desktop (or Docker Engine) with the Docker Compose plugin
- Git

## Start the local environment (PowerShell)

From the repository root:

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
docker compose up --build
```

The first build downloads the pinned application dependencies and container
images. Once the services are healthy:

- Frontend: <http://localhost:5173>
- API liveness: <http://localhost:8000/health/live>
- API readiness: <http://localhost:8000/health/ready>
- OpenAPI documentation: <http://localhost:8000/docs>

The API readiness response reports PostgreSQL and Redis independently. The
`migrate` service runs `alembic upgrade head` before the API, worker, and
outbox dispatcher start. The API, Dramatiq worker, and outbox dispatcher run as
separate processes. The worker listens to the `default` queue; its
`worker_probe` actor is an infrastructure smoke-test actor.

The sample JWT signing key is for local development only. Generate a unique
value before starting any shared deployment and put it in `.env` as
`SENTINEL_JWT_SECRET_KEY`:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

### Identity and repository API

Register a user, authenticate, then create a tenant. The creator receives the
`OWNER` role. Tenant IDs are taken from the URL and checked against the
authenticated user's membership; a request body cannot grant tenant access.
Tenant owners/admins can invite already registered users using their email.

```text
POST /api/v1/auth/register
POST /api/v1/auth/token
GET  /api/v1/auth/me
POST /api/v1/tenants
GET  /api/v1/tenants
POST /api/v1/tenants/{tenant_id}/memberships
GET  /api/v1/tenants/{tenant_id}/memberships
PATCH /api/v1/tenants/{tenant_id}/memberships/{membership_id}
DELETE /api/v1/tenants/{tenant_id}/memberships/{membership_id}
POST /api/v1/tenants/{tenant_id}/repositories
GET  /api/v1/tenants/{tenant_id}/repositories
GET  /api/v1/tenants/{tenant_id}/repositories/{repository_id}
PATCH /api/v1/tenants/{tenant_id}/repositories/{repository_id}
DELETE /api/v1/tenants/{tenant_id}/repositories/{repository_id}
GET  /api/v1/tenants/{tenant_id}/audit-events
```

All tenant APIs require a bearer access token. Owners/admins manage repository
associations; all tenant members can view them. Only owners can grant owner or
admin roles. Administrators may grant analyst, developer, or viewer roles.
Repository removal is a soft removal so audit history remains available.

### GitHub integration and webhooks

Connect a fine-grained GitHub token with repository metadata and contents read
access. The token is checked with GitHub, encrypted before it is stored, and
never returned by the API. Generate a new Fernet key and configure the same
`SENTINEL_GITHUB_TOKEN_ENCRYPTION_KEY` in the API and worker environment for
any deployment beyond isolated local development.

```text
POST /api/v1/tenants/{tenant_id}/integrations/github/token
POST /api/v1/tenants/{tenant_id}/integrations/github/repositories/{owner}/{repository}/sync
POST /api/v1/webhooks/github
```

In the GitHub repository webhook settings, configure
`SENTINEL_GITHUB_WEBHOOK_SECRET` as the webhook secret and subscribe to **Pushes**
and **Pull requests**. Sentinel verifies `X-Hub-Signature-256` against the
unmodified request body, records GitHub delivery IDs, and creates a durable scan
job for the immutable commit SHA. Repeated deliveries and repeated repository /
commit / `default` profile combinations do not create duplicate jobs. When a
GitHub repository is associated with more than one tenant, one tenant-scoped
job is created for each association. Webhook handling does not clone
repositories or execute repository code.

GitHub API rate limits return `429` and include a safe `Retry-After` value when
GitHub supplies one. Revoked or expired tokens return `401`.

### Scan job orchestration

Job state is stored in PostgreSQL; queue messages contain only the job UUID.
Job creation and a `scan_job_outbox` record commit in the same transaction. The
separate dispatcher publishes due outbox rows to Redis/Dramatiq and marks them
published only after enqueue succeeds. A crash between enqueue and that commit
can cause redelivery, so worker claims and state transitions are conditional and
idempotent. The dispatcher retries failed publication and recovers expired
worker leases.

Lifecycle states are `queued`, `running`, `retrying`, `completed`, `failed`,
and `cancelled`. Execution failures retry up to the configured per-job attempt
limit with capped exponential backoff. Dramatiq applies the configured actor
time limit and a worker crash leaves a lease that the dispatcher recovers.
Future scanner subprocesses must also enforce their own process-level timeout.
Each execution stage records its attempt, state, timestamps, duration, and a
sanitized error code. Workers use a private temporary directory and remove it
when execution ends. Running jobs cannot be cancelled; queued or retrying jobs
can be cancelled safely.

### Repository checkout and SBOM generation

The worker obtains the tenant's encrypted GitHub token, checks repository
identity and size with GitHub, and checks out the requested immutable commit
SHA. Checkout uses shallow Git operations and a short-lived authorization
header; credentials are not placed in the repository URL, command arguments,
logs, or persistent Git configuration. Git hooks, system/global Git
configuration, LFS smudging, file/ext protocols, and submodule recursion are
disabled. The worker does not execute repository scripts. Syft scans only the
checked-out directory and writes CycloneDX JSON.

The worker enforces per-command timeouts, a 1 GiB default repository limit,
100 MiB SBOM limit, 250,000-component and 500,000-relationship limits,
two-tool-worker parallelism, and Docker CPU/memory/PID limits. The scan
workspace is private, ephemeral, and mounted `noexec`; symlink checkout entries
are rejected. The Compose worker runs as an unprivileged user, read-only apart
from its temporary workspace and artifact volume, with no Docker socket. Change
limits with the `SENTINEL_SCAN_*` settings in `.env`.

The original CycloneDX document is validated, hashed with SHA-256, stored in
the persistent `sbom_artifacts` volume, and associated with the tenant,
repository, scan-job ID, exact commit, generation timestamp, and Syft version.
Normalized components and dependency edges are committed in PostgreSQL with
deduplication. Failed or invalid Syft output does not create a successful
result. The worker records stage errors and uses the existing bounded retry
policy.

```text
GET /api/v1/tenants/{tenant_id}/scan-jobs/{scan_job_id}/sbom
GET /api/v1/tenants/{tenant_id}/scan-jobs/{scan_job_id}/sbom/components?limit=100&offset=0
GET /api/v1/tenants/{tenant_id}/scan-jobs/{scan_job_id}/sbom/dependencies?limit=100&offset=0
```

SBOM download, component listing, and dependency listing are tenant-scoped and
require an authenticated tenant member. The raw artifact is returned as
CycloneDX JSON; list endpoints expose normalized metadata with bounded
pagination.

### Dependency change analysis

After an SBOM is persisted, Sentinel compares it with the adjacent available
SBOMs for the same repository, branch, and scan profile, ordered by immutable
scan-job creation time. If scans finish out of order, it repairs the neighboring
comparisons when the missing SBOM arrives. The first scanned commit on a branch
has no comparison.
PURLs are matched by ecosystem-aware package identity with version excluded;
without a PURL, matching requires a unique typed name and supporting supplier
or version metadata. Ambiguous identities are recorded as
`INSUFFICIENT_METADATA`, rather than guessed from a package name alone.

The comparison records additions (including direct/transitive reachability),
removals, version direction where the ecosystem's version format can be
ordered, package-to-package relationship changes, comparable hash changes,
supplier changes, and source-location qualifier changes when both PURLs provide
that evidence. Version changes are not malware verdicts. Explainable anomaly
indicators are stored separately from malware findings; dependency additions,
downgrades, prereleases, identity changes, changed hashes/suppliers, and source
changes are review signals that can include benign changes. No malicious-package
intelligence source is configured yet, so Sentinel does not fabricate
intelligence matches.

```text
GET /api/v1/tenants/{tenant_id}/repositories/{repository_id}/dependency-history?branch=main&limit=100&offset=0
```

The history endpoint is tenant-membership protected, optionally filters by
branch, and returns paginated comparison summaries (including comparisons with
no changes) alongside normalized change records with both commit SHAs and
structured indicator explanations.

```text
POST /api/v1/tenants/{tenant_id}/repositories/{repository_id}/scan-jobs
GET  /api/v1/tenants/{tenant_id}/scan-jobs
GET  /api/v1/tenants/{tenant_id}/scan-jobs/{scan_job_id}
POST /api/v1/tenants/{tenant_id}/scan-jobs/{scan_job_id}/retry
POST /api/v1/tenants/{tenant_id}/scan-jobs/{scan_job_id}/cancel
GET  /health/worker
```

Job creation requires an owner, admin, security analyst, or developer role.
Listing and status reads are tenant-scoped. Retry and cancel require an owner,
admin, or security analyst. `/health/worker` reports whether a worker heartbeat
is present in Redis; API readiness remains separately available at
`/health/ready`.

Worker and dispatcher settings are centralized under `SENTINEL_` in
`backend/app/core/config.py`. `.env.example` lists timeout, retry, outbox poll,
recovery lease, worker heartbeat, checkout/Syft limits, and tool parallelism.
Compose gives the Dramatiq worker a graceful-shutdown window before forced
termination. The API mounts the artifact volume read-only; only the worker
writes SBOM artifacts.

Check service and migration status:

```powershell
docker compose ps --all
docker compose logs api worker migrate
```

Stop the environment while preserving its database volume:

```powershell
docker compose down
```

To delete local database and Redis data as well:

```powershell
docker compose down --volumes
```

The credentials in `.env.example` are local-only examples. Do not use them in a
shared or production deployment. Keep `.env` out of version control.

## Run backend checks outside Docker

Python 3.12 is used by the backend image. In PowerShell:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r backend\requirements-dev.txt
Push-Location backend
alembic upgrade head
python -m pytest
Pop-Location
```

The default test suite uses an isolated in-memory SQLite database. To run the
same API and database-constraint tests against PostgreSQL, create a dedicated
test database first; the test fixture creates and drops its tables:

```powershell
docker compose exec -T postgres createdb -U sentinel sentinel_test
$env:SENTINEL_TEST_DATABASE_URL = "postgresql+psycopg://sentinel:sentinel-local-only@localhost:5432/sentinel_test"
Push-Location backend
python -m pytest
Pop-Location
Remove-Item Env:\SENTINEL_TEST_DATABASE_URL
```

The backend tests mock Git and Syft subprocesses. The Docker worker image
installs Syft v1.57.2 from the official release archive and verifies its
published SHA-256 before extraction; an integration smoke test can run against
that installed binary with a fixture directory without executing repository
code.

For local backend execution, set `SENTINEL_DATABASE_URL`, `SENTINEL_REDIS_URL`,
and `SENTINEL_JWT_SECRET_KEY` to values reachable/configured from the host (for
example, `localhost` if PostgreSQL and Redis are port-forwarded). Then run:

```powershell
Push-Location backend
uvicorn app.main:app --reload
Pop-Location
```

## Run frontend checks outside Docker

Node.js 22 or newer and npm are required:

```powershell
Push-Location frontend
npm ci
npm run dev
npm run build
Pop-Location
```

The Vite development server proxies `/health` to `http://localhost:8000` by
default. Set `VITE_API_PROXY_TARGET` to override the target.

## Configuration

Application settings are centralized in `backend/app/core/config.py` and use
the `SENTINEL_` environment prefix. Docker Compose reads `.env`; copy
`.env.example` to `.env` before starting. Never commit real credentials. The
development JWT key shown in the example must not be used outside an isolated
local environment.

## Project layout

```text
backend/
  alembic/                 # Versioned database migrations
  app/
    api/routes/            # HTTP routes
    core/                  # Settings and structured logging
    db/models/             # SQLAlchemy base and database models
    domain/models/         # Domain model package
    integrations/          # External integrations
    policy/                # Policy engine package
    repositories/          # Persistence access package
    risk/                  # Risk engine package
    scanners/adapters/     # Scanner adapter package
    schemas/               # API schemas
    services/              # Application services
    workers/               # Dramatiq broker and actors
  tests/
frontend/
  src/
```
