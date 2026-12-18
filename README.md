# Sentinel

Sentinel is an enterprise software supply-chain security and risk intelligence
platform. This repository contains the API, frontend, PostgreSQL, Redis,
Dramatiq workers, tenant-aware identity, repository registration, GitHub
integration, audit events, durable scan-job orchestration, and exact-commit
CycloneDX SBOM generation with Syft and vulnerability analysis with Grype.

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
GET  /api/v1/tenants/{tenant_id}/memberships/me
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
Scanner adapters also enforce process-level timeouts and output limits. Each
execution stage records its attempt, state, timestamps, duration, and a
sanitized error code. Workers use a private temporary directory and remove it
when execution ends. Running jobs cannot be cancelled; queued or retrying jobs
can be cancelled safely.

### Repository checkout and SBOM generation

The worker obtains the tenant's encrypted GitHub token, checks repository
identity and size with GitHub, and checks out the requested immutable commit
SHA. Checkout is shallow by default; Git-history secret-scanning profiles use
a complete checkout. Both use a short-lived authorization header; credentials
are not placed in the repository URL, command arguments, logs, or persistent
Git configuration. Git hooks, system/global Git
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

In production the worker removes credential environment variables after
loading its settings and prevents same-container child processes from inspecting
its process environment or memory through Linux procfs. This is defense in
depth, not per-scan container or network isolation.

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

### Production backup and recovery

The production Compose overlay runs a separate, unprivileged Restic backup
container. It creates a PostgreSQL custom-format dump and backs up that dump
with the immutable SBOM artifact volume in one encrypted, off-host snapshot.
Backup credentials are mounted as Docker secrets and are kept separate from
`.env.production`. Configure `.env.backup.production` and follow
[the backup and recovery runbook](./docs/disaster-recovery.md) before starting
the production overlay. Backups are not considered configured until the remote
Restic repository has been initialized and a disposable restore has succeeded.

### Application artifact provenance

Sentinel verifies GitHub artifact attestations for a scan's stored SBOM using
the pinned GitHub CLI verifier. The expected repository and commit are taken
from the tenant-owned repository and immutable scan job; an operator-configured
workflow allowlist constrains acceptable signers. Verification attempts and
the verifier's evidence are stored as immutable history and can feed policy
evaluation. See [artifact provenance](./docs/artifact-provenance.md) for
configuration and API details. This is separate from Sentinel's own release
image signatures and deployment attestations.

### Secret detection

Every scan runs the pinned Gitleaks CLI against the checked-out repository
contents. Profiles listed in `SENTINEL_SCAN_GITLEAKS_HISTORY_PROFILES`
(`history,full` by default) also scan Git history; those profiles use a complete
history checkout instead of a shallow clone and therefore need more time and
temporary storage. Gitleaks runs with JSON output, redaction enabled, a bounded
timeout and output size, and an isolated environment. Its temporary report is
deleted immediately after parsing and is never logged or stored as an artifact.

Sentinel stores only normalized metadata: rule, sanitized relative path, line,
commit, timestamp, a metadata-derived fingerprint, and fixed redacted evidence.
Raw match and secret fields from scanner output are discarded. Findings are
deduplicated and retain per-scan occurrences; a missing finding on a later
successful scan becomes `RESOLVED`. Suppression records a justification and
actor without deleting the finding or its occurrence history.

Secret findings and history are restricted to `OWNER`, `ADMIN`, and
`SECURITY_ANALYST` members. Response schemas contain no raw-secret field.

```text
GET  /api/v1/tenants/{tenant_id}/scan-jobs/{scan_job_id}/secret-findings
GET  /api/v1/tenants/{tenant_id}/repositories/{repository_id}/secret-history
GET  /api/v1/tenants/{tenant_id}/secret-findings/{finding_id}
POST /api/v1/tenants/{tenant_id}/secret-findings/{finding_id}/suppress
```

The endpoints are tenant-scoped and paginated where applicable. Use the
`SENTINEL_SCAN_GITLEAKS_*` settings to configure the timeout, output bound, and
profiles that include repository history.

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

### Vulnerability intelligence

After dependency analysis, the worker runs the pinned Grype CLI against the
validated CycloneDX SBOM. The adapter passes an argument array (never a shell
command), limits execution time and output size, and stores the original JSON
report as a tenant-scoped content-addressed artifact before normalization.
Grype's database cache is isolated in a worker-only Docker volume and is not
mounted into the API container. The worker validates the cache, checks for a
new database, and retries initialization within a bounded timeout. A
cross-process lock on the shared cache prevents concurrent first scans from
downloading the same database. Scans disable implicit database updates after
preparation, so initialization failures are reported separately from matching
failures. The cache directory and initialization limits are configurable with
`SENTINEL_GRYPE_DB_CACHE_DIR` and the `SENTINEL_GRYPE_DB_INIT_*` settings.

Findings are associated only through parsed PURLs and component versions;
missing or ambiguous package identity fails that vulnerability stage instead
of falling back to package-name matching. CVEs are canonicalized, scanner
source attribution and raw JSON are retained, and duplicate matches are
merged. Severity, CVSS, date, and fix metadata remain nullable when absent.
Conflicting CVSS or severity values are represented as explicit conflicts
rather than selecting an arbitrary source or inventing a score.

Finding lifecycle is conservative and branch/profile scoped. A finding first
appears as `NEW`, then as `ACTIVE` when present in a later scan. An absent
finding is `FIXED` only when the current component version exactly equals a
fixed version reported by Grype for the prior finding; a newer version alone
does not prove a fix. If the component disappeared, its prior finding is
`RESOLVED`; if it remains but the vulnerability is no longer reported and no
exact fix evidence exists, the prior finding becomes `NOT_DETECTED`.

#### OSV and CISA KEV enrichment

After Grype findings are committed, a PostgreSQL-backed refresh request is
written in the same transaction. The dispatcher publishes its UUID to
Dramatiq; duplicate deliveries are safe, and the dispatcher recovers expired
worker leases and republishes requests lost before claim. External intelligence
does not replace or rewrite Grype findings.

OSV lookups use `/v1/querybatch` for package ecosystem/name/version tuples
derived from validated PURLs. Results are cached by that exact identity;
vulnerability details are fetched only when new or changed IDs are returned,
and per-query pagination is bounded. CVE and GHSA aliases correlate OSV
records with scanner findings. CISA KEV is synchronized as a validated,
conditional-download catalog and atomically replaced only after the complete
payload passes validation. Both providers retain source IDs, timestamps, and
evidence locally so result reads do not depend on external API availability.

Each finding exposes separate OSV and CISA KEV enrichment statuses. `MATCHED`
means an identifier/package match; `NO_MATCH` means a fresh OSV package query
returned no matching vulnerability; `NOT_LISTED` means a fresh CISA catalog
did not contain the CVE; and `UNAVAILABLE` means the needed data is missing,
incomplete, or stale. Absence from KEV is never represented as proof that a
vulnerability is not exploited. Positive evidence is retained with a stale
marker if a provider later becomes unavailable.

Tenant owners and admins can request a durable manual refresh. Duplicate
requests from the same tenant/provider reuse an active request; request history
is tenant-scoped and audited.

```text
GET /api/v1/tenants/{tenant_id}/scan-jobs/{scan_job_id}/vulnerabilities?limit=100&offset=0
GET /api/v1/tenants/{tenant_id}/scan-jobs/{scan_job_id}/vulnerabilities/raw
POST /api/v1/tenants/{tenant_id}/security-intelligence/refresh
GET  /api/v1/tenants/{tenant_id}/security-intelligence/refresh
```

The findings and raw-output endpoints require tenant membership. The findings
endpoint returns scan state, normalized findings, lifecycle status, references,
CVSS metadata, conflicts, enrichment status/evidence, and pagination; the raw
endpoint returns the original Grype JSON for audit and troubleshooting. The
refresh endpoints require an owner or admin role. Refresh submission returns
`202 Accepted`; provider selection may include `OSV`, `CISA_KEV`, or both.

The dispatcher schedules OSV cache refreshes every six hours and CISA KEV
catalog synchronization daily by default. HTTP retries honor bounded
`Retry-After` delays, cap response sizes, and use configurable timeouts. Manual
refreshes and interval settings can be adjusted with the
`SENTINEL_INTELLIGENCE_*` settings in `.env`.

OSV refreshes also query package/version tuples from previously stored SBOMs in
batches, then use an indexed query key to correlate fresh OSV results with
components in completed vulnerability scans. Applicable advisories add
findings to the historical scan and trigger risk recalculation without another
checkout, SBOM generation, or scanner run. Incomplete or stale query results
do not create findings or turn into negative matches.

When intelligence changes policy-relevant facts, Sentinel appends a new
immutable policy decision tagged `INTELLIGENCE_UPDATE`; it never rewrites an
earlier decision or initiates a deployment rollback. New vulnerability,
material risk, and policy reevaluation events are persisted as pending
`security_events` records for notification consumers, alongside audit events.

### Container image security

Container images are registered against an existing tenant-owned repository.
References may include a `sha256` digest or a tag; each Trivy scan uses an
already registered digest when present. For tag-based registrations, Sentinel
requires Trivy to return the registry digest in its report before the scan can
complete, stores that digest, and pins later scans to it. This preserves the
identity of the scanned artifact instead of treating a mutable tag as immutable.

The worker invokes the pinned Trivy CLI with `--image-src remote` and scans
vulnerabilities and misconfigurations from JSON output. It does not start
containers and does not have access to a Docker socket. OS-package and
application-dependency findings retain package type, PURL when Trivy provides
one, installed/fixed versions, severity, CVSS, target, and references.
Misconfiguration findings retain rule ID, title, description, resolution, and
target. Finding records include a remediation status (`OPEN`,
`ACKNOWLEDGED`, or `RESOLVED`) and auditable status changes.

Private-registry username/password credentials are encrypted at rest using
`SENTINEL_REGISTRY_CREDENTIALS_ENCRYPTION_KEY`. They are written only to a
mode-restricted, temporary Docker credential config for the worker process and
removed with the scan workspace. The key is required only when registering
credentials; generate a Fernet key with the command in `.env.example`.
Credential values are never returned by APIs or included in command arguments.
Before invoking Trivy, the worker resolves the registry hostname and rejects
the scan if it has no addresses or any address is non-global (for example,
loopback, private, or link-local). This is a preflight guard, not a substitute
for deployment-level egress controls: restrict worker egress as well, including
redirect destinations, to prevent DNS changes or redirects from reaching
internal services. Only operator-approved registry hosts are accepted; common
public registries are included by default. Add custom hosts through the
`SENTINEL_CONTAINER_REGISTRY_ALLOWED_HOSTS` JSON array setting. Hosts that
resolve to private-network addresses are rejected even when listed.
Private-network registries are not supported by this worker configuration.

Scan requests and their PostgreSQL outbox records commit atomically. The
dispatcher delivers only scan UUIDs to Dramatiq, and worker claims are
idempotent. Timeouts, temporary registry failures, and output-size limits are
bounded by the configured retry count and delay. The worker enforces a 1 GiB
default aggregate image/cache/workspace size limit and runs under the existing
Docker CPU, memory, PID, read-only-root, no-new-privileges, and no-socket
restrictions. Configure limits with `SENTINEL_SCAN_TRIVY_*` and
`SENTINEL_CONTAINER_SCAN_MAX_ATTEMPTS`.

```text
POST  /api/v1/tenants/{tenant_id}/repositories/{repository_id}/container-images
GET   /api/v1/tenants/{tenant_id}/repositories/{repository_id}/container-images
POST  /api/v1/tenants/{tenant_id}/container-images/{image_id}/scans
GET   /api/v1/tenants/{tenant_id}/container-images/{image_id}/scans
GET   /api/v1/tenants/{tenant_id}/container-scans/{scan_id}/findings
PATCH /api/v1/tenants/{tenant_id}/container-findings/{finding_id}/remediation
```

Image registration is owner/admin-only. Scan requests allow owners, admins,
security analysts, and developers. Image, scan, and finding reads require
tenant membership; remediation changes require owner, admin, or security
analyst and a justification. Responses never include registry credentials.

#### Contextual vulnerability risk

Every normalized finding receives a persisted, deterministic risk assessment.
The response includes its 0–100 score, risk band, model version, original
scanner severity, contributing factors, missing inputs, evidence snapshot, and
human-readable explanation. The assessment is a review-prioritization heuristic,
not an exploitability verdict; missing or negative intelligence never marks a
dependency safe. CISA KEV affects scoring only when its local result is fresh.
EPSS likewise requires a timestamp within the configured maximum age.

The default `sentinel-contextual-1.0` model is configured by
`RiskScoringConfig` in `backend/app/risk/engine.py`:

| Input | Default contribution |
| --- | --- |
| CVSS | CVSS / 10 × 50 |
| Fresh EPSS | probability × 20 |
| Fresh CISA KEV listing | +20 |
| No fix reported | +8, only when explicitly known |
| Runtime dependency | +3 |
| Development dependency | -5 |
| Direct dependency | +5 |
| Internet-facing application | +10 |
| Internal application | +4 |
| Verified, current `NOT_AFFECTED` VEX | -35 |
| Verified, current `AFFECTED` VEX | +5 |

The score is bounded to 0–100. Bands are Critical (85+), High (65–84.9),
Medium (40–64.9), Low (15–39.9), and Informational (below 15). Missing inputs
are recorded rather than guessed. CycloneDX component scope and dependency
edges supply scope/reachability when present; exposure, EPSS, explicit fix
availability, and VEX can be supplied through the risk-context service. VEX
evidence must be authenticated and validated by its caller before being marked
verified; Sentinel does not currently expose a public endpoint that accepts
unverified VEX statements. Recalculation runs after scan findings are created
and after locally stored OSV/KEV enrichment changes.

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

worker and dispatcher settings are centralized under `SENTINEL_` in
`backend/app/core/config.py`. `.env.example` lists timeout, retry, outbox poll,
recovery lease, worker heartbeat, checkout/Syft/Grype/Gitleaks limits, and
tool parallelism.
Compose gives the Dramatiq worker a graceful-shutdown window before forced
termination. The API mounts the artifact volume read-only; only the worker
writes SBOM and Grype artifacts.
The default scan-job deadline is 20 minutes to allow first-time Grype database
initialization and matching to complete; the Dramatiq and Compose shutdown
windows are aligned with that deadline.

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

## Production Docker deployment

The production overlay keeps PostgreSQL and Redis on an internal network with
no published ports. The frontend is served as static files by Nginx and proxies
`/api/` and `/health/` to the API. Only the frontend is published, bound to
`127.0.0.1:8080`; terminate TLS at a host or cloud ingress and forward the
original `X-Forwarded-Proto` header. The API, dispatcher and worker images do
not contain scanner binaries. A digest-pinned scanner image contains the
checksum-verified Syft, Grype, Gitleaks and Trivy tools. The worker submits
bounded scan inputs to a separate trusted runner; only the runner can access a
dedicated rootless container engine. Scanner containers receive isolated
read-only input, separate output, no application credentials and no access to
the application Docker socket. The scanner runner itself runs with the
rootless-engine account and receives only that engine's Unix socket, a private
staging mount, and a dedicated internal control network. Trivy and the Grype
database updater use an internal-only scanner network and a domain-allowlisted
HTTPS proxy. See [scanner isolation operations](./docs/scanner-isolation.md)
before configuring the production overlay.

### Required production environment

Copy `.env.production.example` to `.env.production`, then replace every blank
required value before starting the deployment. Also copy
`.env.backup.production.example` to `.env.backup.production` and configure its
repository, region, endpoint, and mounted secret-file paths. The registry
encryption key may remain blank only if private-registry credentials will not
be used:

| Variable | Purpose |
| --- | --- |
| `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB` | PostgreSQL initial account/database |
| `REDIS_PASSWORD` | Redis authentication; use the same value in `SENTINEL_REDIS_URL` |
| `SENTINEL_DATABASE_URL` | SQLAlchemy PostgreSQL URL; password must match `POSTGRES_PASSWORD` |
| `SENTINEL_REDIS_URL` | Redis URL with password; password must match `REDIS_PASSWORD` |
| `SENTINEL_JWT_SECRET_KEY` | Access-token signing key |
| `SENTINEL_AUTH_TRUSTED_PROXY_CIDRS` | Docker subnet(s) allowed to provide the forwarded client IP |
| `SENTINEL_GITHUB_TOKEN_ENCRYPTION_KEY` | Fernet key for stored GitHub credentials |
| `SENTINEL_GITHUB_WEBHOOK_SECRET` | Shared secret for GitHub webhook signature validation |
| `SENTINEL_REGISTRY_CREDENTIALS_ENCRYPTION_KEY` | Fernet key for stored registry credentials; production runner mode currently rejects scans that require these credentials |
| `SENTINEL_SCANNER_RUNNER_TOKEN` | Random bearer token shared only by the worker and scanner runner |
| `SENTINEL_SCANNER_IMAGE` | Immutable digest of the signed scanner image |
| `SCANNER_ROOTLESS_DOCKER_SOCKET` | Host path to the dedicated rootless Docker socket |
| `SCANNER_RUNNER_UID`, `SCANNER_RUNNER_GID` | Numeric UID/GID of the rootless engine account |
| `SCANNER_RUNNER_STAGING_DIR` | Private host path mounted identically into the runner and scanner engine |
| `SENTINEL_SCANNER_EGRESS_ALLOWED_DOMAINS` | Public registry/database domains allowed by the scanner egress proxy |
| `SENTINEL_SCANNER_EGRESS_CLIENT_SUBNET` | Non-overlapping scanner-internal IPv4 subnet; match `.env.scanner-engine` |

The rootless scanner engine has a separate `.env.scanner-engine` file. Set
`SENTINEL_SCANNER_EGRESS_PROXY_IMAGE` there to the signed proxy digest. The
deployment workflow also requires the production environment variable
`PRODUCTION_SCANNER_ROOTLESS_DOCKER_SOCKET` containing the dedicated host
socket path (for example, `/run/user/1001/docker.sock`); the SSH deployment
account must own that rootless daemon socket.

Use URL-safe random hex for the database and Redis passwords. For example, run
`python -c "import secrets; print(secrets.token_hex(32))"` twice and use each
value in its corresponding password and connection URL. Generate the JWT and
Fernet keys with:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Set the webhook secret to an independently generated random value and configure
that exact value in the GitHub webhook settings. Keep `.env.production` out of
version control and do not pass secrets as Docker build arguments. Optional
scanner limits, timeouts, intelligence endpoints, and logging settings are
listed in `.env.example` and defaulted in
`backend/app/core/config.py`. PostgreSQL, Redis, and SBOM data use named Docker
volumes. The Grype database cache lives under the private scanner-runner
staging path. Back up persistent application data using your organization's
approved storage and recovery procedures.

Before starting the production Compose stack, prepare the dedicated rootless
engine, its allowlisted egress proxy, and the scanner image as described in
the [scanner isolation runbook](./docs/scanner-isolation.md). Production
deployment must use the published, signed image digests via
`compose.release.yaml`; local `scanner_execution_mode=local` is not a
production isolation boundary.

### Start, inspect, and stop production services

From the repository root in PowerShell:

```powershell
# First set the image variables to the signed digests from the verified release.
docker compose --env-file .env.production --env-file .env.backup.production -f compose.yaml -f compose.production.yaml -f compose.release.yaml pull
docker compose --env-file .env.production --env-file .env.backup.production -f compose.yaml -f compose.production.yaml -f compose.release.yaml up -d
docker compose --env-file .env.production --env-file .env.backup.production -f compose.yaml -f compose.production.yaml -f compose.release.yaml ps --all
docker compose --env-file .env.production --env-file .env.backup.production -f compose.yaml -f compose.production.yaml -f compose.release.yaml logs api worker scanner-runner dispatcher migrate frontend backup backup-egress-proxy
```

Compose runs Alembic migrations as a one-shot service before starting the API,
worker, and dispatcher. Wait until PostgreSQL, Redis, API, worker, and frontend
are healthy and `migrate` exits successfully. Check the API through the
frontend proxy at `http://127.0.0.1:8080/health/ready`; `/health/live` is the
liveness check. The worker health check observes its Redis heartbeat.

Production containers use non-root users, read-only application filesystems,
dropped Linux capabilities, `no-new-privileges`, health checks, bounded
resources, and restart policies. The worker has a no-exec temporary workspace
and no Docker socket. Production scan jobs are processed one at a time to keep
the configured workspace and memory bounds meaningful.
PostgreSQL and Redis are not host-published.
The app network still has outbound access for GitHub and vulnerability
intelligence; enforce egress allowlists at the host or infrastructure layer.
The Compose CPU and memory bounds are conservative starting values and should
be sized and monitored for the deployment workload.

Stop production services without deleting persistent data:

```powershell
docker compose --env-file .env.production --env-file .env.backup.production -f compose.yaml -f compose.production.yaml -f compose.release.yaml down
```

Do not use `down --volumes` for a deployment with data to preserve.

### Deterministic security policies

Tenant owners and admins create and version policies. Policy definitions are
validated JSON with a bounded set of fields and operators; Sentinel never
evaluates Python, expressions, templates, or other user-supplied code. Each
rule has a `PASS`, `WARN`, or `BLOCK` action. When its evidence is unavailable,
the rule's `on_missing` action applies (`WARN` by default), and the missing
evidence is recorded. Conflicting matched actions resolve deterministically in
the order `BLOCK` > `WARN` > `PASS`; every rule is evaluated.

Supported fields are normalized vulnerability `severity`, `kev_listed`,
contextual `risk_score`, `finding_type`, `secret_detected`,
`container_misconfiguration`, `dependency_anomaly`, and
`provenance_verified`. Supported operators are `equals`, `not_equals`,
`greater_than`, `greater_than_or_equal`, `less_than`, `less_than_or_equal`,
`in`, and `not_in`; validation rejects operators and value types that do not
fit the selected field. Vulnerability, secret, and dependency evidence is read
from the selected completed repository scan. Container evidence can be added
with a completed container scan from that same tenant and repository. No
provenance verifier is available yet, so provenance rules record missing
evidence; use `on_missing: "BLOCK"` to require positive verification without
treating absent evidence as verified.

Example:

```json
{
  "name": "production-policy",
  "rules": [
    {
      "id": "block-critical",
      "condition": {"field": "severity", "operator": "equals", "value": "CRITICAL"},
      "action": "BLOCK",
      "on_missing": "WARN"
    },
    {
      "id": "block-kev",
      "condition": {"field": "kev_listed", "operator": "equals", "value": true},
      "action": "BLOCK",
      "on_missing": "WARN"
    }
  ]
}
```

Policy edits create immutable numbered versions. Evaluation identifies the
repository, immutable commit SHA, scan-job ID, exact policy version, outcome,
triggered rules, relevant finding IDs, rejected/missing evidence, optional
container scan ID, and evaluation time. Re-evaluation appends a new decision;
existing decision records and policy versions are not edited. Exceptions require
a justification and timezone-aware future expiry, can be scoped to a rule,
repository, and/or finding, and can be explicitly revoked. Expired and revoked
exceptions remain in history but do not suppress a rule.

```text
POST   /api/v1/tenants/{tenant_id}/policies
GET    /api/v1/tenants/{tenant_id}/policies
GET    /api/v1/tenants/{tenant_id}/policies/{policy_id}
PUT    /api/v1/tenants/{tenant_id}/policies/{policy_id}
DELETE /api/v1/tenants/{tenant_id}/policies/{policy_id}
GET    /api/v1/tenants/{tenant_id}/policies/{policy_id}/versions
GET    /api/v1/tenants/{tenant_id}/policies/{policy_id}/versions/{version_number}
POST   /api/v1/tenants/{tenant_id}/policies/{policy_id}/exceptions
GET    /api/v1/tenants/{tenant_id}/policies/{policy_id}/exceptions
POST   /api/v1/tenants/{tenant_id}/policy-exceptions/{exception_id}/revoke
POST   /api/v1/tenants/{tenant_id}/scan-jobs/{scan_id}/policy-decisions
GET    /api/v1/tenants/{tenant_id}/repositories/{repository_id}/policy-decisions
```

Policy management and exception changes require owner/admin membership;
policy reads and evaluations require tenant membership. Evaluation accepts only
completed, tenant-owned scan jobs, and optional container evidence must belong
to the same tenant and repository. Each policy change, exception operation,
evaluation, and decision is audited.

### GitHub Actions security gate

Sentinel CI credentials are bound to one tenant repository and contain explicit
`scan:submit`, `scan:read`, and `decision:evaluate` scopes. Owners and admins
can create, list, rotate, and revoke them. The generated `snt_ci_...` token is
returned only when created or rotated; Sentinel stores only its SHA-256 hash.
Rotation replaces the old secret immediately. Set an expiry where possible and
rotate/revoke credentials when a workflow or repository no longer needs them.

```text
POST   /api/v1/tenants/{tenant_id}/repositories/{repository_id}/ci-credentials
GET    /api/v1/tenants/{tenant_id}/repositories/{repository_id}/ci-credentials
POST   /api/v1/tenants/{tenant_id}/repositories/{repository_id}/ci-credentials/{credential_id}/rotate
DELETE /api/v1/tenants/{tenant_id}/repositories/{repository_id}/ci-credentials/{credential_id}
POST   /api/v1/ci/repositories/{repository_id}/scan-submissions?commit_sha={sha}&branch={branch}
GET    /api/v1/ci/scan-submissions/{scan_id}
POST   /api/v1/ci/scan-submissions/{scan_id}/decision
```

Credential creation accepts a name, optional future timezone-aware expiry, and
one or more of the three supported scopes. For example:

```json
{
  "name": "github-actions",
  "scopes": ["scan:submit", "scan:read", "decision:evaluate"],
  "expires_at": "2027-01-01T00:00:00Z"
}
```

The CI endpoints accept the repository-bound bearer credential, not a
tenant ID. The submission body is the CycloneDX JSON SBOM, capped by
`SENTINEL_SCAN_MAX_SBOM_SIZE_BYTES` (100 MiB by default); commit SHA, branch,
and optional scan profile are query parameters. The exact repository, commit,
and profile are deduplicated. A duplicate upload with identical SBOM content
returns the existing scan ID, while a different SBOM for that tuple returns
`409 Conflict`. Sentinel validates and persists the SBOM before acknowledging
it, then places the existing durable scan job/outbox into the normal worker
pipeline. The CI worker analyzes the submitted SBOM without checking out or
executing the repository.

Create `SENTINEL_URL`, `SENTINEL_REPOSITORY_ID`, and `SENTINEL_POLICY_ID` as
GitHub Actions repository variables, and add the one-time token as the
`SENTINEL_TOKEN` repository secret. `SENTINEL_TOKEN` is the only credential
needed by the workflow. The sample workflow grants only `contents: read`,
checks out without persisting Git credentials, and pins its Actions to commit
SHAs.

For a centrally reusable workflow, call the tracked workflow under
`.github/workflows/sentinel-gate-reusable.yml` and pin both workflow and client
to the same immutable Sentinel commit SHA:

```yaml
jobs:
  sentinel:
    uses: salmanfarismkn/sentinel/.github/workflows/sentinel-gate-reusable.yml@<sentinel-commit-sha>
    with:
      sentinel_url: ${{ vars.SENTINEL_URL }}
      repository_id: ${{ vars.SENTINEL_REPOSITORY_ID }}
      policy_id: ${{ vars.SENTINEL_POLICY_ID }}
      sentinel_ref: <sentinel-commit-sha>
    secrets:
      SENTINEL_TOKEN: ${{ secrets.SENTINEL_TOKEN }}
```

The reusable workflow checks out the caller's source and separately checks out
only the pinned Sentinel gate client. For a standalone copied workflow, copy
the sample workflow and its client into the external repository:

```powershell
$sentinelExamples = "<path-to-sentinel-checkout>\examples\github-actions"
$targetRepository = "<path-to-external-repository>"
New-Item -ItemType Directory -Force "$targetRepository\.github\workflows", "$targetRepository\.github\scripts"
Copy-Item "$sentinelExamples\sentinel.yml" "$targetRepository\.github\workflows\sentinel.yml"
Copy-Item "$sentinelExamples\sentinel_gate.py" "$targetRepository\.github\scripts\sentinel_gate.py"
```

The caller needs only `contents: read` and must pass `SENTINEL_TOKEN` as a
secret. Do not expose this repository secret to untrusted fork pull requests;
the sample workflow fails closed when the credential is unavailable. The
Sentinel credential must have the three scopes above and must belong to the
registered repository associated with this workflow. The sample client
requires HTTPS for Sentinel except when the URL is loopback (`localhost` or
`127.0.0.1`) for local development; it rejects redirects to prevent forwarding
the bearer token to another host.

The client polls with bounded exponential backoff and a 20-minute default
deadline (`SENTINEL_POLICY_TIMEOUT_SECONDS`, maximum 60 minutes). Exit codes
are stable for CI:

| Result | Exit code | Meaning |
| --- | ---: | --- |
| `PASS` | 0 | Policy passed |
| `WARN` | 0 | Policy passed with warnings |
| `BLOCK` | 10 | Policy violation |
| `ERROR` | 20 | Scan, service, timeout, or decision verification failure |

A failed or cancelled analysis returns `ERROR`; it is never reported as a
policy `BLOCK`. HTTP/service failures, missing configuration, malformed
responses, and timeouts also fail closed with exit code 20. The client prints
the machine-readable decision JSON on success and a sanitized error code on
failure; it does not print bearer credentials or raw service error bodies.

For a local gate test, start the Compose environment, register the repository,
create a tenant policy and repository CI credential using the APIs above, and
generate a CycloneDX SBOM with Syft. Set the variables and token in the current
PowerShell session, then invoke the same client:

```powershell
syft scan dir:. --output cyclonedx-json="$PWD\sentinel-sbom.cdx.json"
$env:SENTINEL_URL = "http://localhost:8000"
$env:SENTINEL_REPOSITORY_ID = "<registered-repository-uuid>"
$env:SENTINEL_POLICY_ID = "<policy-uuid>"
$env:SENTINEL_TOKEN = "<one-time-ci-token>"
$env:SENTINEL_SBOM_PATH = "$PWD\sentinel-sbom.cdx.json"
$env:SENTINEL_COMMIT_SHA = (git rev-parse HEAD)
$env:SENTINEL_BRANCH = (git branch --show-current)
python examples\github-actions\sentinel_gate.py
```

The local example uses the same bounded submission, polling, and decision APIs
as the GitHub workflow. Delete the local environment variables when finished;
never place the token in source control or command history.

### GitHub Actions CI, release, and deployment

The repository workflows are split by responsibility:

| Workflow | Purpose |
| --- | --- |
| `backend-tests.yml` | Install pinned backend dependencies and run the backend test suite |
| `frontend-tests.yml` | Run frontend linting and the TypeScript production build |
| `migration-validation.yml` | Apply all Alembic migrations to PostgreSQL and check model drift |
| `docker-build.yml` | Build the production API, worker, and frontend image targets |
| `dependency-scan.yml` | Scan dependency manifests and lockfiles with the pinned worker's Trivy CLI |
| `secret-scan.yml` | Scan complete Git history with Gitleaks using redacted output |
| `container-scan.yml` | Scan exported production image archives with Trivy; no Docker socket is mounted into the scanner |
| `release-artifacts.yml` | Re-run all mandatory gates on a version tag, publish images to GHCR, and generate CycloneDX SBOM files |
| `artifact-signing.yml` | Keylessly Cosign-sign images and publish GitHub provenance and SBOM attestations |
| `deploy-compose.yml` | Verify a successful release's signatures and attestations, then deploy immutable digests over SSH |

The CI workflows run on pull requests and pushes to `main` and `dev`; they are
also reusable by the release workflow. Configure the backend, frontend,
migration, Docker build, dependency scan, secret scan, and container scan jobs
as required checks in branch protection or a ruleset. Select the corresponding
check names from GitHub's required-status-check picker. A release tag must match
`vMAJOR.MINOR.PATCH` (optional SemVer prerelease suffix is accepted; build
metadata is rejected because `+` is not valid in a Docker image tag).
The release workflow runs every required gate against the tagged commit before
publishing any image. A failed gate or signing/attestation step prevents the
release workflow from succeeding, so the deployment workflow will not run.
It also rejects tags whose commits are not reachable from `main` or `dev`;
protect version tags (for example with a `v*` tag ruleset) so untrusted users
cannot trigger a release from an arbitrary ref.

Release images are pushed as `ghcr.io/<owner>/<repository>-api`,
`-worker`, `-scanner`, `-scanner-runner`, `-scanner-egress-proxy`,
`-frontend`, and `-backup`, tagged with the release version. Their deployment
references use registry digests, not mutable tags. The release job also
uploads CycloneDX JSON SBOMs as a `release-sboms` workflow artifact with a
90-day retention period. The image-build workflow embeds a BuildKit SBOM
attestation; the signing workflow separately attaches GitHub SLSA provenance,
CycloneDX SBOM attestations, and keyless Cosign signatures to each image digest.

#### Production Compose-over-SSH setup

The deployment workflow runs only after a successful `Sentinel release
artifacts` workflow and targets the protected GitHub Environment named
`production`. Configure required reviewers on that environment if deployment
approval is required. Add these environment-level variables:

| Name | Value |
| --- | --- |
| `PRODUCTION_SSH_HOST` | DNS name or IP address of the production Compose host |
| `PRODUCTION_SSH_USER` | Dedicated deployment account |
| `PRODUCTION_DEPLOY_DIR` | Absolute deployment directory, for example `/opt/sentinel` |
| `PRODUCTION_SCANNER_ROOTLESS_DOCKER_SOCKET` | Dedicated rootless engine socket path, such as `/run/user/1001/docker.sock` |

Add these environment-level secrets:

| Name | Value |
| --- | --- |
| `PRODUCTION_SSH_PRIVATE_KEY` | Private key for the dedicated deployment account |
| `PRODUCTION_SSH_KNOWN_HOSTS` | Pre-verified SSH host key entry; do not generate trust with `ssh-keyscan` during deployment |

Provision `.env.production`, `.env.backup.production`, and `.env.scanner-engine`
on the host before the first deployment; the workflow deliberately does not
copy or print them. Keep the scanner allowlist and subnet identical between
the production and scanner-engine files. The deployment loads both production
files for Compose interpolation. Install Docker Engine and Docker Compose
plugin v2.24 or newer. Grant the deployment account only the access needed to
deploy the application, configure outbound access to GHCR, and arrange TLS
termination in front of `127.0.0.1:8080`. The workflow copies the Compose files,
verifies every release image before connecting, pulls the
scanner and signed proxy digests through the dedicated rootless daemon, starts
the proxy stack, then deploys exact application digests,
waits for API readiness, and logs out of GHCR on the host. Persistent volumes
are not removed. The SSH private key must be usable in non-interactive CI
(unencrypted, or issued specifically for this deployment); protect it with
environment approvals and rotate it regularly.
The deployment uses `compose.release.yaml` to disable host-side builds and
require digest-qualified image references; local production Compose instructions
continue to build from the checked-out source.

SSH deployment does not provide a GitHub OIDC exchange by itself. This target
therefore uses a protected-environment SSH key; keep it dedicated to this
deployment and rotate it. OIDC is used for artifact signing and attestations,
not for SSH authentication. Registry access uses the short-lived
`GITHUB_TOKEN`; grant the repository's Actions workflow access to the GHCR
packages. Do not expose production environment secrets to pull-request jobs.
The external TLS ingress must overwrite `X-Forwarded-For` with the connecting
client address, not append an untrusted client-supplied value. The frontend
proxy appends its peer address, and the API honors the forwarded address only
when its immediate peer is inside `SENTINEL_AUTH_TRUSTED_PROXY_CIDRS`.
Authentication rate limits use Redis: login defaults to 60 requests per trusted
client IP and 10 per normalized account per 15 minutes; registration defaults
to 30 per IP and 5 per account per hour. If Redis is unavailable, these public
endpoints fail closed with HTTP 503.

Artifact-attestation availability depends on GitHub's plan and repository
visibility. Public repositories publish attestations through Sigstore's public
instance and transparency log. Private repositories use GitHub's Sigstore
instance and do not publish attestations to the public transparency log.
Confirm that attestations and package permissions are enabled for the
repository or organization before releasing; if required signing or verification
is unavailable, release/deployment fails closed. These workflows do not require
GitHub Advanced Security for their Trivy or Gitleaks scans.

For local checks equivalent to the main CI jobs, run:

```powershell
Push-Location backend
python -m pip install -r requirements-dev.txt
python -m pytest -q
Pop-Location

Push-Location frontend
npm ci
npm run lint
npm run build
Pop-Location

docker build --pull --target api --file Dockerfile.backend --tag sentinel-api:ci .
docker build --pull --target worker --file Dockerfile.backend --tag sentinel-worker:ci .
docker build --pull --target production --file Dockerfile.frontend --tag sentinel-frontend:ci .
docker build --pull --target backup --file Dockerfile.backup --tag sentinel-backup:ci .
```

GitHub-hosted workflow execution requires pushing the workflow files to the
repository. Locally, use `actionlint` to validate workflow syntax and the
commands above to run the corresponding build and test jobs.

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

The backend tests mock Git, Syft, and Grype subprocesses. The Docker worker
image installs Syft v1.57.2 and Grype v0.122.1 from official release archives
and verifies their published SHA-256 values before extraction. Grype's
vulnerability database is cached only in its dedicated worker volume; the
normalized results and original scanner output are associated with the
immutable SBOM and scan job.

## Bounded performance and reliability smoke test

`backend/scripts/performance_smoke.py` measures concurrent scan-job API
submissions and concurrent duplicate creation against an empty, local
PostgreSQL database; transactional outbox dispatch through local
Redis/Dramatiq; duplicate message delivery; worker throughput with a
configurable synthetic no-op stage; simultaneous policy evaluations; database pool limits;
Redis dispatch failure recovery; expired worker-lease recovery; Syft SBOM
generation from a generated npm lockfile; SBOM and Grype-output normalization;
risk scoring; policy evaluation; database count-query latency; process CPU and
memory; and traced Python allocations during a separate SBOM parse. It does
not clone repositories, execute fixture content, persist fabricated findings,
or call external intelligence services. The Syft container has no network and
receives only a read-only mount of the generated lockfile fixture.

Use fresh, disposable local PostgreSQL and Redis containers rather than the
Compose development database or its volumes. From PowerShell at the repository
root:

```powershell
$runId = [Guid]::NewGuid().ToString("N").Substring(0, 8)
$postgresName = "sentinel-perf-postgres-$runId"
$redisName = "sentinel-perf-redis-$runId"
$env:SENTINEL_PERF_POSTGRES_PASSWORD = [Guid]::NewGuid().ToString("N")

$locationChanged = $false
try {
  docker run -d --rm --name $postgresName `
    -e POSTGRES_DB=sentinel_perf `
    -e POSTGRES_USER=sentinel_perf `
    -e "POSTGRES_PASSWORD=$env:SENTINEL_PERF_POSTGRES_PASSWORD" `
    -p 127.0.0.1::5432 --memory=1g --cpus=1 `
    postgres:16.8-alpine
  if ($LASTEXITCODE -ne 0) { throw "Disposable PostgreSQL failed to start" }
  docker run -d --rm --name $redisName `
    -p 127.0.0.1::6379 --memory=256m --cpus=0.5 `
    redis:7.4.2-alpine
  if ($LASTEXITCODE -ne 0) { throw "Disposable Redis failed to start" }

  $postgresReady = $false
  for ($attempt = 0; $attempt -lt 30; $attempt++) {
    docker exec $postgresName pg_isready -U sentinel_perf -d sentinel_perf
    if ($LASTEXITCODE -eq 0) { $postgresReady = $true; break }
    Start-Sleep -Seconds 1
  }
  if (-not $postgresReady) { throw "Disposable PostgreSQL did not become ready" }
  docker exec $redisName redis-cli ping
  if ($LASTEXITCODE -ne 0) { throw "Disposable Redis did not become ready" }

  $postgresPort = (docker port $postgresName 5432/tcp).Trim().Split(":")[-1]
  $redisPort = (docker port $redisName 6379/tcp).Trim().Split(":")[-1]
  $env:SENTINEL_PERF_DATABASE_URL = "postgresql+psycopg://sentinel_perf:$($env:SENTINEL_PERF_POSTGRES_PASSWORD)@127.0.0.1:$postgresPort/sentinel_perf"
  $env:SENTINEL_PERF_REDIS_URL = "redis://127.0.0.1:$redisPort/0"

  Push-Location backend
  $locationChanged = $true
  python scripts\performance_smoke.py `
    --database-url $env:SENTINEL_PERF_DATABASE_URL `
    --redis-url $env:SENTINEL_PERF_REDIS_URL `
    --repositories 2 --jobs-per-repository 2 `
    --components 500 --vulnerabilities 1000 `
    --concurrency 4 --policy-concurrency 4 `
    --worker-count 2 --stage-delay-ms 10
}
finally {
  if ($locationChanged) { Pop-Location }
  foreach ($containerName in @($postgresName, $redisName)) {
    $container = docker ps -aq --filter "name=^$containerName$"
    if ($container) { docker stop $containerName | Out-Null }
  }
  Remove-Item Env:\SENTINEL_PERF_POSTGRES_PASSWORD, Env:\SENTINEL_PERF_DATABASE_URL, Env:\SENTINEL_PERF_REDIS_URL -ErrorAction SilentlyContinue
}
```

The script refuses non-loopback endpoints, any PostgreSQL database not named
`sentinel_perf`, and databases that already contain tables. It creates and
drops only its tables. CLI options tune repositories, components, synthetic
vulnerabilities, concurrent submissions and policy evaluations, worker
threads, and stage delay; the script enforces upper bounds. The output is JSON and labels in-process API
latency, container startup time, synthetic worker timing, fixture-based
Grype-result normalization, and Python-process resource measurements
separately. Scanner, container, checkout, and host-network costs not listed as
measured must not be inferred from this smoke test. Run the focused failure and
recovery tests with `python -m pytest tests\test_scan_jobs.py
tests\test_scanner_adapters.py tests\test_security_intelligence.py
tests\test_policies.py`.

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
npm run lint
npm run build
Pop-Location
```

The Vite development server proxies `/api` and `/health` to
`http://localhost:8000` by default. Set `VITE_API_PROXY_TARGET` to override
the target.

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
