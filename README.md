# Sentinel

Sentinel is an enterprise software supply-chain security and risk intelligence
platform. This repository currently contains the Phase 0 development foundation:
the API, frontend, PostgreSQL, Redis, a Dramatiq worker, and database migrations.
Scanning and security features are not implemented in this phase.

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
`migrate` service runs `alembic upgrade head` before the API and worker start.
The worker listens to the `default` Dramatiq queue; its `worker_probe` actor is
an infrastructure smoke-test actor, not a scan implementation.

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

For local backend execution, set `SENTINEL_DATABASE_URL` and
`SENTINEL_REDIS_URL` to services reachable from the host (for example,
`localhost` if PostgreSQL and Redis are port-forwarded). Then run:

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
`.env.example` to `.env` before starting. Never commit real credentials.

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
