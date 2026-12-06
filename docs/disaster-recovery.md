# Sentinel backup and recovery

The production overlay runs a dedicated, unprivileged backup container. It uses
PostgreSQL `pg_dump` custom format and Restic 0.19.1 to write one encrypted,
off-host snapshot containing the database dump, a SHA-256 manifest, and the
SBOM artifact volume. It does not mount the Docker socket or share application
credentials. The repository must use a remote Restic backend; local filesystem
repositories are rejected by the production configuration.

## Configure the backup destination

1. Provision an off-host S3-compatible bucket with a dedicated identity that
   can list, read, write, and delete objects only below this Sentinel backup
   prefix. Enable bucket versioning and provider-side access logging.
2. Generate a high-entropy Restic repository password and store it in a
   password manager and `/etc/sentinel/backup/restic-password`. Losing this
   password makes the encrypted snapshots unrecoverable.
3. Create `/etc/sentinel/backup/aws-credentials` in AWS shared-credentials
   format, using the dedicated backup identity. Create
   `/etc/sentinel/backup/pgpass` for the backup database role. Restrict all
   three files to the deployment operator (`chmod 600`).
4. Create `.env.backup.production` from
   `.env.backup.production.example`. Set the remote repository, database URL,
   retention, integrity sampling, and absolute secret file paths. Keep this
   file separate from `.env.production`, exclude it from source control, and
   restrict its permissions.

The database URL must not contain a password. The `pgpass` file format is:

```text
postgres:5432:sentinel:sentinel_backup:<password>
```

Create the backup role and set its password interactively with `\password` so
the secret is not present in shell history or a logged SQL command. Use the
same high-entropy password in the protected `pgpass` file. Grant the role
connection and read access without granting it ownership or write access:

```psql
CREATE ROLE sentinel_backup LOGIN;
\password sentinel_backup
GRANT CONNECT ON DATABASE sentinel TO sentinel_backup;
GRANT pg_read_all_data TO sentinel_backup;
```

Validate that `pg_dump` can read every schema used by Sentinel before enabling
the schedule.
The same remote object-store identity is mounted only in the backup container.

## Initialize and run scheduled backups

The following commands are run from the repository root on the production
host. The Compose interpolation files are separate from the services' env
files:

```sh
docker compose \
  --env-file .env.production \
  --env-file .env.backup.production \
  -f compose.yaml -f compose.production.yaml run --rm backup init

docker compose \
  --env-file .env.production \
  --env-file .env.backup.production \
  -f compose.yaml -f compose.production.yaml up -d
```

The backup service runs a backup immediately, then repeats every
`BACKUP_INTERVAL_SECONDS` (default 86,400). It samples 10% of Restic data packs
after a successful backup by default. Retention is applied only to snapshots
tagged `sentinel`, after backup and integrity-check commands succeed:

- `BACKUP_KEEP_DAILY` (default 7)
- `BACKUP_KEEP_WEEKLY` (default 4)
- `BACKUP_KEEP_MONTHLY` (default 12)
- `BACKUP_INTEGRITY_CHECK_PERCENT` (1-100; 100 reads all data)
- `BACKUP_COMMAND_TIMEOUT_SECONDS` (default 14,400 seconds)
- `BACKUP_RETRY_ATTEMPTS` (default 3 per scheduled run)

Inspect status without printing credentials:

```sh
docker compose \
  --env-file .env.production \
  --env-file .env.backup.production \
  -f compose.yaml -f compose.production.yaml logs --tail=100 backup

docker compose \
  --env-file .env.production \
  --env-file .env.backup.production \
  -f compose.yaml -f compose.production.yaml exec backup \
  python -m app.backup.cli verify
```

The scheduled service emits structured success/failure events. A non-zero
`pg_dump`, Restic backup, integrity-check, or retention result is reported as a
failed backup; it does not report success or silently continue the same
operation. The container uses an 8 GiB private tmpfs for the transient database
dump, so deployments whose dump exceeds that capacity must adjust the tmpfs and
memory limits before enabling the service. The transient dump is removed after
the operation.

## Restore to a disposable environment

Never point restore commands at the production database or artifact volume.
Restore always writes files to a caller-provided empty directory and verifies
the full Restic repository plus the manifest hashes before returning success.
On the production host, create a dedicated empty directory owned by UID 10001,
then run:

```sh
install -d -o 10001 -g 10001 /srv/sentinel-restore-test
docker compose \
  --env-file .env.production \
  --env-file .env.backup.production \
  -f compose.yaml -f compose.production.yaml run --rm \
  -v /srv/sentinel-restore-test:/restore \
  backup restore <restic-snapshot-id> /restore
```

The directory contains the custom-format `database.dump` and
`var/lib/sentinel/artifacts`. The restore command checks the database dump and
every restored SBOM against the encrypted snapshot manifest. Then use an isolated PostgreSQL container and a disposable volume/network to
restore the dump with the `pg_restore` client from the same backup image. The
backup image's PostgreSQL client version must be at least as new as the
`pg_dump` archive format. The backup image includes PostgreSQL 16 client tools to match
the default PostgreSQL 16 server image; it can connect to the target PostgreSQL
service:

```sh
docker compose \
  --env-file .env.production \
  --env-file .env.backup.production \
  -f compose.yaml -f compose.production.yaml run --rm \
  -v /etc/sentinel/restore/pgpass:/tmp/restore-pgpass:ro \
  -e PGPASSFILE=/tmp/restore-pgpass \
  --entrypoint pg_restore backup \
  --no-owner --no-acl --exit-on-error \
  -h <isolated-postgres-host> -U <isolated-restore-role> \
  -d sentinel <restored-dump-path>
```

Do not connect the restore target to the production network or reuse the
production PostgreSQL volume. Validate database rows and the artifact directory
refer to matching artifact keys and SHA-256 digests before treating the restore
as verified.

Retain the isolated restore evidence (snapshot ID, Restic check output,
`pg_restore` exit code, table-count checks, and artifact digest checks) with
the deployment records. Schedule regular restore drills; a successful backup
exit alone is not proof of recoverability.

## Recovery limitations

- Restic protects confidentiality and integrity of stored snapshots, but the
  backup credential files, password manager, and object-store account must be
  protected independently.
- The database dump and SBOMs are logically consistent at each file's capture
  point. The dump is taken before the immutable artifact tree is read. A restore
  validates that all manifest-listed artifacts are present and unchanged;
  concurrent artifact deletion or corruption fails validation rather than
  claiming recovery.
- The backup includes the Sentinel database and SBOM artifact volume, not
  Redis queues, scanner caches, application images, or operator-managed
  deployment secrets. Redis queue state is reconstructed from durable database
  outbox records.
- `RESTIC_REPOSITORY` must point to a separately administered off-host backend.
  The application does not create buckets, provision IAM, or configure
  provider-side retention.
