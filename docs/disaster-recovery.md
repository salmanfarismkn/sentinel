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
   `/etc/sentinel/backup/pgpass` for the backup database role. The production
   backup process runs as UID/GID 10001. For Linux file-backed Compose secrets,
   set the host files to owner UID 10001 and mode 0600; Compose's local file
   secret source is a bind mount and does not remap file ownership. For example,
   after securely creating the files:

   ```sh
   chown 10001:10001 /etc/sentinel/backup/restic-password \
     /etc/sentinel/backup/aws-credentials /etc/sentinel/backup/pgpass
   chmod 600 /etc/sentinel/backup/restic-password \
     /etc/sentinel/backup/aws-credentials /etc/sentinel/backup/pgpass
   ```

   This keeps credentials unreadable to group and other users while allowing
   the unprivileged backup UID to read them. The entrypoint checks access by
   secret name without printing contents, then copies the three files to
   private `/tmp` files with mode 0600. Validate these permissions in the
   target Linux/Docker environment before enabling backups.
4. Create `.env.backup.production` from
   `.env.backup.production.example`. Set the remote repository, database URL,
   retention, integrity sampling, and absolute secret file paths. Keep this
   file separate from `.env.production`, exclude it from source control, and
   restrict its permissions.

### Backblaze B2 S3-compatible configuration

Set `RESTIC_REPOSITORY` to the bucket's S3-compatible HTTPS endpoint, bucket,
and a dedicated repository prefix:

```text
s3:https://<bucket-region-s3-endpoint>/<bucket-name>/<repository-prefix>
```

Obtain the exact endpoint and region from the bucket's Backblaze details; the
endpoint and `AWS_REGION` must refer to the same bucket region. The repository
must use the S3-compatible API endpoint, not the native B2 API endpoint. Keep
the bucket private and use an application key scoped to this bucket/prefix.
Retention needs delete permission for objects in the repository prefix.

The credentials file referenced by `BACKUP_BACKEND_CREDENTIALS_FILE` must be
in AWS shared-credentials INI format with the default profile:

```ini
[default]
aws_access_key_id=<B2-application-key-id>
aws_secret_access_key=<B2-application-key>
```

Do not put those values in either environment file. Compose reads
`BACKUP_BACKEND_CREDENTIALS_FILE` as the host-side secret source, mounts it as
the `backend_credentials` Docker secret, and the entrypoint copies it to
`/tmp/aws-credentials`. Compose sets `AWS_SHARED_CREDENTIALS_FILE` to that
container path; setting `AWS_SHARED_CREDENTIALS_FILE` to a host path does not
select the secret source. `AWS_PROFILE` is not forwarded to Restic, so use the
`[default]` profile. Likewise, `BACKUP_PROVIDER`, `S3_BUCKET`, `S3_REGION`,
`S3_ENDPOINT`, and `BACKUP_PREFIX` are not consumed by the current backup
implementation; compose their values into `RESTIC_REPOSITORY` and
`AWS_REGION` instead.

`AWS_REGION` should contain the bucket's region identifier. The backup code
forwards both `AWS_REGION` and `AWS_DEFAULT_REGION` when set. Production and
isolated test Compose map `AWS_DEFAULT_REGION` from `AWS_REGION` so Restic
receives the bucket's signing region. Use the region verified in the Backblaze
bucket details rather than relying on a machine-wide AWS default.

Set `BACKUP_EGRESS_ALLOWED_HOST` to the exact hostname in
`RESTIC_REPOSITORY`, without a scheme, port, or path. The current egress proxy
accepts only HTTPS CONNECT requests to that B2 S3 endpoint on port 443 and
rejects resolutions to non-public IP addresses. The backup container reaches
the proxy over an internal network; only the proxy is attached to the
external-egress bridge. The proxy receives the repository URI and endpoint
hostname, but no Restic, PostgreSQL, or B2 credentials. Do not attach the
backup container directly to the external bridge.

### Database URL and Compose environment

The database URL must not contain a password. The `pgpass` file format is:

```text
<host>:<port>:<database>:<user>:<password>
```

`BACKUP_DATABASE_URL` must be a PostgreSQL URL with a host and without an
embedded password, for example the form
`postgresql://<user>@<host>:<port>/<database>`. The host, database, and user
must match a `pgpass` entry. For an isolated backup test, both must refer to
the disposable PostgreSQL instance, not the production database.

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

When using the production Compose overlay, `.env.production` is also required:
the overlay interpolates `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`,
`REDIS_PASSWORD`, `SENTINEL_DATABASE_URL`, `SENTINEL_REDIS_URL`,
`SENTINEL_JWT_SECRET_KEY`, `SENTINEL_GITHUB_TOKEN_ENCRYPTION_KEY`, and
`SENTINEL_GITHUB_WEBHOOK_SECRET`, and several services declare that env file as
required. Copy `.env.production.example` and configure those values only for
the intended deployment. An isolated backup test can avoid loading production
configuration only when it uses a separate Compose definition or container
invocation that supplies the backup settings and connects solely to its
disposable database.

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

- `BACKUP_RETENTION_ENABLED` (`true` by default; accepts only `true` or
  `false`). Keep it enabled for production and scheduled backups. If absent,
  retention remains enabled. When a backup completes, its JSON report and
  status record include `retention_executed`.
- `BACKUP_KEEP_DAILY` (default 7)
- `BACKUP_KEEP_WEEKLY` (default 4)
- `BACKUP_KEEP_MONTHLY` (default 12)
- `BACKUP_INTEGRITY_CHECK_PERCENT` (1-100; 100 reads all data)
- `BACKUP_HEALTH_GRACE_SECONDS` (default 3,600)
- `BACKUP_STATUS_FILE` (default `/var/lib/sentinel/backup-state/status.json`)
- `BACKUP_COMMAND_TIMEOUT_SECONDS` (default 14,400 seconds)
- `BACKUP_RETRY_ATTEMPTS` (default 3 per scheduled run)

The production backup container uses `/tmp` for `HOME` and
`RESTIC_CACHE_DIR`; its root filesystem remains read-only. B2 access goes
through the dedicated `backup-egress-proxy` service, which is the only backup
component attached to the external bridge.

Before each backup, preflight validates configuration and secret readability,
checks that Restic is installed and the staging/status directories are
writable, authenticates to the configured Restic repository by listing
snapshots, and runs an authenticated `SELECT 1` against PostgreSQL. Failures
are reported with an operation and category (`configuration`,
`authentication`, `connectivity`, or `execution`); command output and secret
contents are not logged. `preflight` runs the same checks without writing a
backup.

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

docker compose \
  --env-file .env.production \
  --env-file .env.backup.production \
  -f compose.yaml -f compose.production.yaml exec backup \
  python -m app.backup.cli status
```

The status command reports the last successful timestamp, last backup ID,
actual Restic snapshot ID, consecutive failures, and whether the last run
missed its schedule. These values are written atomically to the persistent
`backup_state` volume. The backup container's health check becomes unhealthy
before the first successful backup, after a failed attempt, after a stale
in-progress attempt, or when the last success exceeds the configured interval
plus grace period. Monitor Docker health and backup logs to alert operators;
Compose health status alone does not deliver an alert.

Each successful Restic snapshot contains the Sentinel backup ID in its
manifest and a `sentinel-backup-id:<id>` Restic tag. The success status/log
records both this ID and Restic's actual full snapshot ID. Use the Restic
snapshot ID with the restore command; do not substitute the Sentinel backup ID.
A non-zero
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

The directory contains the custom-format
`tmp/sentinel-backup-staging/database.dump` and
`var/lib/sentinel/artifacts`. The restore command checks the database dump and
every restored SBOM against the encrypted snapshot manifest. Use the dump at
`/restore/tmp/sentinel-backup-staging/database.dump` for the PostgreSQL restore
below. Then use an isolated PostgreSQL container and a disposable volume/network to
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
  -v /srv/sentinel-restore-test:/restore:ro \
  -v /etc/sentinel/restore/pgpass:/tmp/restore-pgpass:ro \
  -e PGPASSFILE=/tmp/restore-pgpass \
  --entrypoint pg_restore backup \
  --no-owner --no-acl --exit-on-error \
  -h <isolated-postgres-host> -U <isolated-restore-role> \
  -d sentinel /restore/tmp/sentinel-backup-staging/database.dump
```

Do not connect the restore target to the production network or reuse the
production PostgreSQL volume. Validate database rows and the artifact directory
refer to matching artifact keys and SHA-256 digests before treating the restore
as verified.

Retain the isolated restore evidence (snapshot ID, Restic check output,
`pg_restore` exit code, table-count checks, and artifact digest checks) with
the deployment records. Schedule regular restore drills; a successful backup
exit alone is not proof of recoverability.

## Isolated local backup test

`compose.backup-test.yaml` is separate from the production overlay and defines
only `postgres-test` and `backup-test`. PostgreSQL stores its data in a
container tmpfs, publishes no host port, and loads the small known dataset from
`backup/test-fixtures/init.sql`. The artifact directory contains a static
CycloneDX fixture for backup/restore integrity testing; it is not scanner output.
The test network is Docker-internal, so neither service has outbound access to
Backblaze or the production services. The backup container runs as UID/GID
10001 and defaults to the read-only `status` command, not the scheduler or
backup command.

Copy `.env.backup.test.example` to `.env.backup.test`; `.gitignore` excludes the
copied file. Configure a dedicated B2 test repository/region and paths to
separate test secrets. Use a separate B2 application key restricted to the test
bucket; the repository allowlist does not establish key identity. The pgpass
entry must match the test DB connection:

```text
postgres-test:5432:sentinel_backup_test:sentinel_backup_test:<test-password>
```

The password in that entry must match the file referenced by
`BACKUP_TEST_POSTGRES_PASSWORD_FILE`. Do not reuse the production pgpass,
Restic password, or B2 credentials. The backup service mounts only its Restic
password, pgpass, and B2 credentials; the PostgreSQL service mounts only the
disposable database password.

The test environment file contains paths and non-secret settings only. Use
these entries and formats; do not put credential contents in the file:

```dotenv
RESTIC_REPOSITORY=s3:https://<bucket-region-s3-endpoint>/<bucket-name>/<dedicated-test-prefix>
BACKUP_ISOLATED_TEST_REPOSITORY=<exact-same-RESTIC_REPOSITORY-value>
BACKUP_EGRESS_ALLOWED_HOST=<exact-s3-endpoint-hostname>
AWS_REGION=<bucket-region>
BACKUP_DATABASE_URL=postgresql://sentinel_backup_test@postgres-test:5432/sentinel_backup_test
RESTIC_PASSWORD_SECRET_FILE=<absolute-host-path-to-test-Restic-password-file>
BACKUP_PGPASS_SECRET_FILE=<absolute-host-path-to-test-pgpass-file>
BACKUP_BACKEND_CREDENTIALS_FILE=<absolute-host-path-to-test-AWS-credentials-file>
BACKUP_TEST_POSTGRES_PASSWORD_FILE=<absolute-host-path-to-disposable-PostgreSQL-password-file>
```

For B2, use the bucket's S3 endpoint and matching region in the repository URL
and `AWS_REGION`. The credentials file must use an `[default]` profile and
remain a host-side secret file readable by the Compose secret mechanism; do not
make it world-readable. `BACKUP_DATABASE_URL` is intentionally constrained in
isolated test mode to the exact disposable `postgres-test` host, database,
user, and port. The configured repository must exactly match
`BACKUP_ISOLATED_TEST_REPOSITORY`; this catches mismatched repository settings,
but does not prove that the mounted key is test-scoped. The test service explicitly sets
`BACKUP_RETENTION_ENABLED=false`; its report must show
`"retention_executed": false`. Normal production configuration defaults to
retention enabled.

The base test Compose configuration is internal-only and cannot reach B2. The
separate `compose.backup-test.egress.yaml` overlay is an explicit opt-in that
adds an internal proxy network and a non-internal bridge only to
`backup-egress-proxy`; `backup-test` reaches B2 only through the proxy, while
`postgres-test` remains attached solely to the internal test network. The
proxy allows only the configured B2 hostname on port 443 and receives no
secrets. The overlay does not add production services or credentials, change
the default `status` command, or enable scheduled execution. Review the merged
configuration before using the overlay:

The test backup service keeps its root filesystem read-only and uses the
existing `/tmp` tmpfs for `HOME` and `RESTIC_CACHE_DIR`. The backup CLI creates
and checks the cache directory before passing it to each Restic subprocess.

```sh
docker compose --project-name sentinel-backup-test \
  --env-file .env.backup.test \
  -f compose.backup-test.yaml -f compose.backup-test.egress.yaml config
```

The overlay only enables the allowlisted proxy; it does not itself run Restic
or authorize a remote operation. Use the base file alone for local checks below.

After creating the test-only secret files and filling the ignored
`.env.backup.test`, run only the local checks below:

```sh
docker compose --project-name sentinel-backup-test \
  --env-file .env.backup.test -f compose.backup-test.yaml \
  up -d postgres-test

docker compose --project-name sentinel-backup-test \
  --env-file .env.backup.test -f compose.backup-test.yaml \
  run --rm --no-deps --entrypoint /bin/sh \
  backup-test /opt/backup-test-probe.sh

docker compose --project-name sentinel-backup-test \
  --env-file .env.backup.test -f compose.backup-test.yaml \
  run --rm --no-deps backup-test status

docker compose --project-name sentinel-backup-test \
  --env-file .env.backup.test -f compose.backup-test.yaml \
  down --remove-orphans
```

The probe checks UID 10001, readability of the three backup secret mounts,
owner/mode of a private pgpass copy, and a query of the known fixture row. The
status command exercises the existing secret-copy entrypoint without invoking
Restic. Stopping the Compose project removes the PostgreSQL container and its
tmpfs database.

The test Compose file does not use `.env.production`, does not define or start
the production PostgreSQL/Redis/API/worker services, and pins image pulling to
`never`. The local `sentinel-backup:rc7` image must already be present; the
test service and proxy bind-mount the current backup Python package from the
workspace. The backup container has no direct external network; only the
proxy's separate bridge provides egress, and it allows only the configured B2
hostname on port 443. Do not change that network or run the `backup`/`preflight`
command with the base file alone. Remote test operations require the overlay,
the exact repository allowlist, and a test-scoped B2 key.

## Recovery limitations

- Restic protects confidentiality and integrity of stored snapshots, but the
  backup credential files, password manager, and object-store account must be
  protected independently.
- The operational status volume is local to the Docker host. It helps expose
  last success and failure streaks while that host is available; remote Restic
  snapshots and their embedded manifests/tags remain the recovery source if
  the host is lost.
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
