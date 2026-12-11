#!/bin/sh
set -eu

test "$(id -u)" = "10001"
for secret in restic_password pgpass backend_credentials; do
    test -r "/run/secrets/$secret"
done

umask 077
cp /run/secrets/pgpass /tmp/pgpass-probe
chmod 600 /tmp/pgpass-probe
test "$(stat -c '%u:%a' /tmp/pgpass-probe)" = "10001:600"

row=$(PGPASSFILE=/tmp/pgpass-probe psql \
    --no-psqlrc \
    --tuples-only \
    --no-align \
    --set=ON_ERROR_STOP=1 \
    --dbname "$BACKUP_DATABASE_URL" \
    --command "SELECT record_key || '=' || record_value FROM backup_test_records WHERE record_key = 'fixture-001'")
test "$row" = "fixture-001=sentinel-disposable-backup-test"

printf '%s\n' \
    'UID=10001' \
    'SECRET_MOUNTS_READABLE=PASS' \
    'PGPASS_COPY_OWNER_MODE=10001:600' \
    'DB_FIXTURE_QUERY=PASS'
