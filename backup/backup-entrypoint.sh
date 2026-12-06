#!/bin/sh
set -eu
umask 077
cp /run/secrets/restic_password /tmp/restic-password
cp /run/secrets/pgpass /tmp/pgpass
chmod 600 /tmp/restic-password /tmp/pgpass
exec python -m app.backup.cli "$@"
