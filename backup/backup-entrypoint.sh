#!/bin/sh
set -eu
umask 077

copy_secret() {
    name="$1"
    destination="$2"
    source="/run/secrets/$name"
    if [ ! -r "$source" ]; then
        echo "backup_secret_inaccessible: $name" >&2
        exit 1
    fi
    if ! cp "$source" "$destination" 2>/dev/null; then
        echo "backup_secret_copy_failed: $name" >&2
        exit 1
    fi
    if ! chmod 600 "$destination"; then
        echo "backup_secret_permissions_failed: $name" >&2
        exit 1
    fi
}

copy_secret restic_password /tmp/restic-password
copy_secret pgpass /tmp/pgpass
copy_secret backend_credentials /tmp/aws-credentials
exec python -m app.backup.cli "$@"
