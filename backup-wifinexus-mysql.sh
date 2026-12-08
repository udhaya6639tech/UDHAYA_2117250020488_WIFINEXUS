#!/usr/bin/env bash
# Creates a timestamped gzipped backup of the local Docker MySQL 'wifinexus' database
# outside the MySQL container without ever overwriting existing backups.

set -euo pipefail
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"

if [ ! -f "$PROJECT_DIR/.env" ]; then
    echo "ERROR: .env not found in $PROJECT_DIR" >&2
    exit 1
fi
# shellcheck disable=SC1091
source "$PROJECT_DIR/.env"

DOCKER_CMD="docker"
if ! docker info >/dev/null 2>&1; then
    DOCKER_CMD="sudo docker"
fi

BACKUP_DIR="$PROJECT_DIR/backups/mysql"
LOG_FILE="$PROJECT_DIR/logs/mysql-backup.log"
mkdir -p "$BACKUP_DIR" "$PROJECT_DIR/logs"

TS="$(date '+%Y%m%d_%H%M%S')"
DB_NAME="${DB_NAME:-wifinexus}"
DB_USERNAME="${DB_USERNAME:-wifinexus_user}"
OUT_FILE="$BACKUP_DIR/${DB_NAME}_${TS}.sql.gz"
TMP_FILE="${OUT_FILE}.tmp"

echo "==> Backing up Docker MySQL database '$DB_NAME' to $OUT_FILE ..."
if $DOCKER_CMD exec -e MYSQL_PWD="$DB_PASSWORD" wifinexus-mysql \
    mysqldump -h 127.0.0.1 -u "$DB_USERNAME" \
    --single-transaction --routines --triggers --no-tablespaces "$DB_NAME" \
    | gzip -9 > "$TMP_FILE" && [ -s "$TMP_FILE" ]; then
    mv "$TMP_FILE" "$OUT_FILE"
    chmod 600 "$OUT_FILE"
    SIZE="$(du -h "$OUT_FILE" | awk '{print $1}')"
    MSG="[$(date '+%Y-%m-%d %H:%M:%S')] [BACKUP] SUCCESS: $OUT_FILE ($SIZE)"
    echo "$MSG" | tee -a "$LOG_FILE"
else
    rm -f "$TMP_FILE"
    MSG="[$(date '+%Y-%m-%d %H:%M:%S')] [BACKUP] FAILED: Could not dump $DB_NAME from container wifinexus-mysql"
    echo "$MSG" | tee -a "$LOG_FILE" >&2
    exit 1
fi
