#!/usr/bin/env bash
# Restores a timestamped WIFINEXUS MySQL backup (.sql.gz or .sql) into the local Docker MySQL container.
# Usage: ./restore-wifinexus-mysql.sh [path/to/backup.sql.gz]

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
mkdir -p "$PROJECT_DIR/logs"

TARGET_FILE="${1:-}"
if [ -z "$TARGET_FILE" ]; then
    TARGET_FILE="$(ls -1t "$BACKUP_DIR"/*.sql.gz "$BACKUP_DIR"/*.sql 2>/dev/null | head -n1 || true)"
fi

if [ -z "$TARGET_FILE" ] || [ ! -f "$TARGET_FILE" ]; then
    echo "ERROR: No backup file specified or found in $BACKUP_DIR" >&2
    exit 1
fi

DB_NAME="${DB_NAME:-wifinexus}"
DB_USERNAME="${DB_USERNAME:-wifinexus_user}"

echo "==> Restoring $TARGET_FILE into Docker MySQL database '$DB_NAME'..."
if [[ "$TARGET_FILE" == *.gz ]]; then
    if gunzip -c "$TARGET_FILE" | $DOCKER_CMD exec -i -e MYSQL_PWD="$DB_PASSWORD" wifinexus-mysql \
        mysql -h 127.0.0.1 -u "$DB_USERNAME" "$DB_NAME"; then
        echo "[$(date '+%Y-%m-%d %H:%M:%S')] [RESTORE] SUCCESS: Restored $TARGET_FILE into $DB_NAME" | tee -a "$LOG_FILE"
    else
        echo "[$(date '+%Y-%m-%d %H:%M:%S')] [RESTORE] FAILED: Error restoring $TARGET_FILE" | tee -a "$LOG_FILE" >&2
        exit 1
    fi
else
    if $DOCKER_CMD exec -i -e MYSQL_PWD="$DB_PASSWORD" wifinexus-mysql \
        mysql -h 127.0.0.1 -u "$DB_USERNAME" "$DB_NAME" < "$TARGET_FILE"; then
        echo "[$(date '+%Y-%m-%d %H:%M:%S')] [RESTORE] SUCCESS: Restored $TARGET_FILE into $DB_NAME" | tee -a "$LOG_FILE"
    else
        echo "[$(date '+%Y-%m-%d %H:%M:%S')] [RESTORE] FAILED: Error restoring $TARGET_FILE" | tee -a "$LOG_FILE" >&2
        exit 1
    fi
fi
