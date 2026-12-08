#!/usr/bin/env bash
set -euo pipefail
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"

DOCKER_CMD="docker"
if ! docker info >/dev/null 2>&1; then
    DOCKER_CMD="sudo docker"
fi

echo "==> Gracefully stopping WIFINEXUS Docker containers (preserving wifinexus_mysql_data volume)..."
$DOCKER_CMD compose -f "$PROJECT_DIR/compose.yaml" stop
echo "==> Containers stopped. Persistent MySQL volume 'wifinexus_mysql_data' is intact."
