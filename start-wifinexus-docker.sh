#!/usr/bin/env bash
set -euo pipefail
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"

if [ ! -f "$PROJECT_DIR/.env" ]; then
    echo "ERROR: $PROJECT_DIR/.env not found. Run ./install-wifinexus-docker.sh first (or copy .env.docker.example to .env)." >&2
    exit 1
fi

DOCKER_CMD="docker"
if ! docker info >/dev/null 2>&1; then
    DOCKER_CMD="sudo docker"
fi

mkdir -p "$PROJECT_DIR/backups/mysql" "$PROJECT_DIR/logs" "$PROJECT_DIR/docker/mysql/init"
echo "==> Starting WIFINEXUS Local Docker Stack (Java 21 + MySQL 8 + Monitor + Daily Backup)..."
$DOCKER_CMD compose -f "$PROJECT_DIR/compose.yaml" up -d --build
$DOCKER_CMD compose -f "$PROJECT_DIR/compose.yaml" ps
echo "==> Local Dashboard & REST API: http://127.0.0.1:8085/"
