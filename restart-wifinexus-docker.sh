#!/usr/bin/env bash
set -euo pipefail
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"

DOCKER_CMD="docker"
if ! docker info >/dev/null 2>&1; then
    DOCKER_CMD="sudo docker"
fi

echo "==> Restarting WIFINEXUS Local Docker Stack (preserving persistent MySQL data)..."
$DOCKER_CMD compose -f "$PROJECT_DIR/compose.yaml" restart
sleep 3
$DOCKER_CMD compose -f "$PROJECT_DIR/compose.yaml" ps
if command -v curl >/dev/null 2>&1; then
    curl -fsS --max-time 10 http://127.0.0.1:8085/api/health || echo "Backend is still initializing..."
    echo ""
fi
