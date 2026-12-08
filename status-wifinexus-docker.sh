#!/usr/bin/env bash
set -euo pipefail
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"

DOCKER_CMD="docker"
if ! docker info >/dev/null 2>&1; then
    DOCKER_CMD="sudo docker"
fi

echo "=== WIFINEXUS DOCKER CONTAINER STATUS ==="
$DOCKER_CMD compose -f "$PROJECT_DIR/compose.yaml" ps

echo ""
echo "=== LIVE BACKEND HEALTH (http://127.0.0.1:8085/api/health) ==="
if command -v curl >/dev/null 2>&1; then
    curl -fsS --max-time 8 http://127.0.0.1:8085/api/health || echo "BACKEND UNREACHABLE"
    echo ""
else
    python3 -c 'import urllib.request; print(urllib.request.urlopen("http://127.0.0.1:8085/api/health", timeout=8).read().decode())' 2>&1 || echo "BACKEND UNREACHABLE"
fi

echo ""
echo "=== LATEST MONITOR LOGS ==="
tail -n 10 "$PROJECT_DIR/logs/docker-monitor.log" 2>/dev/null || echo "(no monitor log yet)"

echo ""
echo "=== LATEST MYSQL BACKUPS ==="
ls -lh "$PROJECT_DIR/backups/mysql/" 2>/dev/null | tail -n 10 || echo "(no backups yet)"
