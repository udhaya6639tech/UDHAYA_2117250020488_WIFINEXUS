#!/usr/bin/env bash
# WIFINEXUS Ubuntu Local Docker + MySQL 8 24/7 Setup & Installer
# - Installs Docker Engine & Compose plugin on Ubuntu if missing
# - Enables docker.service on Ubuntu boot (24/7 operation while host laptop is powered on)
# - Generates secure local .env credentials (chmod 600, never committed to git)
# - Exports existing local Ubuntu MySQL 'wifinexus' records into docker/mysql/init/ for automatic import
# - Builds and starts the local Docker Compose stack

set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"

echo "=================================================================="
echo " WIFINEXUS — Local Docker + Local MySQL 8 (24/7 Ubuntu Installer)"
echo "=================================================================="
echo "Note: Docker restarts containers automatically after crashes and"
echo "Ubuntu reboots, keeping the server running 24/7 while this laptop"
echo "is powered on (containers cannot run while the laptop is powered off)."
echo ""

# 1. Install Docker Engine + Compose plugin if not installed
if ! command -v docker >/dev/null 2>&1; then
    echo "==> Installing Docker Engine and Docker Compose plugin..."
    sudo apt-get update
    sudo apt-get install -y docker.io docker-compose-v2
fi

# 2. Enable Docker daemon to start automatically on Ubuntu boot
echo "==> Enabling Docker systemd service on boot..."
sudo systemctl enable --now docker

# 3. Grant current user docker group access (takes full effect on next login; we use sudo fallback if needed)
if ! groups "$USER" | grep -q '\bdocker\b'; then
    echo "==> Adding $USER to docker group..."
    sudo usermod -aG docker "$USER"
fi

# Determine docker command wrapper for this session
DOCKER_CMD="docker"
if ! docker info >/dev/null 2>&1; then
    DOCKER_CMD="sudo docker"
fi

# 4. Prepare local directories
mkdir -p "$PROJECT_DIR/backups/mysql" "$PROJECT_DIR/logs" "$PROJECT_DIR/docker/mysql/init"

# 5. Generate secure .env if missing (never overwrites existing .env)
if [ ! -f "$PROJECT_DIR/.env" ]; then
    echo "==> Generating secure .env with random local MySQL & Bridge credentials..."
    GEN_DB_PASS="$(openssl rand -hex 18)"
    GEN_ROOT_PASS="$(openssl rand -hex 20)"
    GEN_BRIDGE_TOKEN="$(openssl rand -hex 24)"
    cat > "$PROJECT_DIR/.env" <<EOF
DB_HOST=mysql
DB_PORT=3306
DB_NAME=wifinexus
DB_USERNAME=wifinexus_user
DB_PASSWORD=${GEN_DB_PASS}
MYSQL_ROOT_PASSWORD=${GEN_ROOT_PASS}
LOCAL_MYSQL_PORT=3307
WIFINEXUS_BRIDGE_TOKEN=${GEN_BRIDGE_TOKEN}
WIFINEXUS_CLOUD_MODE=false
WIFINEXUS_AUTO_SCAN_ENABLED=false
BACKUP_INTERVAL_SECONDS=86400
TZ=Asia/Kolkata
EOF
    chmod 600 "$PROJECT_DIR/.env"
    echo "==> Created $PROJECT_DIR/.env (mode 600, gitignored)."
else
    echo "==> Keeping existing $PROJECT_DIR/.env."
fi

# 6. Migrate existing local Ubuntu MySQL 'wifinexus' records into Docker init folder (if not already exported)
INIT_SQL="$PROJECT_DIR/docker/mysql/init/01-wifinexus-migrated.sql"
if [ ! -f "$INIT_SQL" ] && [ -f "$PROJECT_DIR/config.properties" ] && command -v mysqldump >/dev/null 2>&1; then
    HOST_DB_USER="$(grep -E '^db\.user=' "$PROJECT_DIR/config.properties" | head -n1 | cut -d'=' -f2- | tr -d '\r\n' || true)"
    HOST_DB_PASS="$(grep -E '^db\.password=' "$PROJECT_DIR/config.properties" | head -n1 | cut -d'=' -f2- | tr -d '\r\n' || true)"
    if [ -n "$HOST_DB_USER" ]; then
        echo "==> Exporting existing local Ubuntu MySQL 'wifinexus' database for Docker MySQL 8 import..."
        if MYSQL_PWD="$HOST_DB_PASS" mysqldump -h 127.0.0.1 -u "$HOST_DB_USER" \
            --single-transaction --routines --triggers --no-tablespaces --set-gtid-purged=OFF \
            wifinexus > "${INIT_SQL}.tmp" 2>/dev/null && [ -s "${INIT_SQL}.tmp" ]; then
            mv "${INIT_SQL}.tmp" "$INIT_SQL"
            chmod 600 "$INIT_SQL"
            echo "==> Exported existing MySQL records to $INIT_SQL ($(du -h "$INIT_SQL" | awk '{print $1}'))."
        else
            rm -f "${INIT_SQL}.tmp"
            echo "==> Skipping automatic host MySQL export (host MySQL unreachable or empty)."
        fi
    fi
fi

# 7. Also install optional systemd service for Ubuntu Laptop Hotspot Scanner/Bridge alongside Docker
echo "==> Starting WIFINEXUS Local Docker Stack..."
$DOCKER_CMD compose -f "$PROJECT_DIR/compose.yaml" up -d --build

echo ""
echo "==> Waiting for WIFINEXUS Backend + Local MySQL health checks..."
for i in $(seq 1 30); do
    if curl -fsS http://127.0.0.1:8085/api/health >/dev/null 2>&1; then
        echo ""
        echo "WIFINEXUS LOCAL DOCKER SERVER IS LIVE!"
        curl -fsS http://127.0.0.1:8085/api/health
        echo ""
        break
    fi
    sleep 2
done

$DOCKER_CMD compose -f "$PROJECT_DIR/compose.yaml" ps
echo ""
echo "Local Dashboard URL : http://127.0.0.1:8085/"
echo "Health Endpoint     : http://127.0.0.1:8085/api/health"
echo "ESP32 TCP Server    : 0.0.0.0:5000"
echo "Backup Directory    : $PROJECT_DIR/backups/mysql/"
echo "Monitor Log         : $PROJECT_DIR/logs/docker-monitor.log"
