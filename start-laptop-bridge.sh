#!/usr/bin/env bash
# WIFINEXUS Ubuntu Laptop Bridge Agent Launcher
# Connects physical ESP32 (TCP port 5000) and Ubuntu Nmap/ARP (30s hotspot LAN scan)
# to your local Docker WIFINEXUS Java 21 backend (http://127.0.0.1:8085 by default).
#
# Usage:
#   ./start-laptop-bridge.sh
#   (automatically reads WIFINEXUS_BRIDGE_TOKEN from .env if present)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "$SCRIPT_DIR/.env" ]]; then
    set -a
    # shellcheck disable=SC1091
    source "$SCRIPT_DIR/.env"
    set +a
fi

export WIFINEXUS_CLOUD_URL="${WIFINEXUS_CLOUD_URL:-http://127.0.0.1:8085}"

if [[ -f "$SCRIPT_DIR/WIFINEXUS.jar" ]]; then
    JAR_PATH="$SCRIPT_DIR/WIFINEXUS.jar"
elif [[ -f "$SCRIPT_DIR/deliverables/runnable-jar/WIFINEXUS.jar" ]]; then
    JAR_PATH="$SCRIPT_DIR/deliverables/runnable-jar/WIFINEXUS.jar"
else
    JAR_PATH="$SCRIPT_DIR/WIFINEXUS.jar"
fi

if [[ -z "${WIFINEXUS_BRIDGE_TOKEN:-}" ]]; then
    echo "ERROR: WIFINEXUS_BRIDGE_TOKEN is not set (configure it in .env or export it)."
    exit 1
fi

if [[ ! -f "$JAR_PATH" ]]; then
    echo "ERROR: Runnable JAR not found at $JAR_PATH (run ./build-jar.sh first)."
    exit 1
fi

echo "Starting WIFINEXUS Laptop Bridge Agent -> $WIFINEXUS_CLOUD_URL"
exec java -cp "$JAR_PATH:$SCRIPT_DIR/lib/*" com.wifinexus.Main --bridge
