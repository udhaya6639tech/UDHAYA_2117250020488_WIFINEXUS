#!/usr/bin/env bash
# WIFINEXUS Laptop-Side Secure Bridge Agent Launcher
# Connects physical ESP32 (TCP port 5000) and Ubuntu Nmap (hotspot LAN)
# OUTBOUND over HTTPS to your cloud-hosted WIFINEXUS Java backend.
#
# Usage:
#   export WIFINEXUS_CLOUD_URL="https://your-wifinexus-backend.up.railway.app"
#   export WIFINEXUS_BRIDGE_TOKEN="<same token set in Railway/Render>"
#   ./start-laptop-bridge.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
JAR_PATH="$SCRIPT_DIR/deliverables/runnable-jar/WIFINEXUS.jar"

if [[ -z "${WIFINEXUS_CLOUD_URL:-}" || -z "${WIFINEXUS_BRIDGE_TOKEN:-}" ]]; then
    echo "ERROR: Set WIFINEXUS_CLOUD_URL and WIFINEXUS_BRIDGE_TOKEN before running."
    echo ""
    echo "Example:"
    echo "  export WIFINEXUS_CLOUD_URL=\"https://wifinexus-backend.up.railway.app\""
    echo "  export WIFINEXUS_BRIDGE_TOKEN=\"<your-64-char-bridge-token>\""
    echo "  ./start-laptop-bridge.sh"
    exit 1
fi

if [[ ! -f "$JAR_PATH" ]]; then
    echo "ERROR: Runnable JAR not found at $JAR_PATH"
    exit 1
fi

echo "Starting WIFINEXUS Laptop Bridge Agent -> $WIFINEXUS_CLOUD_URL"
exec java -cp "$JAR_PATH:$SCRIPT_DIR/lib/*" com.wifinexus.Main --bridge
