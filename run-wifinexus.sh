#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"
JAVA_BIN="/usr/lib/jvm/java-21-openjdk-amd64/bin/java"
if [[ ! -x "${JAVA_BIN}" ]]; then
    JAVA_BIN="$(command -v java)"
fi
exec "${JAVA_BIN}" -Dwifinexus.config="${SCRIPT_DIR}/config.properties" -jar "${SCRIPT_DIR}/WIFINEXUS.jar" "$@"
