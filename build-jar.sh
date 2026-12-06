#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_JAR="${PROJECT_DIR}/lib/mysql-connector-j-26.10.0.jar"
BUILD_TMP="${PROJECT_DIR}/build_jar_tmp"
OUT_DIR="${PROJECT_DIR}/deliverables/runnable-jar"
FINAL_JAR="${OUT_DIR}/WIFINEXUS.jar"
DESKTOP_DIR="${WIFINEXUS_DESKTOP_DIR:-${HOME}/Desktop/WIFINEXUS}"
ICON_SRC="${PROJECT_DIR}/resources/icons/wifinexus.png"

if [[ ! -f "${LIB_JAR}" ]]; then
    echo "ERROR: MySQL Connector JAR not found at ${LIB_JAR}" >&2
    exit 1
fi

echo "==> Cleaning temporary build directory..."
rm -rf "${BUILD_TMP}"
mkdir -p "${BUILD_TMP}" "${OUT_DIR}" "${PROJECT_DIR}/bin"

echo "==> Compiling Java sources (Java 21 compatible)..."
find "${PROJECT_DIR}/src" -name "*.java" > "${BUILD_TMP}/sources.txt"
javac --release 21 -cp "${LIB_JAR}" -d "${PROJECT_DIR}/bin" @"${BUILD_TMP}/sources.txt"

echo "==> Staging application classes and resources..."
cp -r "${PROJECT_DIR}/bin/." "${BUILD_TMP}/"
if [[ -d "${PROJECT_DIR}/resources" ]]; then
    cp -r "${PROJECT_DIR}/resources/." "${BUILD_TMP}/"
fi

echo "==> Unpacking MySQL Connector/J dependency into self-contained fat JAR..."
(
    cd "${BUILD_TMP}"
    jar xf "${LIB_JAR}"
    # Remove signature/index metadata from dependency JAR to avoid ClassLoader/Security issues
    rm -f META-INF/*.SF META-INF/*.DSA META-INF/*.RSA META-INF/INDEX.LIST META-INF/MANIFEST.MF
)

mkdir -p "${BUILD_TMP}/META-INF"
cat > "${BUILD_TMP}/META-INF/MANIFEST.MF" <<'EOF'
Manifest-Version: 1.0
Main-Class: com.wifinexus.Main
Implementation-Title: WIFINEXUS Corporate Wi-Fi Security System
Implementation-Version: 2.0.0
EOF

echo "==> Packaging runnable JAR: ${FINAL_JAR}..."
jar cfm "${FINAL_JAR}" "${BUILD_TMP}/META-INF/MANIFEST.MF" -C "${BUILD_TMP}" .
chmod 755 "${FINAL_JAR}"

# Copy configuration template, icon, and launcher script beside JAR
cp "${PROJECT_DIR}/config.properties.example" "${OUT_DIR}/config.properties.example"
if [[ -f "${ICON_SRC}" ]]; then
    cp "${ICON_SRC}" "${OUT_DIR}/wifinexus.png"
fi
if [[ -f "${PROJECT_DIR}/config.properties" ]]; then
    cp "${PROJECT_DIR}/config.properties" "${OUT_DIR}/config.properties"
    chmod 600 "${OUT_DIR}/config.properties"
fi

cat > "${OUT_DIR}/run-wifinexus.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"
JAVA_BIN="/usr/bin/java"
if [[ ! -x "${JAVA_BIN}" ]]; then
    JAVA_BIN="$(command -v java)"
fi
exec "${JAVA_BIN}" -jar "${SCRIPT_DIR}/WIFINEXUS.jar" "$@"
EOF
chmod 755 "${OUT_DIR}/run-wifinexus.sh"

# Sync latest build cleanly to Ubuntu Desktop folder (no backup copies)
if [[ -d "${HOME}/Desktop" ]]; then
    echo "==> Syncing latest build to Desktop folder: ${DESKTOP_DIR}..."
    mkdir -p "${DESKTOP_DIR}"
    cp "${FINAL_JAR}" "${DESKTOP_DIR}/WIFINEXUS.jar"
    chmod 755 "${DESKTOP_DIR}/WIFINEXUS.jar"
    cp "${OUT_DIR}/run-wifinexus.sh" "${DESKTOP_DIR}/run-wifinexus.sh"
    chmod 755 "${DESKTOP_DIR}/run-wifinexus.sh"
    cp "${OUT_DIR}/config.properties.example" "${DESKTOP_DIR}/config.properties.example"
    if [[ -f "${ICON_SRC}" ]]; then
        cp "${ICON_SRC}" "${DESKTOP_DIR}/wifinexus.png"
    fi
    if [[ -f "${PROJECT_DIR}/config.properties" && ! -f "${DESKTOP_DIR}/config.properties" ]]; then
        cp "${PROJECT_DIR}/config.properties" "${DESKTOP_DIR}/config.properties"
        chmod 600 "${DESKTOP_DIR}/config.properties"
    elif [[ -f "${DESKTOP_DIR}/config.properties" ]]; then
        chmod 600 "${DESKTOP_DIR}/config.properties"
    fi
fi

rm -rf "${BUILD_TMP}"

echo "==> Build & Desktop sync complete!"
ls -lh "${FINAL_JAR}"
