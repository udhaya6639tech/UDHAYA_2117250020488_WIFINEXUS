#!/usr/bin/env bash
# WIFINEXUS Authoritative Atomic JAR Build Script
# Compiles Java sources in /home/udhayavasu/Desktop/WIFINEXUS/src (Java 21),
# stages a self-contained runnable JAR, verifies it BEFORE replacing the working
# WIFINEXUS.jar, and preserves the previous JAR if any step fails.
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_JAR="${PROJECT_DIR}/lib/mysql-connector-j-26.10.0.jar"
BUILD_TMP="${PROJECT_DIR}/build_jar_tmp"
STAGED_JAR="${PROJECT_DIR}/WIFINEXUS.jar.staging"
FINAL_JAR="${PROJECT_DIR}/WIFINEXUS.jar"
ICON_SRC="${PROJECT_DIR}/resources/icons/wifinexus.png"

cleanup() {
    rm -rf "${BUILD_TMP}" "${STAGED_JAR}"
}
trap cleanup EXIT

if [[ ! -f "${LIB_JAR}" ]]; then
    echo "ERROR: MySQL Connector JAR not found at ${LIB_JAR}" >&2
    exit 1
fi

echo "==> Project directory: ${PROJECT_DIR}"
echo "==> Cleaning temporary staging area..."
rm -rf "${BUILD_TMP}" "${STAGED_JAR}"
mkdir -p "${BUILD_TMP}" "${PROJECT_DIR}/bin"

echo "==> Compiling all Java sources (--release 21, UTF-8)..."
find "${PROJECT_DIR}/src" -name "*.java" | sort > "${BUILD_TMP}/sources.txt"
javac --release 21 -encoding UTF-8 -cp "${LIB_JAR}" -d "${PROJECT_DIR}/bin" @"${BUILD_TMP}/sources.txt"

echo "==> Copying compiled classes and resources..."
cp -r "${PROJECT_DIR}/bin/." "${BUILD_TMP}/"
if [[ -d "${PROJECT_DIR}/resources" ]]; then
    cp -r "${PROJECT_DIR}/resources/." "${PROJECT_DIR}/bin/"
    cp -r "${PROJECT_DIR}/resources/." "${BUILD_TMP}/"
fi

echo "==> Bundling MySQL Connector/J into self-contained fat JAR..."
(
    cd "${BUILD_TMP}"
    jar xf "${LIB_JAR}"
    rm -f META-INF/*.SF META-INF/*.DSA META-INF/*.RSA META-INF/INDEX.LIST META-INF/MANIFEST.MF
)

mkdir -p "${BUILD_TMP}/META-INF"
cat > "${BUILD_TMP}/META-INF/MANIFEST.MF" <<'EOF'
Manifest-Version: 1.0
Main-Class: com.wifinexus.Main
Implementation-Title: WIFINEXUS Corporate Wi-Fi Security System
Implementation-Version: 2.4.0
EOF

echo "==> Packaging staged JAR: ${STAGED_JAR}..."
jar cfm "${STAGED_JAR}" "${BUILD_TMP}/META-INF/MANIFEST.MF" -C "${BUILD_TMP}" .
chmod 755 "${STAGED_JAR}"

echo "==> Verifying staged JAR integrity before replacing WIFINEXUS.jar..."
jar tf "${STAGED_JAR}" | grep -q "^com/wifinexus/Main.class$"
jar tf "${STAGED_JAR}" | grep -q "^default-config.properties$"
jar tf "${STAGED_JAR}" | grep -q "^icons/wifinexus.png$"
jar tf "${STAGED_JAR}" | grep -q "^com/mysql/cj/jdbc/Driver.class$"

# Verify config loading & classloader smoke test from /tmp (proves CWD independence)
(
    cd /tmp
    java -Dwifinexus.config="${PROJECT_DIR}/config.properties" -cp "${STAGED_JAR}" com.wifinexus.database.DatabaseConnection
)

echo "==> Verification passed! Atomically installing new WIFINEXUS.jar..."
mv -f "${STAGED_JAR}" "${FINAL_JAR}"
chmod 755 "${FINAL_JAR}"

if [[ -f "${ICON_SRC}" ]]; then
    cp "${ICON_SRC}" "${PROJECT_DIR}/wifinexus.png"
fi
if [[ -f "${PROJECT_DIR}/config.properties" ]]; then
    chmod 600 "${PROJECT_DIR}/config.properties"
fi

echo "==> Build complete! Authoritative JAR updated:"
ls -lh "${FINAL_JAR}"
