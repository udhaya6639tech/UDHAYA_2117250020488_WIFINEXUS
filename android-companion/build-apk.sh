#!/usr/bin/env bash
set -euo pipefail

ANDROID_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${ANDROID_DIR}/.." && pwd)"
SDK_ROOT="${ANDROID_HOME:-${HOME}/Android/Sdk}"
if [[ -d "${SDK_ROOT}/build-tools/35.0.0" ]]; then
    BUILD_TOOLS="${SDK_ROOT}/build-tools/35.0.0"
else
    BUILD_TOOLS="${SDK_ROOT}/build-tools/34.0.0"
fi
PLATFORM_JAR="${SDK_ROOT}/platforms/android-34/android.jar"

BUILD_OUT="${ANDROID_DIR}/build"
GEN_DIR="${BUILD_OUT}/gen"
OBJ_DIR="${BUILD_OUT}/obj"
RES_ZIP="${BUILD_OUT}/res.zip"
UNSIGNED_APK="${BUILD_OUT}/unsigned.apk"
ALIGNED_APK="${BUILD_OUT}/aligned.apk"
KEYSTORE="${ANDROID_DIR}/wifinexus-debug.keystore"
DELIVERABLES_APK="${PROJECT_DIR}/deliverables/android-apk/WIFINEXUS_Hotspot_Controller.apk"
DESKTOP_APK="${HOME}/Desktop/WIFINEXUS_Hotspot_Controller.apk"

if [[ ! -f "${PLATFORM_JAR}" || ! -x "${BUILD_TOOLS}/aapt2" ]]; then
    echo "ERROR: Android SDK 34 / build-tools 34.0.0 not found at ${SDK_ROOT}" >&2
    exit 1
fi

echo "==> Preparing Android resources & launcher icon..."
mkdir -p "${ANDROID_DIR}/src/main/res/mipmap-xxxhdpi" "${PROJECT_DIR}/deliverables/android-apk"
if [[ -f "${PROJECT_DIR}/resources/icons/wifinexus.png" ]]; then
    cp "${PROJECT_DIR}/resources/icons/wifinexus.png" "${ANDROID_DIR}/src/main/res/mipmap-xxxhdpi/ic_launcher.png"
fi

rm -rf "${BUILD_OUT}"
mkdir -p "${GEN_DIR}" "${OBJ_DIR}"

echo "==> Compiling Android resources with aapt2..."
"${BUILD_TOOLS}/aapt2" compile --dir "${ANDROID_DIR}/src/main/res" -o "${RES_ZIP}"

echo "==> Linking resources & generating R.java..."
"${BUILD_TOOLS}/aapt2" link \
    -I "${PLATFORM_JAR}" \
    --manifest "${ANDROID_DIR}/src/main/AndroidManifest.xml" \
    --java "${GEN_DIR}" \
    -o "${UNSIGNED_APK}" \
    "${RES_ZIP}"

echo "==> Compiling Java sources for Android API 34 (Java 8 bytecode for d8)..."
find "${ANDROID_DIR}/src/main/java" "${GEN_DIR}" -name "*.java" > "${BUILD_OUT}/sources.txt"
javac -source 8 -target 8 -Xlint:-options -classpath "${PLATFORM_JAR}" -d "${OBJ_DIR}" @"${BUILD_OUT}/sources.txt"

echo "==> Converting bytecode to Android DEX with d8..."
CLASS_FILES=()
while IFS= read -r -d '' f; do
    CLASS_FILES+=("$f")
done < <(find "${OBJ_DIR}" -name "*.class" -print0)

"${BUILD_TOOLS}/d8" \
    --min-api 26 \
    --lib "${PLATFORM_JAR}" \
    --output "${BUILD_OUT}" \
    "${CLASS_FILES[@]}"

echo "==> Packaging classes.dex into APK..."
(
    cd "${BUILD_OUT}"
    zip -q -u "${UNSIGNED_APK}" classes.dex
)

echo "==> Aligning APK with zipalign..."
"${BUILD_TOOLS}/zipalign" -f -p 4 "${UNSIGNED_APK}" "${ALIGNED_APK}"

KEYSTORE_PASS="${WIFINEXUS_KEYSTORE_PASS:-android-local-debug-key}"
if [[ ! -f "${KEYSTORE}" ]]; then
    echo "==> Generating local Android signing keystore..."
    keytool -genkeypair -v \
        -keystore "${KEYSTORE}" \
        -alias wifinexus \
        -keyalg RSA -keysize 2048 -validity 10000 \
        -storepass "${KEYSTORE_PASS}" -keypass "${KEYSTORE_PASS}" \
        -dname "CN=WIFINEXUS, OU=Security, O=WIFINEXUS, L=Local, ST=Local, C=IN" >/dev/null 2>&1
fi

echo "==> Signing APK with apksigner..."
"${BUILD_TOOLS}/apksigner" sign \
    --ks "${KEYSTORE}" \
    --ks-key-alias wifinexus \
    --ks-pass "pass:${KEYSTORE_PASS}" \
    --key-pass "pass:${KEYSTORE_PASS}" \
    --out "${DELIVERABLES_APK}" \
    "${ALIGNED_APK}"

echo "==> Verifying APK signature..."
"${BUILD_TOOLS}/apksigner" verify --verbose "${DELIVERABLES_APK}" | head -n 8

if [[ -d "${HOME}/Desktop" ]]; then
    cp "${DELIVERABLES_APK}" "${DESKTOP_APK}"
fi

echo "==> APK build complete!"
ls -lh "${DELIVERABLES_APK}" "${DESKTOP_APK}"
