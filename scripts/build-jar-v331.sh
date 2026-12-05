#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${ROOT_DIR}/out/v331"
DIST_DIR="${ROOT_DIR}/dist"
JAR_PATH="${DIST_DIR}/SmartVault-v3.3.1.jar"
rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}" "${DIST_DIR}"
javac --release 17 -d "${OUT_DIR}" \
  "${ROOT_DIR}"/v2-core/src/com/smartvault/v2/*.java \
  "${ROOT_DIR}"/v3-core/src/com/smartvault/v3/*.java
jar cfe "${JAR_PATH}" com.smartvault.v3.SmartVaultV331Window -C "${OUT_DIR}" .
echo "Built ${JAR_PATH}"
