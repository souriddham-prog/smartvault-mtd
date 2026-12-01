#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${ROOT_DIR}/benchmarks/output"
JAVA_OUT="${ROOT_DIR}/out/v3bench"
CPP_SRC="${ROOT_DIR}/benchmarks/cpp-attacker-sim/attacker_sim.cpp"
CPP_BIN="${OUT_DIR}/attacker_sim"
TRACE_FILE="${OUT_DIR}/attack_traces.tsv"

mkdir -p "${OUT_DIR}" "${JAVA_OUT}"

if [ ! -f "${TRACE_FILE}" ]; then
    if command -v "${CXX:-g++}" >/dev/null 2>&1; then
        COMPILER="$(command -v "${CXX:-g++}")"
    elif command -v clang++ >/dev/null 2>&1; then
        COMPILER="$(command -v clang++)"
    else
        echo "Error: attack_traces.tsv missing and neither g++ nor clang++ found in PATH." >&2
        exit 1
    fi
    "${COMPILER}" -O3 -std=c++17 -pthread "${CPP_SRC}" -o "${CPP_BIN}"
    "${CPP_BIN}" --out-dir "${OUT_DIR}" >/dev/null
fi

javac --release 17 -d "${JAVA_OUT}" \
    "${ROOT_DIR}"/v2-core/src/com/smartvault/v2/*.java \
    "${ROOT_DIR}"/v3-core/src/com/smartvault/v3/*.java \
    "${ROOT_DIR}/benchmarks/java-eval/V3VsV2ClassifierBenchmark.java"

java -cp "${JAVA_OUT}" V3VsV2ClassifierBenchmark "${TRACE_FILE}"
