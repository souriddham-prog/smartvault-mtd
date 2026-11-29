#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${ROOT_DIR}/benchmarks/output"
JAVA_OUT="${ROOT_DIR}/out/bench"
CPP_SRC="${ROOT_DIR}/benchmarks/cpp-attacker-sim/attacker_sim.cpp"
CPP_BIN="${OUT_DIR}/attacker_sim"
REPORT_PATH="${OUT_DIR}/benchmark_report.md"

mkdir -p "${OUT_DIR}" "${JAVA_OUT}"

if command -v "${CXX:-g++}" >/dev/null 2>&1; then
    COMPILER="$(command -v "${CXX:-g++}")"
elif command -v clang++ >/dev/null 2>&1; then
    COMPILER="$(command -v clang++)"
else
    echo "Error: Neither g++ nor clang++ was found in PATH." >&2
    exit 1
fi

"${COMPILER}" -O3 -std=c++17 -pthread "${CPP_SRC}" -o "${CPP_BIN}"
CPP_REPORT="$("${CPP_BIN}" --out-dir "${OUT_DIR}")"

javac --release 17 -d "${JAVA_OUT}" \
    "${ROOT_DIR}/v2-core/src/com/smartvault/v2/MarkovSequenceAnalyzer.java" \
    "${ROOT_DIR}/benchmarks/java-eval/ClassifierBenchmark.java"

JAVA_REPORT="$(java -cp "${JAVA_OUT}" ClassifierBenchmark "${OUT_DIR}/attack_traces.tsv")"

cat > "${REPORT_PATH}" <<EOF
# SmartVault v2.2.0 Benchmark Report

${CPP_REPORT}

---

${JAVA_REPORT}
EOF

cat "${REPORT_PATH}"
echo ""
echo "Saved report to ${REPORT_PATH}"
