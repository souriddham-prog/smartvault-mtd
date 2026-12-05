#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${ROOT_DIR}/benchmarks/output"
mkdir -p "${OUT_DIR}"
if command -v "${CXX:-g++}" >/dev/null 2>&1; then COMPILER="$(command -v "${CXX:-g++}")"; elif command -v clang++ >/dev/null 2>&1; then COMPILER="$(command -v clang++)"; else echo "No C++20 compiler found" >&2; exit 1; fi
"${COMPILER}" -std=c++20 -O3 -Wall -Wextra -pthread "${ROOT_DIR}/benchmarks/cpp-attacker-sim/offline_attacker_v331.cpp" -o "${OUT_DIR}/offline_attacker_v331"
"${COMPILER}" -std=c++20 -O3 -Wall -Wextra -pthread "${ROOT_DIR}/benchmarks/cpp-attacker-sim/mem_scrubber_probe_v331.cpp" -o "${OUT_DIR}/mem_scrubber_probe_v331"
OFFLINE_REPORT="$("${OUT_DIR}/offline_attacker_v331")"
MEM_REPORT="$("${OUT_DIR}/mem_scrubber_probe_v331")"
{
  printf '# SmartVault v3.3.1 C++20 Evaluation Report\n\n%s\n\n---\n\n%s\n' "$OFFLINE_REPORT" "$MEM_REPORT"
} > "${OUT_DIR}/cpp_v331_eval_report.md"
cat "${OUT_DIR}/cpp_v331_eval_report.md"
echo "Saved report to ${OUT_DIR}/cpp_v331_eval_report.md"