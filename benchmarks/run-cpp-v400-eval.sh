#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${ROOT_DIR}/benchmarks/output"
SINGLE_FIXTURE="${ROOT_DIR}/benchmarks/fixtures/v400_single_header.bin"
DUAL_FIXTURE="${ROOT_DIR}/benchmarks/fixtures/v400_dual_header.bin"
for fixture in "${SINGLE_FIXTURE}" "${DUAL_FIXTURE}"; do
  [[ -f "${fixture}" ]] || { echo "Required Java v4.0.0 header fixture missing: ${fixture}" >&2; exit 2; }
done
mkdir -p "${OUT_DIR}"
if command -v "${CXX:-g++}" >/dev/null 2>&1; then COMPILER="$(command -v "${CXX:-g++}")"; elif command -v clang++ >/dev/null 2>&1; then COMPILER="$(command -v clang++)"; else echo "No C++20 compiler found" >&2; exit 1; fi
"${COMPILER}" -std=c++20 -O3 -Wall -Wextra -pthread "${ROOT_DIR}/benchmarks/cpp-attacker-sim/offline_attacker_v400.cpp" -o "${OUT_DIR}/offline_attacker_v400"
"${COMPILER}" -std=c++20 -O3 -Wall -Wextra -pthread "${ROOT_DIR}/benchmarks/cpp-attacker-sim/mem_scrubber_probe_v400.cpp" -o "${OUT_DIR}/mem_scrubber_probe_v400"
OFFLINE_REPORT="$("${OUT_DIR}/offline_attacker_v400" "${SINGLE_FIXTURE}" "${DUAL_FIXTURE}")"
MEM_REPORT="$("${OUT_DIR}/mem_scrubber_probe_v400")"
{
  printf '# SmartVault v4.0.0 C++20 Evaluation Report\n\n%s\n\n---\n\n%s\n' "$OFFLINE_REPORT" "$MEM_REPORT"
} > "${OUT_DIR}/cpp_v400_eval_report.md"
cat "${OUT_DIR}/cpp_v400_eval_report.md"
echo "Saved report to ${OUT_DIR}/cpp_v400_eval_report.md"