#!/usr/bin/env bash
# run_all_performance_tests.sh — run every performance test (SPEC.md, Section 8)
# target (crates/relations/tests/perf_*.rs) sequentially in release mode
# and save all output to one timestamped log file.
#
# The script runs in the FOREGROUND. For a remote server, invoke it with:
#
#   nohup ./run_all_performance_tests.sh > /dev/null 2>&1 &
#   disown
#
# Monitor with:
#   tail -f test-logs/run_all_performance_tests_*.log
#   ls test-logs/run_all_performance_tests_*.done
#   grep -A 50 '^SUMMARY' test-logs/run_all_performance_tests_*.log
#
# Each perf_*.rs file is a separate Cargo integration-test target. They
# are discovered automatically and run in stable filename order, so new
# performance tests are picked up without changing this script.
#
# --release: performance numbers are meaningful only for optimized builds.
# --nocapture: benchmark output is preserved in the aggregate log.
# --test-threads=1: prevents simultaneous proving workloads from competing for
# memory/CPU and matches the project's correctness runner.
# RUSTFLAGS defaults to "-C target-cpu=native", as required by Binius64 for
# its fast field arithmetic.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [ "$#" -ne 0 ]; then
    echo "Usage: ./run_all_performance_tests.sh" >&2
    exit 1
fi

export RUSTFLAGS="${RUSTFLAGS:--C target-cpu=native}"

PERF_DIR="${SCRIPT_DIR}/crates/relations/tests"
mapfile -t PERF_FILES < <(find "$PERF_DIR" -maxdepth 1 -type f -name 'perf_*.rs' -printf '%f\n' | sort)

if [ "${#PERF_FILES[@]}" -eq 0 ]; then
    echo "No performance tests found under crates/relations/tests/perf_*.rs" >&2
    exit 1
fi

TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
LOG_DIR="${SCRIPT_DIR}/test-logs"
LOG_FILE="${LOG_DIR}/run_all_performance_tests_${TIMESTAMP}.log"
DONE_MARKER="${LOG_DIR}/run_all_performance_tests_${TIMESTAMP}.done"
mkdir -p "$LOG_DIR"

exec > >(tee "$LOG_FILE") 2>&1

echo "=================================================================="
echo "zkposp-binius64 performance test run"
echo "started: $(date -u +'%Y-%m-%dT%H:%M:%SZ')"
echo "workspace root: $SCRIPT_DIR"
echo "log file: $LOG_FILE"
echo "performance targets: ${#PERF_FILES[@]}"
echo "RUSTFLAGS: $RUSTFLAGS"
echo "=================================================================="
echo

declare -A STATUS
declare -A ELAPSED

suite_start="$(date +%s)"

for file in "${PERF_FILES[@]}"; do
    target="${file%.rs}"

    echo "------------------------------------------------------------------"
    echo "cargo test -p zkposp-binius64-relations --test ${target} --release --locked -- --nocapture --test-threads=1"
    echo "started: $(date -u +'%Y-%m-%dT%H:%M:%SZ')"
    echo "------------------------------------------------------------------"

    start="$(date +%s)"
    cargo test -p zkposp-binius64-relations --test "$target" --release --locked -- --nocapture --test-threads=1
    code=$?
    end="$(date +%s)"

    STATUS["$target"]=$code
    ELAPSED["$target"]=$((end - start))

    echo
    echo "[$target] exit code: $code   elapsed: ${ELAPSED[$target]}s   (finished: $(date -u +'%Y-%m-%dT%H:%M:%SZ'))"
    echo

done

suite_end="$(date +%s)"

echo "=================================================================="
echo "SUMMARY"
echo "=================================================================="
overall=0
for file in "${PERF_FILES[@]}"; do
    target="${file%.rs}"
    result="${STATUS[$target]}"
    elapsed="${ELAPSED[$target]}"
    if [ "$result" -eq 0 ]; then
        printf '  PASS  %-50s %8ss\n' "$target" "$elapsed"
    else
        printf '  FAIL  %-50s %8ss  (exit %s)\n' "$target" "$elapsed" "$result"
        overall=1
    fi
done

echo
echo "total elapsed: $((suite_end - suite_start))s"
echo "finished: $(date -u +'%Y-%m-%dT%H:%M:%SZ')"
if [ "$overall" -eq 0 ]; then
    echo "RESULT: all performance tests passed."
else
    echo "RESULT: one or more performance tests failed -- see sections above."
fi
echo "=================================================================="

echo "$overall" > "$DONE_MARKER"
exit "$overall"
