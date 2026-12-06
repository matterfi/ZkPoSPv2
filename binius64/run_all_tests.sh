#!/usr/bin/env bash
# run_all_tests.sh — run every correctness test of zkposp-binius64 and save
# everything to one log file (SPEC.md, Section 7).
#
# The script runs in the FOREGROUND. For a remote server, invoke it with:
#
#   nohup ./run_all_tests.sh > /dev/null 2>&1 &
#   disown
#
# Monitor with:
#   tail -f test-logs/run_all_tests_*.log
#   ls test-logs/*.done                 # appears only once finished
#   grep -A 30 '^SUMMARY' test-logs/run_all_tests_*.log
#
# Each crate is run as its own `cargo test` invocation, so a build failure in
# one crate is reported as FAIL in the summary but does not stop the others.
# For the relations crate only the library tests and the correctness tests
# (crates/relations/tests/*_test.rs) are run; the performance tests
# (perf_*.rs) are run by run_all_performance_tests.sh.
#
# --release: the tests build and verify real Binius64 proofs.
# --test-threads=1: one proof at a time.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [ "$#" -ne 0 ]; then
    echo "Usage: ./run_all_tests.sh" >&2
    exit 1
fi

export RUSTFLAGS="${RUSTFLAGS:--C target-cpu=native}"

# name|cargo arguments
RUNS=(
    "reference|-p zkposp-binius64-reference"
    "gadgets|-p zkposp-binius64-gadgets"
    "relations (lib)|-p zkposp-binius64-relations --lib"
)
while IFS= read -r f; do
    t="${f%.rs}"
    RUNS+=("relations/${t}|-p zkposp-binius64-relations --test ${t}")
done < <(find crates/relations/tests -maxdepth 1 -type f -name '*_test.rs' -printf '%f\n' | sort)

TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
LOG_DIR="${SCRIPT_DIR}/test-logs"
LOG_FILE="${LOG_DIR}/run_all_tests_${TIMESTAMP}.log"
DONE_MARKER="${LOG_DIR}/run_all_tests_${TIMESTAMP}.done"
mkdir -p "$LOG_DIR"

exec > >(tee "$LOG_FILE") 2>&1

echo "=================================================================="
echo "zkposp-binius64 full test run"
echo "started: $(date -u +'%Y-%m-%dT%H:%M:%SZ')"
echo "workspace root: $SCRIPT_DIR"
echo "log file: $LOG_FILE"
echo "RUSTFLAGS: $RUSTFLAGS"
echo "=================================================================="
echo

declare -A STATUS
ORDER=()

for run in "${RUNS[@]}"; do
    name="${run%%|*}"
    args="${run#*|}"
    ORDER+=("$name")
    echo "------------------------------------------------------------------"
    if [[ "$args" == *"--no-run"* ]]; then
        echo "cargo test ${args} --release --locked"
    else
        echo "cargo test ${args} --release --locked -- --test-threads=1"
    fi
    echo "started: $(date -u +'%Y-%m-%dT%H:%M:%SZ')"
    echo "------------------------------------------------------------------"

    # shellcheck disable=SC2086
    if [[ "$args" == *"--no-run"* ]]; then
        cargo test $args --release --locked
    else
        cargo test $args --release --locked -- --test-threads=1
    fi
    code=$?
    STATUS["$name"]=$code

    echo
    echo "[$name] exit code: $code   (finished: $(date -u +'%Y-%m-%dT%H:%M:%SZ'))"
    echo
done

echo "=================================================================="
echo "SUMMARY"
echo "=================================================================="
overall=0
for name in "${ORDER[@]}"; do
    result="${STATUS[$name]}"
    if [ "$result" -eq 0 ]; then
        echo "  PASS  $name"
    else
        echo "  FAIL  $name (exit $result)"
        overall=1
    fi
done
echo
echo "finished: $(date -u +'%Y-%m-%dT%H:%M:%SZ')"
if [ "$overall" -eq 0 ]; then
    echo "RESULT: all tests passed."
else
    echo "RESULT: one or more tests failed -- see sections above."
fi
echo "=================================================================="

echo "$overall" > "$DONE_MARKER"
exit "$overall"
