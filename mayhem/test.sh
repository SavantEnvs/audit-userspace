#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# Upstream's own automake suite (`make check`), built by build.sh in mayhem/build-test with the
# project's normal flags; `make check` here only runs it. Counts come from automake's per-directory
# "Testsuite summary" blocks (the .log/.trs driver), summed. Several suites are known-answer/golden
# diffs (auparse_test vs auparse_test.ref, ausearch_*_test.sh, lookup_test), so a neutered program fails.
T=mayhem/build-test
[ -f "$T/Makefile" ] || { echo "test.sh: $T not built — run mayhem/build.sh" >&2; emit_ctrf automake-check 0 1; exit 1; }
log=$(mktemp)
make -C "$T" -k check -j"$MAYHEM_JOBS" >"$log" 2>&1
rc=$?
sum() { grep -E "^# $1: +[0-9]+" "$log" | awk '{s+=$3} END {print s+0}'; }
pass=$(sum PASS); fail=$(sum FAIL); err=$(sum ERROR); xpass=$(sum XPASS); skip=$(sum SKIP); xfail=$(sum XFAIL)
grep -E '^(FAIL|ERROR|XPASS):' "$log" || true
failed=$(( fail + err + xpass ))
# make itself failing (a test program missing, a script erroring outside the driver) is a failure too.
if [ "$rc" -ne 0 ] && [ "$failed" -eq 0 ]; then tail -30 "$log"; failed=1; fi
if [ "$pass" -eq 0 ]; then echo "test.sh: no tests ran" >&2; failed=$(( failed + 1 )); fi
rm -f "$log"
emit_ctrf automake-check "$pass" "$failed" "$(( skip + xfail ))"
