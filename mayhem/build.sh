#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

CONF_OPTS=(--without-python3 --without-golang --disable-zos-remote --disable-gssapi-krb5
           --disable-tls --without-libcap-ng --disable-shared --enable-static)

# 0) Generate the autotools scaffolding in-tree (all of it is gitignored upstream).
[ -x configure ] || autoreconf -f --install

# 1) Sanitized + SanCov-instrumented build of the whole project, out of tree in mayhem/build-fuzz
#    (gitignored by mayhem/.gitignore). The CLI tools (ausearch, aureport, aulast) built here are
#    the raw file-input targets; the static libs feed the libFuzzer harnesses.
FUZZ_CFLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -O1 -fsanitize=fuzzer-no-link"
B=mayhem/build-fuzz
mkdir -p "$B" mayhem/out
# LeakSanitizer off for every sanitized binary, the CLI tools included (SPEC §6.2 item 15).
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$B/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"
( cd "$B"
  [ -f Makefile ] || ../../configure "${CONF_OPTS[@]}" CC="$CC" CFLAGS="$FUZZ_CFLAGS" \
      LDFLAGS="$FUZZ_CFLAGS $SRC/$B/lsan_off.o"
  make -j"$MAYHEM_JOBS" )

LIBS=("$B/auparse/.libs/libauparse.a" "$B/auplugin/.libs/libauplugin.a" "$B/lib/.libs/libaudit.a" "$B/common/.libs/libaucommon.a")
INC=(-I"$SRC/auparse" -I"$SRC/lib" -I"$SRC/auplugin" -I"$B/lib" -I"$B" -I"$SRC/mayhem/harnesses")

for h in fuzz_auparse_buffer fuzz_auparse_feed fuzz_auparse_expr fuzz_auplugin_fgets fuzz_libaudit_rule; do
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -fsanitize=fuzzer-no-link "${INC[@]}" -c "mayhem/harnesses/$h.c" -o "$B/$h.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$B/$h.o" "$B/lsan_off.o" "${LIBS[@]}" -lm -o "mayhem/out/$h"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$B/standalone_main.o" "$B/$h.o" "$B/lsan_off.o" "${LIBS[@]}" -lm -o "mayhem/out/$h-standalone"
done

# Config-file parsers: each harness links the one upstream object that holds the loader.
declare -A CONF_OBJS=(
  [fuzz_auditd_config]="$B/src/auditd-auditd-config.o"
  [fuzz_remote_config]="$B/audisp/plugins/remote/audisp_remote-remote-config.o"
  [fuzz_plugin_config]="$B/audisp/.libs/libdisp.a"
)
CONF_INC=(-I"$SRC" -I"$SRC/src" -I"$SRC/common" -I"$SRC/audisp" -I"$SRC/audisp/plugins/remote")
for h in fuzz_auditd_config fuzz_remote_config fuzz_plugin_config; do
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -fsanitize=fuzzer-no-link "${INC[@]}" "${CONF_INC[@]}" -c "mayhem/harnesses/$h.c" -o "$B/$h.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$B/$h.o" "$B/lsan_off.o" ${CONF_OBJS[$h]} "${LIBS[@]}" -lm -o "mayhem/out/$h"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$B/standalone_main.o" "$B/$h.o" "$B/lsan_off.o" ${CONF_OBJS[$h]} "${LIBS[@]}" -lm -o "mayhem/out/$h-standalone"
done

# Raw file-input targets: the sanitized, SanCov-instrumented CLI tools themselves.
for t in src/ausearch src/aureport tools/aulast/aulast tools/aulastlog/aulastlog; do
  cp "$B/$t" "mayhem/out/$(basename "$t")"
done

# 2) The project's own test suite with its NORMAL flags (independent tree mayhem/build-test).
#    `make check TESTS=` compiles every check program without running it; test.sh runs them.
mkdir -p mayhem/build-test
( cd mayhem/build-test
  [ -f Makefile ] || env -u CFLAGS -u LDFLAGS ../../configure "${CONF_OPTS[@]}" CFLAGS="-O2 $COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS"
  make -j"$MAYHEM_JOBS"
  make -j"$MAYHEM_JOBS" check TESTS= )
echo "build.sh: done"
