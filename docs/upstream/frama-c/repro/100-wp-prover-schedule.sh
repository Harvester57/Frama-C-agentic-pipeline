#!/bin/sh
# Package 100: [WP] Add opt-in -wp-prover-schedule option for staged multi-prover
# scheduling (CVC5 5% -> Alt-Ergo 20% -> Z3 25% -> CVC5 50% for 'staged',
# Alt-Ergo 5% -> Z3 30% -> CVC5 65% for 'fast', or explicit <prover>:<budget>
# lists).
#
# Images: framac-wp-schedule-base:local (master 382121def1, before),
#         framac-analysis:latest (34.0~beta, before), and
#         framac-wp-schedule-patched:local (patched master, after).
# Command, from this directory:
#   docker run --rm --network=none -v "$PWD:/w:ro" -w /w --entrypoint sh <image> \
#     100-wp-prover-schedule.sh
#
# Output before (master 382121def1 and 34.0~beta, exit 1):
#   35.0~~dev (Bromine)  [or: 34.0~beta (Selenium)]
#   stock_parallel: rc=0 wall=14s | [wp] Proved goals:   11 / 13
#   [kernel] User Error: option `-wp-prover-schedule' is unknown.
#   [kernel] Frama-C aborted: invalid user input.
#   RESULT: feature absent (-wp-prover-schedule rejected, exit 1)
#
# Output after (patched master, exit 0):
#   35.0~~dev (Bromine)
#   stock_parallel: rc=0 wall=13s | [wp] Proved goals:   11 / 13
#   native_staged:  rc=0 wall=5s | [wp] Proved goals:   11 / 13
#   warm_cache:     [wp] [Cache] found:10
#   RESULT: fixed
set -u
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }

src="100-wp-prover-schedule.c"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

frama-c -version

# 1. Stock parallel baseline (-wp-prover alt-ergo,z3,cvc5)
t0=$(date +%s)
frama-c -wp -wp-split -wp-par 2 -wp-cache none \
  -wp-prover alt-ergo,z3,cvc5 -wp-timeout 4 \
  "$src" > "$tmp/parallel.log" 2>&1
rc_par=$?
t1=$(date +%s)
par_proved=$(grep -E '\[wp\] Proved goals:' "$tmp/parallel.log" | tail -n 1)
echo "stock_parallel: rc=$rc_par wall=$((t1 - t0))s | ${par_proved:-none}"

# 2. Staged schedule (-wp-prover-schedule staged)
t2=$(date +%s)
frama-c -wp -wp-split -wp-par 2 -wp-cache none \
  -wp-prover alt-ergo,z3,cvc5 -wp-prover-schedule staged -wp-timeout 4 \
  "$src" > "$tmp/staged.log" 2>&1
rc_stg=$?
t3=$(date +%s)
if [ "$rc_stg" != 0 ]; then
  grep -E 'User Error:|aborted:' "$tmp/staged.log" | head -n 4
  echo "RESULT: feature absent (-wp-prover-schedule rejected, exit $rc_stg)"
  exit 1
fi
stg_proved=$(grep -E '\[wp\] Proved goals:' "$tmp/staged.log" | tail -n 1)
echo "native_staged:  rc=$rc_stg wall=$((t3 - t2))s | ${stg_proved:-none}"

# 3. Warm-cache populate + rerun (-wp-cache update) verifying 0 timeout rechecks
cache_dir="$tmp/cache"
mkdir -p "$cache_dir"
frama-c -wp -wp-split -wp-par 2 -wp-cache update -wp-cache-dir "$cache_dir" \
  -wp-prover alt-ergo,z3,cvc5 -wp-prover-schedule staged -wp-timeout 4 \
  "$src" > "$tmp/pop.log" 2>&1
frama-c -wp -wp-split -wp-par 2 -wp-cache update -wp-cache-dir "$cache_dir" \
  -wp-prover alt-ergo,z3,cvc5 -wp-prover-schedule staged -wp-timeout 4 \
  "$src" > "$tmp/warm.log" 2>&1
warm_cache=$(grep -E '\[Cache\]' "$tmp/warm.log" | tail -n 1)
echo "warm_cache:     ${warm_cache:-none}"

if [ "$par_proved" != "$stg_proved" ]; then
  echo "RESULT: mismatch between stock_parallel and native_staged proved goals"
  exit 1
fi
case "$warm_cache" in
  *found:*)
    case "$warm_cache" in
      *updated:*)
        echo "RESULT: unexpected warm-cache update ($warm_cache)"
        exit 1
        ;;
    esac
    ;;
  *)
    echo "RESULT: missing warm-cache hits ($warm_cache)"
    exit 1
    ;;
esac

echo "RESULT: fixed"
exit 0
