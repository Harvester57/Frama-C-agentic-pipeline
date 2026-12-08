#!/bin/sh
# Issue 111: [Kernel] Ival.narrow narrows zero against Fval.zeros instead of
# Fval.plus_zero, returning {-0.0} when narrowing {0} with {-0.0} even though
# Ival.is_included {-0.0} {0} is false (violating narrow a b <= a).
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     111-kernel-ival-narrow-zero-neg-zero.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   zero_vs_neg_zero: narrow={-0.} incl_a=false incl_b=true (ok: false)
#   neg_zero_vs_zero: narrow={-0.} incl_a=true incl_b=false (ok: false)
#   zero_vs_neg_range_with_neg_zero: narrow={-0.} incl_a=false incl_b=true (ok: false)
#   zero_vs_both_zeros: narrow=[-0. .. 0.] incl_a=false incl_b=true (ok: false)
#   RESULT: bug present (4 of 4 cases fail)
#
# Output after fix (Fval.plus_zero instead of Fval.zeros):
#   35.0~~dev (Bromine)
#   zero_vs_neg_zero: narrow=BOTTOM incl_a=true incl_b=true (ok: true)
#   neg_zero_vs_zero: narrow=BOTTOM incl_a=true incl_b=true (ok: true)
#   zero_vs_neg_range_with_neg_zero: narrow=BOTTOM incl_a=true incl_b=true (ok: true)
#   zero_vs_both_zeros: narrow={0} incl_a=true incl_b=true (ok: true)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
n=111-kernel-ival-narrow-zero-neg-zero
tmp=$(mktemp -d)
frama-c -version

cp "$n.ml" "$tmp/repro.ml"
if ! ocamlfind ocamlopt -package frama-c.kernel -shared -open Frama_c_kernel \
    "$tmp/repro.ml" -o "$tmp/repro.cmxs" 2>"$tmp/build.err"; then
  cat "$tmp/build.err" >&2
  rm -rf "$tmp"
  exit 2
fi

frama-c -load-module "$tmp/repro.cmxs" >"$tmp/out.log" 2>&1
rc=$?
cat "$tmp/out.log"

bad=$(grep -c '(ok: false)' "$tmp/out.log" || true)
ok=$(grep -c '(ok: true)' "$tmp/out.log" || true)
rm -rf "$tmp"

if [ "$rc" = 0 ] && [ "$ok" = 4 ] && [ "$bad" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present ($bad of 4 cases fail)"
  exit 1
fi
