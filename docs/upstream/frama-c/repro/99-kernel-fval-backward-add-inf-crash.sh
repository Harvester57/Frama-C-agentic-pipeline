#!/bin/sh
# Issue 99: [Kernel] Float_interval.backward_add_one (called by Fval.backward_add
# and Fval.backward_sub) crashes with Kernel.fatal "Invalid bounds for float
# interval: -nan .. inf" when result is finite with lower bound -DBL_MAX/-FLT_MAX
# and other is {-inf} or {-inf; NaN} (or {+inf}/{+inf; NaN} for backward_sub).
#
# Images: framac-eva-audit-trial:382121d (master 382121def1, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/99-kernel-fval-backward-add-inf-crash.patch built and
#         installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     99-kernel-fval-backward-add-inf-crash.sh
#
# Output before (master 382121def1; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   [kernel] Failure: Invalid bounds for float interval:
#     -nan .. inf
#   add_double_neg_inf: CRASH (AbortFatal)
#   ... (all 10 cases crash with the same Kernel.fatal)
#   add_double_neg_inf_res_nan: CRASH (AbortFatal)
#   RESULT: bug present (10 crashes, 0 wrong out of 10 cases)
#
# Output after (master 382121def1 + patches/99-kernel-fval-backward-add-inf-crash.patch):
#   35.0~~dev (Bromine)
#   add_double_neg_inf: Bottom (ok: true)
#   add_double_neg_inf_nan: Bottom (ok: true)
#   add_single_neg_inf: Bottom (ok: true)
#   add_single_neg_inf_nan: Bottom (ok: true)
#   sub_double_pos_inf: Bottom (ok: true)
#   sub_double_pos_inf_nan: Bottom (ok: true)
#   sub_single_pos_inf: Bottom (ok: true)
#   sub_single_pos_inf_nan: Bottom (ok: true)
#   sub_double_left_neg_inf: Bottom (ok: true)
#   add_double_neg_inf_res_nan: ({inf;NaN}, [-inf .. inf] ∪ {NaN}) (ok: true)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
n=99-kernel-fval-backward-add-inf-crash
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

crashes=$(grep -c 'CRASH (AbortFatal)' "$tmp/out.log" || true)
bad=$(grep -c '(ok: false)' "$tmp/out.log" || true)
ok=$(grep -c '(ok: true)' "$tmp/out.log" || true)
rm -rf "$tmp"

if [ "$rc" = 0 ] && [ "$ok" = 10 ] && [ "$crashes" = 0 ] && [ "$bad" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present ($crashes crashes, $bad wrong out of 10 cases)"
  exit 1
fi
