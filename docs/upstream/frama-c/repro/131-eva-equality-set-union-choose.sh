#!/bin/sh
# Issue 131: [Eva] Equality.Set.union corrupts the partition invariant and
# Equality.Set.choose returns Equality.empty on dependency-only lvalues
# (plugins/eva/src/domains/equality/equality.ml).
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/131-eva-equality-set-union-choose.patch
#         built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     131-eva-equality-set-union-choose.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   union_subset_a: true (ok: true)
#   union_subset_b: false (ok: false)
#   union_partition_consistent: false (ok: false)
#   choose_non_empty: false (ok: false)
#   choose_mem_ok: false (ok: false)
#   RESULT: bug present (4 of 5 checks fail)
#
# Output after (master 438c6df4 + patches/131-eva-equality-set-union-choose.patch):
#   35.0~~dev (Bromine)
#   union_subset_a: true (ok: true)
#   union_subset_b: true (ok: true)
#   union_partition_consistent: true (ok: true)
#   choose_non_empty: true (ok: true)
#   choose_mem_ok: true (ok: true)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
n=131-eva-equality-set-union-choose
tmp=$(mktemp -d)
frama-c -version

cp "$n.ml" "$tmp/repro.ml"
if ! ocamlfind ocamlopt -package frama-c.kernel,frama-c-eva.core -shared \
    -open Frama_c_kernel "$tmp/repro.ml" -o "$tmp/repro.cmxs" 2>"$tmp/build.err"; then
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

if [ "$rc" = 0 ] && [ "$ok" = 5 ] && [ "$bad" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present ($bad of 5 checks fail)"
  exit 1
fi
