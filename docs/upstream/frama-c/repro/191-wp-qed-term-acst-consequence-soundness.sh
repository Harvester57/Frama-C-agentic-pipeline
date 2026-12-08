#!/bin/sh
# Issue 191: [WP] Qed.Term soundness defects in Acst equality, consequence,
# and Acst alpha-conversion/substitution (src/lib/qed/term.ml):
#   1. eq_symb / neq_symb rewrite Aset(m, k, v) = Acst(_, v0) to
#      v = v0 /\ m = Acst(_, v0) (GH #154)
#   2. consequence calls consequence_and on Or and returns e_false on
#      contradictory Imply premise (GH #155)
#   3. lc_alpha and rebuild omit recursing into Acst(t, v) (GH #156)
#
# Image: framac-dropin-src:local (master 438c6df4, 35.0~~dev Bromine).
#
# Exits 1 when any defect reproduces, 0 when all 8 checks pass.
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
cd "$(dirname -- "$0")" || exit 2
n=191-wp-qed-term-acst-consequence-soundness
tmp=$(mktemp -d)
frama-c -version

cp "$n.ml" "$tmp/repro.ml"
if ! ocamlfind ocamlopt -package frama-c.kernel,qed,frama-c-wp.core -shared \
    "$tmp/repro.ml" -o "$tmp/repro.cmxs" 2>"$tmp/build.err"; then
  cat "$tmp/build.err" >&2
  rm -rf "$tmp"
  exit 2
fi

frama-c -no-unicode -load-module "$tmp/repro.cmxs" >"$tmp/out.log" 2>&1
rc=$?
cat "$tmp/out.log"

bad=$(grep -c '(ok: false)' "$tmp/out.log" || true)
ok=$(grep -c '(ok: true)' "$tmp/out.log" || true)
rm -rf "$tmp"

if [ "$rc" = 0 ] && [ "$ok" = 8 ] && [ "$bad" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present ($bad of 8 checks fail)"
  exit 1
fi
