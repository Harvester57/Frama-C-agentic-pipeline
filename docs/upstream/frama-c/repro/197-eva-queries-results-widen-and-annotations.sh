#!/bin/sh
# Issue 197: [Eva] Defects in Widen, Eva_annotations, Cvalue_queries,
# Eva_results, Results, and Red_statuses:
#   1. Widen.dynamic_bases_of_lval uncaught Error_Top on Top initial state (GH #145, OCaml API)
#   2. Eva_annotations.SplitTermAnnotation \\cases vs \cases codec collision (GH #146, CLI)
#   3. Cvalue_queries.backward_location collapses initialized padded structs to BOTTOM (GH #147, CLI)
#   4. Eva_results.get_results/set_results drops Property.IPReachable (GH #148, OCaml API)
#   5. Results wrong results & by_callstack(in_cvalue_state) Assert_failure (GH #149, OCaml API)
#   6. Red_statuses.is_red returns false for Kglobal initializer alarms and
#      \at(_, L) assertions; -eva-report-red-statuses omits \at(_, L) (GH #150, CLI + OCaml API)
#
# Image: framac-dropin-src:local (35.0~~dev (Bromine), master 438c6df4c2).
# Exits 1 when any defect reproduces, 0 when all 6 are fixed.
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
cd "$(dirname -- "$0")" || exit 2
n=197-eva-queries-results-widen-and-annotations
tmp=$(mktemp -d)
frama-c -version

build_ml() {
  src="$1"
  modname="$2"
  cp "$src" "$tmp/$modname.ml"
  if ! ocamlfind ocamlopt -g -package frama-c.kernel,frama-c-eva.core -shared \
      -open Frama_c_kernel "$tmp/$modname.ml" -o "$tmp/$modname.cmxs" 2>"$tmp/build.err"; then
    cat "$tmp/build.err" >&2
    rm -rf "$tmp"
    exit 2
  fi
}

build_ml "$n-widen-top.ml" "widen_top"
build_ml "$n-roundtrip.ml" "roundtrip"
build_ml "$n-results.ml" "results"
build_ml "$n-red.ml" "red"

printf '%s\n' "== 1. Widen.dynamic_bases_of_lval Error_Top ($n-widen-top.c) =="
OCAMLRUNPARAM=b frama-c -no-unicode -debug 1 -load-module "$tmp/widen_top.cmxs" "$n-widen-top.c" >"$tmp/widen.log" 2>&1
rc_widen=$?
grep -E "Raised at|Unexpected error|Error_Top" "$tmp/widen.log" || true
printf 'exit=%s\n' "$rc_widen"

printf '%s\n' "== 2. Eva_annotations \\cases collision ($n-cases.c) =="
frama-c -no-unicode -eva -print "$n-cases.c" >"$tmp/cases.log" 2>&1
rc_cases=$?
grep -E "split" "$tmp/cases.log" || true

printf '%s\n' "== 3. Cvalue_queries.backward_location padded struct ($n-padded.c) =="
frama-c -no-unicode -eva "$n-padded.c" >"$tmp/padded.log" 2>&1
rc_padded=$?
grep -E "Frama_C_domain_show_each|a\[k\]" "$tmp/padded.log" || true

printf '%s\n' "== 4. Eva_results round-trip drops IPReachable ($n-roundtrip.c) =="
frama-c -no-unicode -load-module "$tmp/roundtrip.cmxs" "$n-roundtrip.c" >"$tmp/rt.log" 2>&1
rc_rt=$?
grep -E "before:|after:|roundtrip_preserves_dead" "$tmp/rt.log" || true

printf '%s\n' "== 5a. Results queries & by_callstack crash ($n-results.c) =="
OCAMLRUNPARAM=b frama-c -no-unicode -load-module "$tmp/results.cmxs" "$n-results.c" >"$tmp/res1.log" 2>&1
rc_res1=$?
grep -E "\(ok: (true|false)\)" "$tmp/res1.log" || true

printf '%s\n' "== 5b. Results under -eva-no-results ($n-results.c) =="
frama-c -no-unicode -eva-no-results -load-module "$tmp/results.cmxs" "$n-results.c" >"$tmp/res2.log" 2>&1
rc_res2=$?
grep -E "\(ok: (true|false)\)" "$tmp/res2.log" || true

printf '%s\n' "== 5c. Results.callee ignores call arguments ($n-callee.c) =="
frama-c -no-unicode -load-module "$tmp/results.cmxs" "$n-callee.c" >"$tmp/res3.log" 2>&1
rc_res3=$?
grep -E "\(ok: (true|false)\)|function_pointer" "$tmp/res3.log" || true

printf '%s\n' "== 6a. Red_statuses \at(_, L) CLI + API ($n-red-at.c) =="
frama-c -no-unicode -eva -eva-report-red-statuses "$tmp/red_at.csv" "$n-red-at.c" >"$tmp/red_at_cli.log" 2>&1
rc_rat_cli=$?
rat_csv_lines=$(wc -l < "$tmp/red_at.csv" | tr -d ' ')
printf 'red_at.csv lines=%s\n' "$rat_csv_lines"
frama-c -no-unicode -load-module "$tmp/red.cmxs" "$n-red-at.c" >"$tmp/red_at_api.log" 2>&1
rc_rat_api=$?
grep -E "is_red=" "$tmp/red_at_api.log" || true

printf '%s\n' "== 6b. Red_statuses Kglobal initializer alarm ($n-red-kglobal.c) =="
frama-c -no-unicode -warn-invalid-pointer -load-module "$tmp/red.cmxs" "$n-red-kglobal.c" >"$tmp/red_kg_api.log" 2>&1
grep -E "is_red=" "$tmp/red_kg_api.log" || true

ok_widen=0
if [ "$rc_widen" = 0 ] && ! grep -q "Error_Top" "$tmp/widen.log"; then ok_widen=1; fi

ok_cases=0
if [ "$rc_cases" = 0 ] && ! grep -q '\\eva::split \\cases;' "$tmp/cases.log"; then ok_cases=1; fi

ok_padded=0
if [ "$rc_padded" = 0 ] && ! grep -q 'a\[k\] : BOTTOM' "$tmp/padded.log"; then ok_padded=1; fi

ok_rt=0
if [ "$rc_rt" = 0 ] && grep -q 'roundtrip_preserves_dead:.*(ok: true)' "$tmp/rt.log"; then ok_rt=1; fi

res_bad=$(( $(grep -c '(ok: false)' "$tmp/res1.log" || true) + $(grep -c '(ok: false)' "$tmp/res2.log" || true) + $(grep -c '(ok: false)' "$tmp/res3.log" || true) ))
res_ok=$(( $(grep -c '(ok: true)' "$tmp/res1.log" || true) + $(grep -c '(ok: true)' "$tmp/res2.log" || true) + $(grep -c '(ok: true)' "$tmp/res3.log" || true) ))
ok_res=0
if [ "$rc_res1" = 0 ] && [ "$rc_res2" = 0 ] && [ "$rc_res3" = 0 ] && [ "$res_ok" = 6 ] && [ "$res_bad" = 0 ]; then ok_res=1; fi

ok_red=0
if [ "$rc_rat_cli" = 0 ] && [ "$rat_csv_lines" -ge 2 ] \
   && [ "$rc_rat_api" = 0 ] && grep -q 'is_red=true (ok: true)' "$tmp/red_at_api.log" \
   && grep -q 'is_red=true (ok: true)' "$tmp/red_kg_api.log"; then
  ok_red=1
fi

rm -rf "$tmp"
if [ "$ok_widen" = 1 ] && [ "$ok_cases" = 1 ] && [ "$ok_padded" = 1 ] \
   && [ "$ok_rt" = 1 ] && [ "$ok_res" = 1 ] && [ "$ok_red" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (widen=$ok_widen, cases=$ok_cases, padded=$ok_padded, roundtrip=$ok_rt, results=$ok_res [$res_bad/6 failed], red=$ok_red)"
  exit 1
fi
