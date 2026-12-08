#!/bin/sh
# Issue 170: [Eva] Traces domain lattice and graph soundness bugs:
#   1. Loops.is_included on Base ignores g1 <= g2, causing Traces.join to drop
#      a reachable branch (Assign: x = 3 omitted; regenerated project gives
#      g_x IN {0; 1; 2} instead of {0; 1; 2; 3}).
#   2. Traces.is_included ignores Traces.top sentinel Base(-1, empty), returning
#      false for is_included(empty, top) and is_included(s1, top).
#   3. Loops.is_included on (UnrollLoop, OpenLoop) ignores (last, c, g), and
#      join_loops forces UnrollLoop exits through OpenLoop's current-iteration
#      edges, dropping traces that did not execute OpenLoop's body.
#   4. Traces.join raises Assert_failure (exit 125) via not_same_origin when
#      joining states derived from distinct lazy allocations of Traces.empty
#      (triggered from CLI under -eva-domains-function traces:f).
#   5. copy_edges DFS emits backward-numbered Msg "join" edges (u -> join -> v
#      with u > v, e.g. 83 -> join -> 80), violating Graph.epsilon_path's
#      Node.compare current stop <= 0 monotonicity guard.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4) and
#         framac-analysis:latest (34.0~beta).
#
# Output on master 438c6df4 (34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   == base-join (170-eva-traces-lattice-and-graph-soundness-base-join.c) ==
#     g_x IN {0}
#     g_x IN {0; 1; 2; 3}
#     g_x IN {0}
#     g_x IN {0; 1; 2}
#   == origin crash (170-eva-traces-lattice-and-graph-soundness-origin.c) ==
#   [kernel] Unexpected error (File "plugins/eva/src/domains/traces_domain.ml", line 703, characters 38-44: Assertion failed).
#   origin_rc=125
#   == backward epsilon edge (170-eva-traces-lattice-and-graph-soundness-epsilon.c) ==
#       83 -> join -> 80
#   == OCaml API checks (170-eva-traces-lattice-and-graph-soundness.ml) ==
#   [73] is_included(empty,top)=false is_included(s1,top)=false is_included(top,top)=true (ok: false)
#   [74] is_included(u_ent,o_body)=true preserves_v3_without_v2=false (ok: false)
#   [75] CRASH (File "plugins/eva/src/domains/traces_domain.ml", line 703, characters 38-44: Assertion failed) (ok: false)
#   RESULT: bug present (base_join_ok=0, top_inc_ok=0, unroll_open_ok=0, origin_cli_ok=0, origin_api_ok=0, backward_eps_ok=0)
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }

n=170-eva-traces-lattice-and-graph-soundness
tmp=$(mktemp -d)
frama-c -version

echo "== base-join ($n-base-join.c) =="
frama-c -no-unicode -eva -eva-domains traces -eva-no-traces-unroll-loop \
  -eva-msg-key d-traces -eva-traces-project "$n-base-join.c" \
  -then-on Eva.Traces_domain -eva -eva-domains cvalue >"$tmp/base_join.log" 2>&1
rc_bj=$?
grep -E 'g_x IN \{|Assign: x = 3' "$tmp/base_join.log" || true
ok_bj=0
if [ "$rc_bj" = 0 ] \
   && grep -q 'Assign: x = 3' "$tmp/base_join.log" \
   && [ "$(grep -c 'g_x IN {0; 1; 2; 3}' "$tmp/base_join.log" || true)" -ge 2 ]; then
  ok_bj=1
fi

echo "== origin crash ($n-origin.c) =="
frama-c -no-unicode -eva -eva-domains-function traces:f "$n-origin.c" >"$tmp/origin.log" 2>&1
rc_orig=$?
grep -E 'Unexpected error|Assertion failed' "$tmp/origin.log" || true
echo "origin_rc=$rc_orig"
ok_orig_cli=0
if [ "$rc_orig" = 0 ]; then
  ok_orig_cli=1
fi

echo "== backward epsilon edge ($n-epsilon.c) =="
frama-c -no-unicode -eva -eva-domains traces -eva-msg-key d-traces "$n-epsilon.c" >"$tmp/eps.log" 2>&1
rc_eps=$?
backward_edges=$(awk '
  /-> join ->/ {
    for (i = 1; i <= NF - 4; i++) {
      if ($(i+1) == "->" && $(i+2) == "join" && $(i+3) == "->") {
        u = $i; v = $(i+4);
        gsub(/[^0-9]/, "", u); gsub(/[^0-9]/, "", v);
        if (u != "" && v != "" && (u + 0) > (v + 0)) {
          print $0;
          break;
        }
      }
    }
  }
' "$tmp/eps.log")
if [ -n "$backward_edges" ]; then
  printf '%s\n' "$backward_edges"
fi
ok_eps=0
if [ "$rc_eps" = 0 ] && [ -z "$backward_edges" ]; then
  ok_eps=1
fi

echo "== OCaml API checks ($n.ml) =="
cp "$n.ml" "$tmp/repro.ml"
if ! ocamlfind ocamlopt -package frama-c.kernel,frama-c-eva.core -shared -open Frama_c_kernel \
    "$tmp/repro.ml" -o "$tmp/repro.cmxs" 2>"$tmp/build.err"; then
  cat "$tmp/build.err" >&2
  rm -rf "$tmp"
  exit 2
fi
frama-c -no-unicode -load-module "$tmp/repro.cmxs" "$n-api.c" >"$tmp/api.log" 2>&1
rc_api=$?
grep -E '^\[(73|74|75)\]' "$tmp/api.log" || true
ok_73=$(grep -c '^\[73\].*(ok: true)' "$tmp/api.log" || true)
ok_74=$(grep -c '^\[74\].*(ok: true)' "$tmp/api.log" || true)
ok_75_api=$(grep -c '^\[75\].*(ok: true)' "$tmp/api.log" || true)

rm -rf "$tmp"
if [ "$ok_bj" = 1 ] && [ "$ok_73" = 1 ] && [ "$ok_74" = 1 ] \
   && [ "$ok_orig_cli" = 1 ] && [ "$ok_75_api" = 1 ] && [ "$ok_eps" = 1 ] && [ "$rc_api" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (base_join_ok=$ok_bj, top_inc_ok=$ok_73, unroll_open_ok=$ok_74, origin_cli_ok=$ok_orig_cli, origin_api_ok=$ok_75_api, backward_eps_ok=$ok_eps)"
  exit 1
fi
