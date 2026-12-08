#!/bin/sh
# Issue 171: [Eva] Traces domain loop, recursive-call, and post-analysis bugs:
#   1. -eva-traces-unify-loop diverges on recursive functions containing a loop
#      (bounded with timeout 10; control without -eva-traces-unify-loop exits 0).
#   2. start_call emits EnterScope before formal Assign (and ignores recursive
#      depth-limit spec fallback), shadowing recursive formals in the
#      regenerated Eva.Traces_domain project (invalid \initialized(&n) alarm).
#   3. copy_edges raises uncaught Not_found when leave_loop exits an OpenLoop
#      whose current iteration is empty (old_current_node = s).
#   4. enter_loop, incr_loop_counter, leave_loop, and widen omit Top/Base/stmt
#      guards, corrupting Top or crashing with Assert_failure.
#   5. post_analysis aborts with Self.failure (exit 4) when -eva-traces-dot or
#      -eva-traces-project encounters a Bottom or Top final trace state.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4) and
#         framac-analysis:latest (34.0~beta).
#
# Output on master 438c6df4 (34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   == unify-loop recursion divergence (171-eva-traces-loops-calls-post-analysis-unify.c) ==
#   unify_rc=124 (ctrl_rc=0)
#   == recursive formal shadowing (171-eva-traces-loops-calls-post-analysis-rec-scope.c) ==
#     g_res IN {0}
#     g_res IN {120}
#     g_res IN {0}
#     accessing uninitialized left-value. assert \initialized(&n);
#     NON TERMINATING FUNCTION
#   == post_analysis Bottom/Top abort (bottom.c, top.c) ==
#   [eva] Failure: The trace is Bottom can't generate code
#   [kernel] Plug-in eva aborted: internal error (The trace is Bottom can't generate code).
#   post_bot_rc=4
#   [eva] Failure: The trace is TOP can't generate code
#   [kernel] Plug-in eva aborted: internal error (The trace is TOP can't generate code).
#   post_top_rc=4
#   == OCaml API checks (171-eva-traces-loops-calls-post-analysis.ml) ==
#   [78] CRASH (Not_found) (ok: false)
#   [79a] enter_loop(top) == top: false, equal top: false (ok: false)
#   [79b] CRASH (File "plugins/eva/src/domains/traces_domain.ml", line 1219, characters 16-22: Assertion failed) (ok: false)
#   [79c] CRASH (File "plugins/eva/src/domains/traces_domain.ml", line 1238, characters 16-22: Assertion failed) (ok: false)
#   [79d] CRASH (File "plugins/eva/src/domains/traces_domain.ml", line 761, characters 18-24: Assertion failed) (ok: false)
#   [79e] CRASH (File "plugins/eva/src/domains/traces_domain.ml", line 761, characters 18-24: Assertion failed) (ok: false)
#   [79f] CRASH (File "plugins/eva/src/domains/traces_domain.ml", line 766, characters 8-14: Assertion failed) (ok: false)
#   RESULT: bug present (unify_ok=0, rec_scope_ok=0, empty_exit_ok=0, top_ops_ok=0/6, post_bot_ok=0, post_top_ok=0)
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }

n=171-eva-traces-loops-calls-post-analysis
tmp=$(mktemp -d)
frama-c -version

echo "== unify-loop recursion divergence ($n-unify.c) =="
timeout 10 frama-c -no-unicode -eva -eva-domains traces \
  -eva-unroll-recursive-calls 2 -eva-traces-unify-loop -eva-widening-delay 1 \
  "$n-unify.c" >"$tmp/unify.log" 2>&1
rc_unify=$?
timeout 10 frama-c -no-unicode -eva -eva-domains traces \
  -eva-unroll-recursive-calls 2 -eva-widening-delay 1 \
  "$n-unify.c" >"$tmp/unify_ctrl.log" 2>&1
rc_unify_ctrl=$?
echo "unify_rc=$rc_unify (ctrl_rc=$rc_unify_ctrl)"
ok_unify=0
if [ "$rc_unify" = 0 ]; then
  ok_unify=1
fi

echo "== recursive formal shadowing ($n-rec-scope.c) =="
frama-c -no-unicode -eva -eva-domains traces -eva-unroll-recursive-calls 6 \
  -eva-traces-project "$n-rec-scope.c" \
  -then-on Eva.Traces_domain -eva -eva-domains cvalue >"$tmp/rec_scope.log" 2>&1
rc_rec=$?
grep -E 'g_res IN \{|assert \\initialized|NON TERMINATING' "$tmp/rec_scope.log" || true
ok_rec=0
if [ "$rc_rec" = 0 ] \
   && [ "$(grep -c 'g_res IN {120}' "$tmp/rec_scope.log" || true)" -ge 2 ] \
   && ! grep -q 'assert \\initialized(&n)' "$tmp/rec_scope.log"; then
  ok_rec=1
fi

echo "== post_analysis Bottom/Top abort (bottom.c, top.c) =="
frama-c -no-unicode -eva -eva-domains traces -eva-traces-dot "$tmp/bot.dot" \
  "$n-bottom.c" >"$tmp/post_bot.log" 2>&1
rc_bot=$?
grep -E 'Failure: The trace is|aborted: internal error' "$tmp/post_bot.log" || true
echo "post_bot_rc=$rc_bot"
ok_bot=0
if [ "$rc_bot" = 0 ]; then
  ok_bot=1
fi

frama-c -no-unicode -eva -eva-domains-function traces:f -eva-traces-dot "$tmp/top.dot" \
  "$n-top.c" >"$tmp/post_top.log" 2>&1
rc_top=$?
grep -E 'Failure: The trace is|aborted: internal error' "$tmp/post_top.log" || true
echo "post_top_rc=$rc_top"
ok_top=0
if [ "$rc_top" = 0 ]; then
  ok_top=1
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
grep -E '^\[(78|79[a-f])\]' "$tmp/api.log" || true
ok_78=$(grep -c '^\[78\].*(ok: true)' "$tmp/api.log" || true)
ok_79=$(grep -c '^\[79[a-f]\].*(ok: true)' "$tmp/api.log" || true)

rm -rf "$tmp"
if [ "$ok_unify" = 1 ] && [ "$ok_rec" = 1 ] && [ "$ok_78" = 1 ] \
   && [ "$ok_79" = 6 ] && [ "$ok_bot" = 1 ] && [ "$ok_top" = 1 ] && [ "$rc_api" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (unify_ok=$ok_unify, rec_scope_ok=$ok_rec, empty_exit_ok=$ok_78, top_ops_ok=$ok_79/6, post_bot_ok=$ok_bot, post_top_ok=$ok_top)"
  exit 1
fi
