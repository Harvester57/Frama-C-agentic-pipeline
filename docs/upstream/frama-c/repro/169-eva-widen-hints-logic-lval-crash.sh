#!/bin/sh
# Issue 169: [Eva] Uncaught Logic_to_c.No_conversion crash in
# Widen_hints_ext.widen_hint_terms_of_terms when a widen_hints lvalue contains
# a logic constant or logic function.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4) and
#         framac-analysis:latest (34.0~beta).
#
# Expected exit status:
#   1 while the crash is present (exit 125 / Unexpected error No_conversion);
#   0 once fixed (clean exit 0 without Unexpected error).
#
# Output on master 438c6df4 (34.0~beta prints the same with "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#     Called from Eva__Widen_hints_ext.widen_hint_terms_of_terms in file "plugins/eva/src/utils/widen_hints_ext.ml", line 101, characters 12-44
#     Called from Eva__Widen_hints_ext.get_stmt_widen_hint_terms in file "plugins/eva/src/utils/widen_hints_ext.ml", line 169, characters 13-55
#   [kernel] Unexpected error (Frama_c_kernel_base.Logic_to_c.No_conversion).
#   exit=125
#   RESULT: bug present (exit=125, crashed=1)
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=169-eva-widen-hints-logic-lval-crash
tmp=$(mktemp -d)
frama-c -version
OCAMLRUNPARAM=b frama-c -no-unicode -eva "$n.c" >"$tmp/out.log" 2>&1
rc=$?
grep -E 'Unexpected error|No_conversion|widen_hints_ext\.ml|VALUES COMPUTED' "$tmp/out.log" | head -n 6 || true
echo "exit=$rc"
crashed=$(grep -cE 'Unexpected error|No_conversion' "$tmp/out.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$crashed" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (exit=$rc, crashed=$crashed)"
  exit 1
fi
