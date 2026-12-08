#!/bin/sh
# Issue 181: [Eva] Inout_domain soundness defects:
#   1. start_call/finalize_call drop reads of call arguments and function pointer
#   2. finalize_call ignores recursion substitution, leaking \copy<l> bases
#   3. Non-constant global initializers become sure outputs of the entry point
#
# Images: framac-master-audit:438c6df4 (master 438c6df4) and
#         framac-analysis:latest (34.0~beta).
#
# Output on master 438c6df4 (34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   == call args ==
#     Over inputs:
#       \nothing
#     Operational inputs:
#       \nothing
#   == recursive copies ==
#     Sure outputs:
#       g; m; \copy<l>[1]; \copy<l>[2]
#   == entry initializers ==
#     Sure outputs:
#       src; k
#   RESULT: bug present (args_ok=0, rec_ok=0, init_ok=0)
#
# Expected after fix:
#   - call args: Operational inputs include g and h (and Over inputs include g, h, fp)
#   - recursive copies: Sure outputs of main contain no \copy<...> bases
#   - entry initializers: Sure outputs of main do not contain src
#   RESULT: fixed (exit 0)
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=181-eva-inout-domain-calls-recursion-entry
tmp=$(mktemp -d)
frama-c -version

echo "== call args =="
frama-c -no-unicode -eva -eva-domains inout -eva-msg-key=d-inout \
  "$n-args.c" >"$tmp/args.log" 2>&1
rc1=$?
awk '/# inout:/,/==END OF DUMP==/' "$tmp/args.log"

echo "== recursive copies =="
frama-c -no-unicode -eva -eva-domains inout -eva-msg-key=d-inout \
  -eva-unroll-recursive-calls 4 "$n-rec.c" >"$tmp/rec.log" 2>&1
rc2=$?
awk '/# inout:/,/==END OF DUMP==/' "$tmp/rec.log"

echo "== entry initializers =="
frama-c -no-unicode -eva -eva-domains inout -eva-msg-key=d-inout \
  "$n-init.c" >"$tmp/init.log" 2>&1
rc3=$?
awk '/# inout:/,/==END OF DUMP==/' "$tmp/init.log"

ok_args=0
if [ "$rc1" = 0 ]; then
  op_in=$(awk '/Operational inputs:/{getline; print}' "$tmp/args.log")
  if printf '%s\n' "$op_in" | grep -qw 'g' && printf '%s\n' "$op_in" | grep -qw 'h'; then
    ok_args=1
  fi
fi

ok_rec=0
if [ "$rc2" = 0 ]; then
  sure_rec=$(awk '/Sure outputs:/{getline; print}' "$tmp/rec.log")
  if printf '%s\n' "$sure_rec" | grep -qw 'g' && ! printf '%s\n' "$sure_rec" | grep -q 'copy<'; then
    ok_rec=1
  fi
fi

ok_init=0
if [ "$rc3" = 0 ]; then
  sure_init=$(awk '/Sure outputs:/{getline; print}' "$tmp/init.log")
  if printf '%s\n' "$sure_init" | grep -qw 'k' && ! printf '%s\n' "$sure_init" | grep -qw 'src'; then
    ok_init=1
  fi
fi

rm -rf "$tmp"
if [ "$ok_args" = 1 ] && [ "$ok_rec" = 1 ] && [ "$ok_init" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (args_ok=$ok_args, rec_ok=$ok_rec, init_ok=$ok_init)"
  exit 1
fi
