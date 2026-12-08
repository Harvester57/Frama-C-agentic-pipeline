#!/bin/sh
# Issue 156: [Eva] Builtins_string.read_exact_char truncates periodic offsets
# and non-singleton lengths (plugins/eva/src/domains/cvalue/builtins_string.ml).
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/156-eva-builtins-string-read-exact-char.patch
#         built and installed (after).
#
# Output before (master 438c6df4; 34.0~beta prints the same):
#   35.0~~dev (Bromine)
#   res_strchr_a ∈ {{ (char *)&a{[0], [1], [2]} }}
#   res_strlen_c ∈ {0; 1; 2; 3; 4; 5; 6; 7}
#   res_strlen_b ∈ {0}
#   res_strlen_128 ∈ {0}
#   res_strchr_128 ∈ {{ (char *)&d[1] }}
#   RESULT: bug present (chr_a=0, len_c=0, len_b=0, chk=0, len_128=0, chr_128=0)
#
# Output after fix:
#   35.0~~dev (Bromine)
#   res_strchr_a ∈ {{ (char *)&a{[0], [1], [2], [3]} }}
#   res_strlen_c ∈ [0..8]
#   res_strlen_b ∈ [0..3]
#   res_strlen_128 ∈ [0..15]
#   res_strchr_128 ∈ {{ (char *)&d{[1], [2]} }}
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=156-eva-builtins-string-read-exact-char
tmp=$(mktemp -d)
frama-c -version
frama-c -eva -eva-builtins-auto "$n.c" >"$tmp/def.log" 2>&1
rc1=$?
frama-c -eva -eva-builtins-auto -eva-ilevel 2 "$n.c" >"$tmp/il2.log" 2>&1
rc2=$?
frama-c -machdep gcc_x86_64 -cpp-extra-args="-DTEST_INT128" -eva -eva-builtins-auto "$n.c" >"$tmp/x64.log" 2>&1
rc3=$?

grep -E 'res_strchr_a|res_memchr_a|res_strlen_c' "$tmp/def.log" || true
grep -E 'res_strlen_b|res_strnlen_b|check got status' "$tmp/il2.log" || true
grep -E 'res_strlen_128|res_strnlen_128|res_strchr_128' "$tmp/x64.log" || true

ok_chr_a=$(grep -c 'res_strchr_a ∈ {{ (char \*)&a{\[0\], \[1\], \[2\], \[3\]} }}' "$tmp/def.log" || true)
ok_len_c=$(grep -c 'res_strlen_c ∈ \[0\.\.8\]' "$tmp/def.log" || true)
ok_len_b=$(grep -c 'res_strlen_b ∈ \[0\.\.3\]' "$tmp/il2.log" || true)
ok_chk=$(grep -c 'check got status unknown' "$tmp/il2.log" || true)
ok_len_128=$(grep -c 'res_strlen_128 ∈ \[0\.\.15\]' "$tmp/x64.log" || true)
ok_chr_128=$(grep -c 'res_strchr_128 ∈ {{ (char \*)&d{\[1\], \[2\]} }}' "$tmp/x64.log" || true)
rm -rf "$tmp"

if [ "$rc1" = 0 ] && [ "$rc2" = 0 ] && [ "$rc3" = 0 ] && \
   [ "$ok_chr_a" = 1 ] && [ "$ok_len_c" = 1 ] && [ "$ok_len_b" = 1 ] && \
   [ "$ok_chk" = 1 ] && [ "$ok_len_128" = 1 ] && [ "$ok_chr_128" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (chr_a=$ok_chr_a, len_c=$ok_len_c, len_b=$ok_len_b, chk=$ok_chk, len_128=$ok_len_128, chr_128=$ok_chr_128)"
  exit 1
fi
