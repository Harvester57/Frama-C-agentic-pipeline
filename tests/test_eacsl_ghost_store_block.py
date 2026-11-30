"""Regression tests for stripping E-ACSL memory-tracking calls on untranslated ghost locals."""

from __future__ import annotations

import eacsl_toolchain as T

# Exact snippet from UsefulBuf_IsValue in guard_UsefulBuf_CopyOffset.instrumented.c (lines 1815-1892).
USEFULBUF_ISVALUE_SNIPPET = r"""/*@ requires
      buf_readable:
        UB.len > 0 ==> \valid_read((uint8_t const *)UB.ptr + (0 .. UB.len - 1));
    terminates \true;
    exits \false;
    ensures empty_no_match: \old(UB.len) == 0 ==> \result == 0;
    ensures
      result_bound:
        \old(UB.len) > 0 ==>
        \result == 18446744073709551615UL || \result < \old(UB.len);
    assigns \nothing;
 */
size_t UsefulBuf_IsValue(UsefulBufC const UB, uint8_t uValue)
{
  size_t __retres;
  int tmp;
  __e_acsl_store_block((void *)(& tmp),4UL);
  __e_acsl_store_block((void *)(& __retres),8UL);
  __e_acsl_store_block((void *)(& uValue),1UL);
  __e_acsl_full_init((void *)(& uValue));
  __e_acsl_store_block((void *)(& UB),16UL);
  __e_acsl_full_init((void *)(& UB));
  __e_acsl_full_init((void *)(& tmp));
  tmp = UsefulBuf_IsNULLOrEmptyC(UB);
  if (tmp) {
    __e_acsl_full_init((void *)(& __retres));
    __retres = (size_t)0;
    goto return_label;
  }
  uint8_t const * const pEnd = (uint8_t const *)UB.ptr + UB.len;
  __e_acsl_store_block((void *)(& pEnd),8UL);
  __e_acsl_full_init((void *)(& pEnd));
  /*@ ghost uint8_t const *base = (uint8_t const *)UB.ptr; */
  __e_acsl_store_block((void *)(& base),8UL);
  __e_acsl_full_init((void *)(& base));
  /*@ ghost size_t idx = (size_t)0; */
  __e_acsl_store_block((void *)(& idx),8UL);
  __e_acsl_full_init((void *)(& idx));
  {
    uint8_t const *p = (uint8_t const *)UB.ptr;
    __e_acsl_store_block((void *)(& p),8UL);
    __e_acsl_full_init((void *)(& p));
    /*@ loop invariant idx_range: 0 <= idx <= UB.len;
        loop invariant ptr_idx: p == base + idx;
        loop invariant base_same: base == (uint8_t const *)UB.ptr;
        loop invariant p_end: pEnd == base + UB.len;
        loop assigns p, idx;
        loop variant UB.len - idx;
    */
    while (p < pEnd) {
      if ((int)*p != (int)uValue) {
        __e_acsl_full_init((void *)(& __retres));
        __retres = (size_t)(p - (uint8_t const *)UB.ptr);
        __e_acsl_delete_block((void *)(& p));
        goto return_label;
      }
      __e_acsl_full_init((void *)(& idx));
      /*@ ghost idx ++; */
      __e_acsl_full_init((void *)(& p));
      p ++;
    }
    __e_acsl_delete_block((void *)(& p));
  }
  __e_acsl_full_init((void *)(& __retres));
  __retres = 18446744073709551615UL;
  return_label:
  __e_acsl_store_block_duplicate((void *)(& pEnd),8UL);
  __e_acsl_store_block_duplicate((void *)(& base),8UL);
  __e_acsl_store_block_duplicate((void *)(& idx),8UL);
  __e_acsl_delete_block((void *)(& uValue));
  __e_acsl_delete_block((void *)(& UB));
  __e_acsl_delete_block((void *)(& idx));
  __e_acsl_delete_block((void *)(& base));
  __e_acsl_delete_block((void *)(& pEnd));
  __e_acsl_delete_block((void *)(& tmp));
  __e_acsl_delete_block((void *)(& __retres));
  return __retres;
}
"""


def test_strip_untranslated_ghost_mtracking_usefulbuf_reproducer():
    patched, count = T.strip_untranslated_ghost_mtracking(USEFULBUF_ISVALUE_SNIPPET)
    # 9 calls: store_block/full_init (4), loop full_init (1), store_block_duplicate (2), delete_block (2).
    assert count == 9
    assert patched.count("\n") == USEFULBUF_ISVALUE_SNIPPET.count("\n")

    # No active E-ACSL memory-tracking call may reference undeclared `base` or `idx`.
    active_lines = [ln for ln in patched.splitlines() if not ln.lstrip().startswith("/*")]
    for var in ("base", "idx"):
        assert not any(f"& {var})" in ln or f"&{var})" in ln for ln in active_lines), (
            f"undeclared ghost variable {var!r} still referenced in active C code"
        )

    # All real locals and formals keep their E-ACSL memory-tracking calls intact.
    for expected in (
        "  __e_acsl_store_block((void *)(& tmp),4UL);",
        "  __e_acsl_store_block((void *)(& __retres),8UL);",
        "  __e_acsl_store_block((void *)(& uValue),1UL);",
        "  __e_acsl_store_block((void *)(& UB),16UL);",
        "  __e_acsl_store_block((void *)(& pEnd),8UL);",
        "    __e_acsl_store_block((void *)(& p),8UL);",
        "  __e_acsl_store_block_duplicate((void *)(& pEnd),8UL);",
        "  __e_acsl_delete_block((void *)(& pEnd));",
        "  __e_acsl_delete_block((void *)(& tmp));",
        "  __e_acsl_delete_block((void *)(& __retres));",
    ):
        assert expected in patched

    # Idempotent when run a second time.
    patched_again, count_again = T.strip_untranslated_ghost_mtracking(patched)
    assert count_again == 0
    assert patched_again == patched


def test_strip_untranslated_ghost_mtracking_preserves_instrumented_function():
    """When E-ACSL translates ghost variables into real C declarations, do not touch them."""
    instrumented = """\
size_t UsefulBuf_IsValue_instrumented(UsefulBufC const UB)
{
  uint8_t const *base = (uint8_t const *)UB.ptr;
  __e_acsl_store_block((void *)(& base),8UL);
  __e_acsl_full_init((void *)(& base));
  size_t idx = (size_t)0;
  __e_acsl_store_block((void *)(& idx),8UL);
  __e_acsl_full_init((void *)(& idx));
  idx ++;
  __e_acsl_delete_block((void *)(& idx));
  __e_acsl_delete_block((void *)(& base));
  return idx;
}
"""
    patched, count = T.strip_untranslated_ghost_mtracking(instrumented)
    assert count == 0
    assert patched == instrumented


def test_strip_untranslated_ghost_mtracking_preserves_real_locals_and_formals():
    """Real formals, real locals, and ghost statements (not declarations) must not be stripped."""
    src = """\
/*@ ghost extern int __e_acsl_init; */
/*@ ghost static int g_file_scope = 0; */

int helper(int idx, int base)
{
  int local_v = 0;
  __e_acsl_store_block((void *)(& idx),4UL);
  __e_acsl_store_block((void *)(& base),4UL);
  __e_acsl_store_block((void *)(& local_v),4UL);
  /*@ ghost idx ++; */
  /*@ ghost base = local_v; */
  __e_acsl_full_init((void *)(& idx));
  __e_acsl_delete_block((void *)(& local_v));
  __e_acsl_delete_block((void *)(& base));
  __e_acsl_delete_block((void *)(& idx));
  return local_v;
}
"""
    patched, count = T.strip_untranslated_ghost_mtracking(src)
    assert count == 0
    assert patched == src


def test_strip_untranslated_ghost_mtracking_handles_arrays_structs_multiline_and_params():
    """Covers ghost arrays, struct field initialize, mark_readonly, multiline calls, and ghost params."""
    src = """\
void multi_ghost(int real_arg) /*@ ghost (int g_param) */
{
  int real_local = real_arg;
  __e_acsl_store_block((void *)(& real_arg),4UL);
  __e_acsl_store_block((void *)(& real_local),4UL);
  __e_acsl_store_block((void *)(& g_param),4UL);
  /*@ ghost
    uint8_t g_arr[16] = {0};
    struct S g_st;
  */
  //@ ghost int g_line = 1;
  __e_acsl_store_block((void *)(g_arr),16UL);
  __e_acsl_full_init((void *)(g_arr));
  __e_acsl_store_block((void *)(& g_st),8UL);
  __e_acsl_initialize((void *)(& g_st.field),sizeof(int));
  __e_acsl_store_block_duplicate(
    (void *)(& g_line),
    4UL);
  __e_acsl_mark_readonly((void *)(& g_line));
  __e_acsl_delete_block((void *)(& g_line));
  __e_acsl_delete_block((void *)(& g_st));
  __e_acsl_delete_block((void *)(g_arr));
  __e_acsl_delete_block((void *)(& g_param));
  __e_acsl_delete_block((void *)(& real_local));
  __e_acsl_delete_block((void *)(& real_arg));
}
"""
    patched, count = T.strip_untranslated_ghost_mtracking(src)
    assert count == 11
    assert patched.count("\n") == src.count("\n")
    # Real variables stay active.
    assert "  __e_acsl_store_block((void *)(& real_arg),4UL);" in patched
    assert "  __e_acsl_store_block((void *)(& real_local),4UL);" in patched
    assert "  __e_acsl_delete_block((void *)(& real_local));" in patched
    assert "  __e_acsl_delete_block((void *)(& real_arg));" in patched
    # Ghost variables do not appear anywhere in active (non-comment) C code.
    active_c = T._C_COMMENT_OR_LITERAL_RE.sub("", patched)
    for ghost_name in ("g_param", "g_arr", "g_st", "g_line"):
        assert ghost_name not in active_c
