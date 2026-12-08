# Eva Widen Hints: Uncaught `Logic_to_c.No_conversion` Crash in `Widen_hints_ext.widen_hint_terms_of_terms`

- **Package:** `169`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Internal crash (`Unexpected error (Frama_c_kernel_base.Logic_to_c.No_conversion)`, exit code `125`) during `Widen.precompute_widen_hints`
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4c2ad8f2de022cf866ed56a30e685117a`)
- **Affected files:** `plugins/eva/src/utils/widen_hints_ext.ml` (`widen_hint_terms_of_terms`, lines 88–122, specifically line 101 `Logic_to_c.term_lval_to_lval`)
- **Filing text:** [`./filing/169-eva-widen-hints-logic-lval-crash-issue.md`](./filing/169-eva-widen-hints-logic-lval-crash-issue.md)
- **Reproducer:** [`./repro/169-eva-widen-hints-logic-lval-crash.sh`](./repro/169-eva-widen-hints-logic-lval-crash.sh) ([`169-eva-widen-hints-logic-lval-crash.c`](./repro/169-eva-widen-hints-logic-lval-crash.c))
- **Patch:** none (draft issue package)

## Diagnosis

In `plugins/eva/src/utils/widen_hints_ext.ml`, `widen_hint_terms_of_terms` (lines 88–122) converts a parsed `//@ widen_hints` annotation's term list into `Some (hint_lval, hint_thresholds)` or `None` when a hint is invalid:

```ocaml
        | {term_node = TLval tlv} ->
          let (lhost, offset) =
            Logic_to_c.term_lval_to_lval tlv
          in
```

The surrounding `try ... with` (lines 89 and 121–122) catches only `Invalid_hint -> None` and does not catch `Logic_to_c.No_conversion`. When the lvalue term mentions a logic constant or logic function (such as `/*@ logic integer k = 5; */` followed by `//@ widen_hints a[k], 5;`), the ACSL typer accepts the annotation cleanly, and then `Logic_to_c.term_lval_to_lval` raises `Logic_to_c.No_conversion` inside `Widen.precompute_widen_hints` (called from `Eva__Analysis.pre_analysis`). Because `widen_hint_terms_of_terms` is also invoked by `Widen_hints_ext.printer` (line 137), pretty-printing the AST hits the same uncaught exception.

Replacing the logic constant `k` with the C integer constant `5` (`//@ widen_hints a[5], 5;`) succeeds cleanly with exit code `0`.

By contrast, `Partitioning_parameters.translate_flow_annotation` (`plugins/eva/src/partitioning/partitioning_parameters.ml:202–204`) catches `Logic_to_c.No_conversion`, emits a warning, and ignores the annotation. Catching `Logic_to_c.No_conversion` alongside `Invalid_hint` in `widen_hint_terms_of_terms` (with a debug message or warning, returning `None`) avoids the crash cleanly.

## Duplicate Search

Checked [`./README.md`](./README.md) and live `pub/frama-c` issues and merge requests (read-only `glab api` queries for `widen_hints`, all states, 2026-12-07); only unrelated closed issue `#543` (`Widen hints for a variable should not influence the values for other variables`) matched. Zero duplicate issues or merge requests found.

## Verification

Verified offline (`--network=none`) in both `framac-master-audit:438c6df4` (`35.0~~dev (Bromine)`, `master` `438c6df4`) and `framac-analysis:latest` (`34.0~beta (Selenium)`):

- `gcc -std=c99 -Wall -Wextra -Werror -O0` compiles and runs `169-eva-widen-hints-logic-lval-crash.c` cleanly (exit code `5`).
- `169-eva-widen-hints-logic-lval-crash.sh` exits `1` on both `34.0~beta` and `master` `438c6df4`, capturing the verbatim `Frama_c_kernel_base.Logic_to_c.No_conversion` crash (exit code `125`) at `plugins/eva/src/utils/widen_hints_ext.ml`, line 101.
- Control using `//@ widen_hints a[5], 5;` exits `0` cleanly on both versions.
