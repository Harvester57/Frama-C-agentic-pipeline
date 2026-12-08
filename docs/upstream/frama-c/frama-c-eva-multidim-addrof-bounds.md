# Eva Multidim: `AddrOf`/`StartOf` Accepted in Symbolic Bounds (Soundness Bug and Fatal Oracle Crash)

- **Package:** `133`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (bottom without alarms marking reachable code dead) and fatal crash (exit 4 internal error in `Cell_oracle.default_oracle`) on clean ISO C99
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/domains/multidim/segmentation.ml` (`Bound.linearity`, lines 137–160, and `Bound.incr`, lines 224–240) and `plugins/eva/src/domains/multidim/cell_oracle.ml` (`default_oracle`, lines 42–45)
- **Filing text:** [`./filing/133-eva-multidim-addrof-bounds-issue.md`](./filing/133-eva-multidim-addrof-bounds-issue.md)
- **MR text:** [`./filing/133-eva-multidim-addrof-bounds-mr.md`](./filing/133-eva-multidim-addrof-bounds-mr.md)
- **Reproducer:** [`./repro/133-eva-multidim-addrof-bounds.sh`](./repro/133-eva-multidim-addrof-bounds.sh) ([`133-eva-multidim-addrof-bounds-soundness.c`](./repro/133-eva-multidim-addrof-bounds-soundness.c), [`133-eva-multidim-addrof-bounds-crash.c`](./repro/133-eva-multidim-addrof-bounds-crash.c))
- **Patch:** [`./patches/133-eva-multidim-addrof-bounds.patch`](./patches/133-eva-multidim-addrof-bounds.patch)

## Diagnosis

This package combines two confirmed Eva multidim defects discovered by formal verification and
differential testing (`bug_multidim_linearity_addrof` and `bug_multidim_oracle_addrof_crash`) that
share a single root cause in `Segmentation.Bound.linearity`
(`plugins/eva/src/domains/multidim/segmentation.ml`, lines 137–145):

```ocaml
  let rec linearity vi (exp : Eva_ast.exp) =
    match exp.node with
    | Const _
    | AddrOf _ | StartOf _ | SizeOfArray _ -> Z.zero
    | Lval {node = Var vi', NoOffset} ->
      if Var.equal  vi' vi
      then Z.one
      else Z.zero
    | Lval _ -> raise UnsupportedBoundExpression
```

`Bound.of_exp` calls `check_support exp`, which simply runs `ignore (linearity Var.dummy exp)` to
filter out unsupported bound expressions. Because `AddrOf _` and `StartOf _` return `Z.zero`
instead of raising `UnsupportedBoundExpression`, both defects follow:

1. **`bug_multidim_linearity_addrof` (silent soundness bug):** On `a[&b[j] - &b[0]] = 7; j = 5;
   int x = a[&b[j] - &b[0]];`, `Bound.of_exp` stores `&b[j] - &b[0]` as a symbolic bound. When `j`
   is assigned 5, `Bound.incr` queries `linearity j (&b[j] - &b[0])`, which stops at `AddrOf` and
   returns `Z.zero` without inspecting the `Index (j, NoOffset)` offset. The symbolic bound is
   therefore kept unchanged. On the subsequent read `a[&b[j] - &b[0]]`, multidim returns `{7}`
   while cvalue returns `{0}` (`a[5]`), so the reduced product collapses to bottom without alarms
   and marks the rest of `main` dead (`NON TERMINATING FUNCTION`).
2. **`bug_multidim_oracle_addrof_crash` (fatal crash, exit 4):** On `int *p = &b[3]; int i = 2;
   a[i + (p - b)] = 7; i = 1;`, the array `b` decays to `StartOf (Var b, NoOffset)`, which
   `Bound.linearity` accepts as `Z.zero`. When `i = 1` triggers `incr_bound` and
   `remove_empty_segments`, `Bound.cmp` evaluates the stored symbolic bound through
   `Cell_oracle.default_oracle` (`plugins/eva/src/domains/multidim/cell_oracle.ml`, lines 22–45),
   which has no case for `AddrOf` or `StartOf` and aborts with `Self.fatal "This type of array
   index expression is not supported: b"`.

Both reproducers are clean ISO C99: `gcc` (14.2.0) and `clang` (19.1.7) with
`-std=c99 -Wall -Wextra -fsanitize=undefined,address` compile both without warnings and exit with
status 0. Without `-eva-domains multidim`, Eva analyzes both cleanly. Both defects reproduce
identically on `34.0~beta (Selenium)` and `master` (`438c6df4`).

## Duplicate Search

Searched the live `pub/frama-c` tracker (`glab api projects/780/issues?search=multidim&state=all`
and `projects/780/merge_requests?search=multidim&state=all`, 2026-12-06),
[`./README.md`](./README.md), and
[`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv); zero
matching issues or merge requests found.

## Fix & Validation

In `plugins/eva/src/domains/multidim/segmentation.ml`, move `AddrOf _ | StartOf _` in
`Bound.linearity` to raise `UnsupportedBoundExpression` alongside non-variable `Lval _`. All three
callers of `Bound.of_exp` in `Typed_memory` (`get`, `update`, `add_segmentation_bounds`) already
catch `Bound.UnsupportedBoundExpression` and fall back to interval bounds via Eva's oracle.

Verified offline in `framac-master-audit:438c6df4` and `framac-analysis:latest`:

- Standalone reproducer [`./repro/133-eva-multidim-addrof-bounds.sh`](./repro/133-eva-multidim-addrof-bounds.sh)
  exits 1 before the patch (on both `34.0~beta` and `master` `438c6df4`) and exits 0 after.
- Regression test `plugins/eva/tests/value/multidim_addrof_bounds.c` fails on unpatched `master`
  (hitting both triggers, exit 4) and passes with the patch.
- Existing multidim tests (`plugins/eva/tests/value/multidim.c` and `multidim-relations.c`, both
  default and `-c multidim` configs) pass with zero oracle diffs.
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
