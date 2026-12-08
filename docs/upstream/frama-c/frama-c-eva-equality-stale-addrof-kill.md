# Eva Equality: Stale `AddrOf` and `StartOf` Equalities After Modifying Index or Base Pointer

- **Package:** `129`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (zero alarms, proves valid checks invalid and marks a reachable function non-terminating on clean ISO C99)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/domains/hcexprs.ml` (`E.replace`, lines 64–67; `syntactic_lvalues`, lines 131–142) and `plugins/eva/src/domains/equality/equality.ml` (`Set.remove`, lines 248–252)
- **Filing text:** [`./filing/129-eva-equality-stale-addrof-kill-issue.md`](./filing/129-eva-equality-stale-addrof-kill-issue.md)
- **MR text:** [`./filing/129-eva-equality-stale-addrof-kill-mr.md`](./filing/129-eva-equality-stale-addrof-kill-mr.md)
- **Reproducer:** [`./repro/129-eva-equality-stale-addrof-kill.sh`](./repro/129-eva-equality-stale-addrof-kill.sh) ([`129-eva-equality-stale-addrof-kill.c`](./repro/129-eva-equality-stale-addrof-kill.c))
- **Patch:** [`./patches/129-eva-equality-stale-addrof-kill.patch`](./patches/129-eva-equality-stale-addrof-kill.patch)

## Diagnosis

In `plugins/eva/src/domains/hcexprs.ml`, `syntactic_lvalues` records `AddrOf lv` and `StartOf lv`
only in `lvalues.addr`, without recursing into `Mem` host expressions or `Index` offset expressions
inside `lv`. Because `Equality.Set.remove` (`plugins/eva/src/domains/equality/equality.ml`, lines
248–252) only invalidates `addr_deps` when `kind = Hcexprs.Deleted`, modifying an array index `i`
or a base pointer `ptr` (`kind = Hcexprs.Modified`) leaves equalities involving `&a[i]`, `&ptr->y`,
or `StartOf m[i]` intact in the equality partition.

In addition, `Hcexprs.E.replace` (lines 64–67) returned `AddrOf lval` and `StartOf lval` unchanged
when `kind = Modified`, so even when an index or base pointer had an equal replacement, rewriting
could not update subexpressions inside the address expression.

On clean ISO C99 code where `p = &a[i]; i = i + 1; q = &a[i];` (and similarly for `&ptr->y` and
`m[i]`), Eva with `-eva-domains equality` infers `p == q`, proves valid checks `eq == 0` invalid,
and derives bottom without alarms (`NON TERMINATING FUNCTION`) in `test_addr_field`. Both `gcc`
(14.2.0) and `clang` (19.1.7) with `-std=c99 -Wall -Wextra -fsanitize=undefined,address` compile
without warnings and exit with status 0.

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv);
zero matching issues found.

## Fix & Validation

In `plugins/eva/src/domains/hcexprs.ml`:

- Recurse into `Mem` hosts and `Index` offsets in `syntactic_lvalues` so lvalues read while
  computing an address are tracked in `lvalues.read` (while simple `&x` still tracks `x` only in
  `lvalues.addr`, preserving precision when `x` is modified).
- In `E.replace`, rewrite subexpressions inside `AddrOf` and `StartOf` via `default.rewrite_exp`
  unless `kind = Deleted && Lval.equal lval late`.

Verified offline in `framac-master-audit:438c6df4`:

- Standalone reproducer transitions from exit 1 (before, on both `34.0~beta` and `master`
  `438c6df4`) to exit 0 (after).
- Regression test `plugins/eva/tests/value/equality_addrof_kill.c` fails on unpatched `master`
  and passes with the patch.
- Existing equality tests (`plugins/eva/tests/value/equality.c` in default and `-c equality`
  configs) pass with zero oracle diffs.
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
