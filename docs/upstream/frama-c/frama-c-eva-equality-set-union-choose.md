# Eva Equality: Partition Corruption in `Equality.Set.union` and Empty Class in `Equality.Set.choose`

- **Package:** `131`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Data-structure invariant violation / API bug (`Equality.Set.union` breaks partition disjointness, `subset`, and associativity; `Equality.Set.choose` returns `Equality.empty` and makes `mem (choose s) s` raise `Not_found`)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `plugins/eva/src/domains/equality/equality.ml` (`Set.transitive_closure`, lines 307–333; `Set.choose`, lines 359–360)
- **Filing text:** [`./filing/131-eva-equality-set-union-choose-issue.md`](./filing/131-eva-equality-set-union-choose-issue.md)
- **MR text:** [`./filing/131-eva-equality-set-union-choose-mr.md`](./filing/131-eva-equality-set-union-choose-mr.md)
- **Reproducer:** [`./repro/131-eva-equality-set-union-choose.sh`](./repro/131-eva-equality-set-union-choose.sh) ([`131-eva-equality-set-union-choose.ml`](./repro/131-eva-equality-set-union-choose.ml))
- **Patch:** [`./patches/131-eva-equality-set-union-choose.patch`](./patches/131-eva-equality-set-union-choose.patch)

## Diagnosis

Two bugs in `plugins/eva/src/domains/equality/equality.ml` violate the invariants documented in
`plugins/eva/src/domains/equality/equality.mli`:

1. **`Set.union` (`transitive_closure`, lines 307–333):** `both` binds only a single `key` to the
   merged class, and `join.add` collects keys to update only from the incoming `equality` rather
   than all elements of the merged equivalence class. When a merged class overlaps existing classes
   in `set`, earlier keys in `set` retain stale smaller classes in `missing_equalities`. During
   `union`'s final `fold`, visiting a stale class leaves elements of the same equivalence class
   mapped to different sets, violating the partition invariant, `Set.subset b (Set.union a b)`,
   and associativity.
2. **`Set.choose` (lines 359–360):** `choose` returns the equality component of `min_binding map`.
   Because `Set` stores dependency-only entries `(Equality.empty, deps, addr_deps)` for lvalues
   that appear in compound expressions without participating in an equality themselves (such as `a`
   in `b = a + 1`), `choose` returns `Equality.empty` whenever such an lvalue is the minimum
   binding. Passing the result to `Set.mem (Set.choose s) s` then raises `Not_found` inside
   `Equality.choose`.

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv);
zero matching issues found.

## Fix & Validation

In `plugins/eva/src/domains/equality/equality.ml`:

- Add `bind_all` in `transitive_closure` so both `both` and `join.add` bind every element of each
  merged equivalence class to that class, preserving the partition invariant at every step.
- In `choose`, iterate over bindings and return the first non-empty equality, raising `Not_found`
  if none exists.

Verified offline in `framac-master-audit:438c6df4`:

- Standalone OCaml reproducer transitions from exit 1 (4 of 5 checks fail on both `34.0~beta` and
  `master` `438c6df4`) to exit 0 (5 of 5 checks pass).
- Regression test `plugins/eva/tests/value/equality_set_union_choose.i` fails on unpatched
  `master` and passes with the patch.
- Existing equality tests (`plugins/eva/tests/value/equality.c` in default and `-c equality`
  configs, plus `unit_tests.i`) pass with zero oracle diffs.
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
