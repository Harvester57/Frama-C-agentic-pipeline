# Eva Bitwise Offsetmap: Negative Remainders in `Offsm_value.merge_list`

- **Package:** `141`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness / lattice invariant violation (`Rel.check ~rem ~modu`, breaks `V_Offsetmap.equal`, `Offsm.equal`, lattice antisymmetry, and `Rel.is_zero` checks)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `plugins/eva/src/values/offsm_value.ml` (`merge_list`, lines 170–177)
- **Filing text:** [`./filing/141-eva-offsm-merge-list-negative-rem-issue.md`](./filing/141-eva-offsm-merge-list-negative-rem-issue.md)
- **MR text:** [`./filing/141-eva-offsm-merge-list-negative-rem-mr.md`](./filing/141-eva-offsm-merge-list-negative-rem-mr.md)
- **Reproducer:** [`./repro/141-eva-offsm-merge-list-negative-rem.sh`](./repro/141-eva-offsm-merge-list-negative-rem.sh) ([`141-eva-offsm-merge-list-negative-rem.ml`](./repro/141-eva-offsm-merge-list-negative-rem.ml))
- **Patch:** [`./patches/141-eva-offsm-merge-list-negative-rem.patch`](./patches/141-eva-offsm-merge-list-negative-rem.patch)

## Diagnosis

In `plugins/eva/src/values/offsm_value.ml`, `merge_list` (lines 162–177) splits a longer slice when merging two exploded offsetmap lists. When `b1 < b2`, the tail slice `vv2'` starts at `Z.succ b1` while `vv2` started at `e1 <= b1`:

```ocaml
let d = Rel.sub_abs e1 (Z.succ b1) in
let vv2' = (Z.succ b1, b2), (v2, s2, Rel.add d r2) in
```

and symmetrically when `b2 < b1` (`vv1'` uses `Rel.add d r1`). Because `e1 <= b1`, `d = e1 - (b1 + 1)` is strictly negative, so `Rel.add d r2` can be negative while `Offsetmap` nodes are required to satisfy `Rel.check ~rem ~modu` (`0 <= rem < modu`, as enforced by `Offsetmap.realign` in `src/kernel/services/abstract_interp/offsetmap.ml:76-77` and `Offsetmap.check_aux` at line 728).

In `map2` (`offsm_value.ml:184-189`), `V_Offsetmap.add ~exact:true` inserts `(v2, s2, Rel.add d r2)` verbatim without reducing the remainder modulo `s2`:

- For `o1 = {0xFF}` (`32` bits) and `o2 = [0..0xFFFFFFFE]` (`32` bits), `Offsm.forward_binop ctx uintType BOr (O o1) (O o2)` produces `[8..31] -> (-8, 32, [0..4294967294])`, where `Rel.check ~rem:(-8) ~modu:32` is `false`. Comparing with canonical `canon = V_Offsetmap.update ~offsets:{0} ~size:8 {0xFF} o2` (`rem = 24`) yields `V_Offsetmap.is_included res canon = true` and `V_Offsetmap.is_included canon res = true`, yet `V_Offsetmap.equal res canon = false` and `Offsm.equal (O res) (O canon) = false`, violating lattice antisymmetry.
- For a periodic 16-bit slice (`0xFFFF | rep16([0..0xFFFE])`), the second half gets `rem = -16` for `modu = 16`, so `Rel.is_zero rem` in `is_all_ones` (`offsm_value.ml:204`) and `Offsetmap.are_mergeable_nodes` (`offsetmap.ml:572`) evaluates to `false` even though `-16 mod 16 = 0`.

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv); zero matching issues found.

## Fix & Validation

In `plugins/eva/src/values/offsm_value.ml` (`merge_list`), reduce the shifted remainder modulo the slice period with `Rel.erem (Rel.add d r2) s2` and `Rel.erem (Rel.add d r1) s1` (matching `Offsetmap.realign`).

Verified offline in `framac-master-audit:438c6df4`:

- Standalone OCaml reproducer transitions from exit 1 (5 of 6 checks fail on both `34.0~beta` and `master` `438c6df4`) to exit 0 (6 of 6 checks pass).
- Regression test `plugins/eva/tests/value/offsm_merge_list_rem.i` fails on unpatched `master` and passes with the patch.
- Existing bitwise tests (`bitwise.i`, `bitwise_reduction.i`, `bitwise_pointer.i`, `bitwise_float.c`, `unit_tests.i`) pass in both default and `-c bitwise` configs with zero oracle diffs.
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
