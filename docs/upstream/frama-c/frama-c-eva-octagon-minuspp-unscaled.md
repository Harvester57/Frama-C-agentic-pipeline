# Eva Octagons: Unsound Pointer Element Scaling in `Rewriting` (`PlusPI`/`MinusPI` and `MinusPP`)

- **Package:** `113`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (zero alarms, marks reachable branch dead and proves false assertion Valid)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `plugins/eva/src/domains/octagons.ml` (`Rewriting.rewrite`, lines 375-382; `Rewriting.make_octagons`, lines 446-449)
- **Filing text:** [`./filing/113-eva-octagon-minuspp-unscaled-issue.md`](./filing/113-eva-octagon-minuspp-unscaled-issue.md)
- **MR text:** [`./filing/113-eva-octagon-minuspp-unscaled-mr.md`](./filing/113-eva-octagon-minuspp-unscaled-mr.md)
- **Reproducer:** [`./repro/113-eva-octagon-minuspp-unscaled.sh`](./repro/113-eva-octagon-minuspp-unscaled.sh) ([`113-eva-octagon-minuspp-unscaled.c`](./repro/113-eva-octagon-minuspp-unscaled.c))
- **Patch:** [`./patches/113-eva-octagon-minuspp-unscaled.patch`](./patches/113-eva-octagon-minuspp-unscaled.patch)

## Diagnosis

The octagon domain tracks pointer variables in byte offsets (`left_linearized` scales `PlusPI` /
`MinusPI` by `Cil.bytesSizeOf (Ast_types.C.direct_pointed typ)`, and `offset_to_coeff` scales
array indexes by element size). Two paths in `Rewriting` dropped that scaling:

1. `Rewriting.rewrite` (`right_linearized`, lines 375-382) did not check `Ast_types.C.is_ptr typ`.
   For `(int *)0 + i`, `project_ival` on `(int *)0` yields 0, so `right_linearized` emitted
   `p - i == 0` instead of recognizing the factor of 4. Assuming `i == 5` then reduced `p` to 5,
   contradicting `p ∈ [0..40],0%4` and marking the reachable branch dead.
2. `Rewriting.make_octagons` (lines 446-449) handled `MinusPP` identically to `MinusA` without
   multiplying `ival` by `Cil.bytesSizeOf (Ast_types.C.direct_pointed e1.typ)`.

## Duplicate Search

Searched `pub-frama-c_work_items_2026-11-09.csv` and `docs/upstream/frama-c/README.md` for
`octagon` and `MinusPP`; zero matching issues found.

## Fix & Validation

Guard `right_linearized` so pointer arithmetic is linearized around `e2` only when
`bytesSizeOf (direct_pointed typ) = 1`, and handle `MinusPP` in its own branch of `make_octagons`
by multiplying `ival` by `bytesSizeOf (direct_pointed e1.typ)`. Verified on `master` (`438c6df4`):
standalone reproducer transitions from exit 1 to exit 0, new ptest
`plugins/eva/tests/value/octagon_minuspp_scale.c` and all existing octagon tests pass, and
`./dev/check-files.sh -p HEAD~1` passes.
