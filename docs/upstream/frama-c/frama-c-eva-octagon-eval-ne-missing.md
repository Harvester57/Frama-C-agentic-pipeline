# Eva Octagons: `Rewriting.evaluate_through_octagons` Omits `Ne` Comparisons

- **Package:** `114`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Precision defect
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `plugins/eva/src/domains/octagons.ml` (`Rewriting.evaluate_through_octagons`, lines 520-530)
- **Filing text:** [`./filing/114-eva-octagon-eval-ne-missing-issue.md`](./filing/114-eva-octagon-eval-ne-missing-issue.md)
- **MR text:** [`./filing/114-eva-octagon-eval-ne-missing-mr.md`](./filing/114-eva-octagon-eval-ne-missing-mr.md)
- **Reproducer:** [`./repro/114-eva-octagon-eval-ne-missing.sh`](./repro/114-eva-octagon-eval-ne-missing.sh) ([`114-eva-octagon-eval-ne-missing.c`](./repro/114-eva-octagon-eval-ne-missing.c))
- **Patch:** [`./patches/114-eva-octagon-eval-ne-missing.patch`](./patches/114-eva-octagon-eval-ne-missing.patch)

## Diagnosis

`Rewriting.evaluate_through_octagons` matches `Lt | Gt | Le | Ge | Eq` and omits `Ne`. When the
octagon domain tracks `x - y == -1` and `x - z == 0`, Eva evaluates `x == y` to 0 and `x == z` to
1, yet leaves `x != y` and `x != z` as `{0; 1}`.

## Duplicate Search

Searched `pub-frama-c_work_items_2026-11-09.csv` and `docs/upstream/frama-c/README.md` for
`octagon` and `evaluate_through_octagons`; zero matching issues found.

## Fix & Validation

Add a dedicated `BinOp (Ne, e1, e2, _)` branch in `evaluate_through_octagons` returning `Ival.one`
when `not (Ival.contains_zero ival)` and `Ival.zero` when `Ival.is_zero ival`. Verified on
`master` (`438c6df4`): standalone reproducer transitions from exit 1 to exit 0, new ptest
`plugins/eva/tests/value/octagon_eval_ne.c` and all existing octagon tests pass, and
`./dev/check-files.sh -p HEAD~1` passes.
