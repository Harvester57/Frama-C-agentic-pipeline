# Eva Gauges: Unsound Pointer Cast to Narrower Integer Type in `fits_in_type`

- **Package:** `127`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (zero alarms, proves false ACSL check Valid and marks reachable `else` branch dead on clean ISO C99)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `plugins/eva/src/domains/gauges/gauges_domain.ml` (`G.translate_exp` / `fits_in_type`, lines 1031–1051, with `CastE` at lines 992–993 and `extract_lval` at lines 1241–1253)
- **Filing text:** [`./filing/127-eva-gauges-pointer-narrow-cast-issue.md`](./filing/127-eva-gauges-pointer-narrow-cast-issue.md)
- **MR text:** [`./filing/127-eva-gauges-pointer-narrow-cast-mr.md`](./filing/127-eva-gauges-pointer-narrow-cast-mr.md)
- **Reproducer:** [`./repro/127-eva-gauges-pointer-narrow-cast.sh`](./repro/127-eva-gauges-pointer-narrow-cast.sh) ([`127-eva-gauges-pointer-narrow-cast.c`](./repro/127-eva-gauges-pointer-narrow-cast.c))
- **Patch:** [`./patches/127-eva-gauges-pointer-narrow-cast.patch`](./patches/127-eva-gauges-pointer-narrow-cast.patch)

## Diagnosis

In `Gauges_domain.G.translate_exp`, `CastE (typ_dst, e)` (lines 992–993) delegates to
`fits_in_type ~is_cast:true typ_dst (aux e)` (lines 1031–1051). When the evaluated gauge `v` has a
single non-null base `b` (`not (Base.equal Base.null b)`), lines 1049–1050 unconditionally return
`g` (`else g (* we consider pointers offsets never overflow *)`), without checking whether `typ_dst`
is wide enough to represent a pointer.

On `char *p = a + 3; unsigned char e = (unsigned char)(uintptr_t)p; unsigned long u = e;`, the
first cast to `uintptr_t` preserves the pointer gauge `&a + 3`, and the narrowing cast to
`unsigned char` also keeps `&a + 3` because `b = &a` is non-null. Because the narrowing cast is an
unsigned integer downcast rather than a direct pointer downcast, `-warn-pointer-downcast` does not
emit an alarm, and `-warn-unsigned-downcast` is disabled by default. When `e` is read on the next
statement, `D.extract_lval` (lines 1241–1253) returns `&a + 3`, which narrows the cvalue garbled
mix to `(unsigned char)&a[3]`. Widening `e` to `unsigned long u` then yields `(unsigned long)&a[3]`,
so `u == (uintptr_t)p` evaluates to `{1}`, the false check `/*@ check eq == 1; */` is proved Valid,
and the reachable `else` branch is marked dead with 0 alarms.

Both `gcc` (14.2.0) and `clang` (19.1.7) with `-std=c99 -Wall -Wextra -fsanitize=undefined,address`
compile the reproducer without warnings and execute the `else` branch cleanly (exit 0).

## Duplicate Search

Searched the live `pub/frama-c` tracker (`glab api projects/780/issues?search=gauges` and
`projects/780/merge_requests?search=gauges`, 2026-12-06) and [`./README.md`](./README.md); zero
matching issues or merge requests found.

## Related Defect

Package `128` ([`./frama-c-eva-gauges-absolute-pointer-wrap.md`](./frama-c-eva-gauges-absolute-pointer-wrap.md))
fixes a distinct bug in the same `fits_in_type` function (lines 1035–1039), where
`-warn-unsigned-overflow` skips the `Base.null` range check for `TSPtr` pointer arithmetic. The two
patches touch non-overlapping lines and stack cleanly in either order.

## Fix & Validation

In `fits_in_type`, guard the non-null base branch with `ir.i_bits >= (pointer_range ()).i_bits`
(matching `Cvalue.V.to_int` at `src/kernel/services/abstract_interp/cvalue.ml:422`), raising
`Untranslatable` when the destination integer type is narrower than a pointer.

Verified offline in `framac-master-audit:438c6df4`:

- Standalone reproducer transitions from exit 1 (before, on both `34.0~beta` and `master`
  `438c6df4`) to exit 0 (after).
- Regression test `plugins/eva/tests/value/gauges_pointer_narrow_cast.c` fails on unpatched
  `master` and passes with the patch.
- Existing gauges tests (`plugins/eva/tests/value/gauges.c` in default and `-c gauges` configs)
  pass with zero oracle diffs.
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
