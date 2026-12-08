# Eva Gauges: Skipped Range Check for Pointer Arithmetic Under `-warn-unsigned-overflow`

- **Package:** `128`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug under Eva's wrapping absolute-address semantics (zero alarms, marks post-loop code dead as `NON TERMINATING FUNCTION`; note that stepping a pointer below address 0 is UB in ISO C and caught by `-warn-invalid-pointer`)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `plugins/eva/src/domains/gauges/gauges_domain.ml` (`G.translate_exp` / `fits_in_type`, lines 1035–1039, with `PlusPI`/`MinusPI` at lines 1011–1014)
- **Filing text:** [`./filing/128-eva-gauges-absolute-pointer-wrap-issue.md`](./filing/128-eva-gauges-absolute-pointer-wrap-issue.md)
- **MR text:** [`./filing/128-eva-gauges-absolute-pointer-wrap-mr.md`](./filing/128-eva-gauges-absolute-pointer-wrap-mr.md)
- **Reproducer:** [`./repro/128-eva-gauges-absolute-pointer-wrap.sh`](./repro/128-eva-gauges-absolute-pointer-wrap.sh) ([`128-eva-gauges-absolute-pointer-wrap.c`](./repro/128-eva-gauges-absolute-pointer-wrap.c))
- **Patch:** [`./patches/128-eva-gauges-absolute-pointer-wrap.patch`](./patches/128-eva-gauges-absolute-pointer-wrap.patch)

## Diagnosis

In `Gauges_domain.G.translate_exp`, `fits_in_type` (lines 1035–1039) matches both integer and
pointer scalar types in the same arm:

```ocaml
| Some (TSInt ir | TSPtr ir) ->
  if not is_cast &&
     ((ir.i_signed && Kernel.SignedOverflow.get ()) ||
      (not ir.i_signed && Kernel.UnsignedOverflow.get ()))
  then g (* Overflows are checked for this operation *)
```

Because `Eval_typ.pointer_range ()` sets `i_signed = false`, enabling `-warn-unsigned-overflow`
causes `PlusPI` and `MinusPI` (lines 1011–1014) to return `g` without checking whether a
`Base.null` (absolute-address) offset fits in `[0 .. 2^bits - 1]`. However, Eva does not emit
unsigned-overflow alarms on pointer arithmetic; when `-warn-invalid-pointer` is off (the default),
the cvalue domain wraps absolute addresses modulo `2^bits`. Stepping `char *p = (char *)16` down
by 1 in a 300-iteration loop produces a negative gauge offset while cvalue wraps `p` into the top
of the address space. Their intersection is empty (`Bottom`), so Eva reports
`NON TERMINATING FUNCTION` with 0 alarms and drops all code after the loop, whereas both cvalue
alone (`-eva -warn-unsigned-overflow`) and gauges without `-warn-unsigned-overflow` keep all 17
statements reachable (`__retres ∈ {0; 1}`).

## Scope Note

Decrementing a pointer below address 0 is undefined behaviour in ISO C99 (Clang UBSan reports
`applying non-zero offset to non-null pointer 0x000000000001 produced null pointer`), and enabling
`-warn-invalid-pointer` catches `(char *)16` with an invalid-pointer alarm. The defect is therefore
specifically an unsoundness of the gauges domain relative to Eva's default wrapping semantics for
absolute addresses.

## Duplicate Search

Searched the live `pub/frama-c` tracker (`glab api projects/780/issues?search=gauges` and
`projects/780/merge_requests?search=gauges`, 2026-12-06) and [`./README.md`](./README.md); zero
matching issues or merge requests found. Distinct from package `127`
([`./frama-c-eva-gauges-pointer-narrow-cast.md`](./frama-c-eva-gauges-pointer-narrow-cast.md)),
which affects non-null pointer casts at lines 1049–1050.

## Fix & Validation

Restrict the `SignedOverflow` / `UnsignedOverflow` shortcut in `fits_in_type` to `TSInt` only, so
`TSPtr` always runs the `Base.null` range check (while non-null pointer bases still take the
pointer branch).

Verified offline in `framac-master-audit:438c6df4`:

- Standalone reproducer transitions from exit 1 (before, on both `34.0~beta` and `master`
  `438c6df4`) to exit 0 (after).
- Regression test `plugins/eva/tests/value/gauges_absolute_pointer_wrap.c` fails on unpatched
  `master` and passes with the patch.
- Existing gauges tests (`plugins/eva/tests/value/gauges.c` in default and `-c gauges` configs)
  pass with zero oracle diffs.
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes, and `127` + `128` stack
  cleanly in `git am --3way --keep-non-patch`.
