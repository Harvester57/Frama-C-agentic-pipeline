# Kernel: `Memory_zone.of_bases` Includes the Bit Past the End of Each Base

- **Package:** `124`
- **Tracker:** `pub/frama-c` (`[Kernel]`)
- **Severity:** Precision defect of a kernel API function (the zone is one bit too large per base; an over-approximation)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `src/kernel/services/abstract_interp/memory_zone.ml` (`of_bases`, lines 68-74)
- **Origin:** `Model_core` differential probe of the sibling verification repository (`model-verified/diff/diff_report.json`, `bug_memory_zone_of_bases_extra_bit`)
- **Filing text:** [`./filing/124-kernel-memory-zone-of-bases-extra-bit-issue.md`](./filing/124-kernel-memory-zone-of-bases-extra-bit-issue.md)
- **MR text:** [`./filing/124-kernel-memory-zone-of-bases-extra-bit-mr.md`](./filing/124-kernel-memory-zone-of-bases-extra-bit-mr.md)
- **Reproducer:** [`./repro/124-kernel-memory-zone-of-bases-extra-bit.sh`](./repro/124-kernel-memory-zone-of-bases-extra-bit.sh) ([`124-kernel-memory-zone-of-bases-extra-bit.ml`](./repro/124-kernel-memory-zone-of-bases-extra-bit.ml))
- **Patch:** [`./patches/124-kernel-memory-zone-of-bases-extra-bit.patch`](./patches/124-kernel-memory-zone-of-bases-extra-bit.patch)

## Symptom

`Memory_zone.of_bases bases` is documented as the zone that covers the given bases. For a base of `size` bits it binds the interval `[0..size]`, one bit past the end of the base: `of_bases {int x}` is `x[0..32]`, while the bits of `x` are `x[0..31]` (what `Locations.enumerate_bits (Locations.of_base x)` returns).

Output of the reproducer before the fix (identical on `master` `438c6df4` and 34.0~beta):

```text
int: of_bases = of_bases_g32{[0..32]}
int: expected = of_bases_g32{[0..31]} (ok: false)
char: of_bases = of_bases_g8{[0..8]}
char: expected = of_bases_g8{[0..7]} (ok: false)
both: of_bases = of_bases_g32{[0..32]} of_bases_g8{[0..8]}
both: expected = of_bases_g32{[0..31]} of_bases_g8{[0..7]} (ok: false)
```

Each interval ends one bit later: `[0..32]` and `[0..8]`.

After the fix:

```text
int: of_bases = of_bases_g32{[0..31]}
int: expected = of_bases_g32{[0..31]} (ok: true)
char: of_bases = of_bases_g8{[0..7]}
char: expected = of_bases_g8{[0..7]} (ok: true)
both: of_bases = of_bases_g32{[0..31]} of_bases_g8{[0..7]}
both: expected = of_bases_g32{[0..31]} of_bases_g8{[0..7]} (ok: true)
```

## Diagnosis

`of_bases` (`src/kernel/services/abstract_interp/memory_zone.ml`, lines 68 to 74 on `438c6df4`) uses `Int_Intervals.inject_bounds Z.zero size`. The bounds of `inject_bounds` are inclusive (`src/kernel/services/abstract_interp/offsetmap.ml`, line 2482), so the upper bound must be `size - 1`.

**Reach.** `of_bases` has two callers in the tree, both in Eva: the `overwrite` functions of the equality domain (`plugins/eva/src/domains/equality/equality_domain.ml`, line 548) and of the experimental inout domain (`plugins/eva/src/domains/inout_domain.ml`, line 257). The zone is used there as an over-approximation of what is modified, so the extra bit can only cost precision. I did not look for a C program that shows a difference; the whole test suite has no oracle change with the fix.

## Duplicate Search

- **Local packages:** no package of this directory covers this function (searched the analysis documents and filing texts for the function and module names). The nearest ones are `106` to `109` (`Offsetmap` and `V_Or_Uninitialized`, opened as `!111` to `!114`), which are in other modules.
- **Live tracker (read-only, 2026-12-05):** searched the issues and merge requests of `pub/frama-c`, all states, for `overlaps`, `Lmap_bitwise`, `lmap`, `add_binding`, `paste_offsetmap`, `inject_interval`, `valid_offset`, `of_bases`, `Memory_zone`, `register_memory_var` and `int_val.ml`. No issue or merge request describes this defect.

## Fix & Validation

Use `Z.pred size` as upper bound. A base of size 0 then has an empty interval, which a zone must not bind, so the zone is built by joining the bases one by one instead of `M.from_shape`.

- In `src/kernel/services/abstract_interp/memory_zone.ml`, use `size - 1` as upper bound, and bind nothing for a base of size 0 (the zone is built with `join` and `inject` instead of `M.from_shape`, which cannot skip a base).
- Add regression test `tests/misc/memory_zone_of_bases.i` (kernel API test through `MODULE:`). The test has no base of size 0: that case follows from `inject`, which gives the bottom zone for an empty interval.

Validated with `tools/upstream_audit/revalidate.sh package 124` in a fresh offline container of `framac-master-audit:438c6df4`:

- The patch applies with `git am` on `438c6df4` as a single commit.
- The new test `tests/misc/memory_zone_of_bases.i` fails with the sources of `master` and passes with the patch.
- The reproducer exits 1 before (3 of 3 cases fail) on `master` `438c6df4` and on 34.0~beta, and exits 0 once the patched Frama-C is installed.
- `./dev/check-files.sh -p HEAD~1` passes.
- The whole default ptests configuration (`./dev/test.sh -p`) passes with zero diffs on a tree that holds the ten patches `116` to `122` and `124` to `126` together. The non-default configurations were not run.

## Pipeline Impact

None. The pipeline does not call this function itself, and no result of Eva or WP on a C program was found to depend on the defect. The package exists because the function is part of the kernel API that external plug-ins use.
