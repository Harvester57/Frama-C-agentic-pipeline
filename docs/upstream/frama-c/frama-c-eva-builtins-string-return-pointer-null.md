# Eva Builtins String: `return_pointer` Overwrites `Base.null` Addresses with `{0}`

- **Package:** `157`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (drops all matched absolute addresses on `Base.null`, returning `{0}` with 0 alarms)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/domains/cvalue/builtins_string.ml` (`return_pointer`, line 298)
- **Filing text:** [`./filing/157-eva-builtins-string-return-pointer-null-issue.md`](./filing/157-eva-builtins-string-return-pointer-null-issue.md)
- **MR text:** [`./filing/157-eva-builtins-string-return-pointer-null-mr.md`](./filing/157-eva-builtins-string-return-pointer-null-mr.md)
- **Reproducer:** [`./repro/157-eva-builtins-string-return-pointer-null.sh`](./repro/157-eva-builtins-string-return-pointer-null.sh) ([`157-eva-builtins-string-return-pointer-null.c`](./repro/157-eva-builtins-string-return-pointer-null.c))
- **Patch:** [`./patches/157-eva-builtins-string-return-pointer-null.patch`](./patches/157-eva-builtins-string-return-pointer-null.patch)

## Diagnosis

In `plugins/eva/src/domains/cvalue/builtins_string.ml` (lines 290–299), `return_pointer` adds NULL via:

```ocaml
  if zero || Base.Map.exists (fun _base t -> t.null) basemap
  then Cvalue.V.add Base.null Ival.zero cvalue
  else cvalue
```

`Cvalue.V.add` replaces the map binding for `Base.null` instead of joining with it. Under `-absolute-valid-range`, valid absolute addresses (such as `0x100` or `0x200`) live on `Base.null`. When `strchr`, `memchr`, `wcschr`, or `wmemchr` may also fail to match (and thus return NULL), `return_pointer` overwrites the `Base.null` binding `{256}` / `{512}` with `{0}`, leaving `{0}` as the sole return value with zero alarms.

## Verification & Fix

- Replacing line 298 with `then Cvalue.V.join Cvalue.V.singleton_zero cvalue` (strictly single-line edit, stacking cleanly with `156` and `158`) preserves all non-zero offsets on `Base.null` alongside `{0}`.
- Verified offline in `framac-master-audit:438c6df4`: standalone reproducer transitions from exit 1 (before, on both `34.0~beta` and `master` `438c6df4`) to exit 0 (after), regression test `plugins/eva/tests/builtins/string_null_base.c` fails on unpatched `master` and passes with the patch, `plugins/eva/tests/builtins` passes with zero diffs on existing oracles, and `./dev/check-files.sh -p HEAD~1` passes.
