# Eva Builtins String: `return_top` Raises Uncaught `Error_Top` on `Cvalue.V.top`

- **Package:** `158`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Crash (uncaught `Abstract_interp.Error_Top`, exit 125 via public `Builtins_string` OCaml API)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/domains/cvalue/builtins_string.ml` (`return_top`, lines 302–305; `do_search`, lines 382–383)
- **Filing text:** [`./filing/158-eva-builtins-string-return-top-crash-issue.md`](./filing/158-eva-builtins-string-return-top-crash-issue.md)
- **MR text:** [`./filing/158-eva-builtins-string-return-top-crash-mr.md`](./filing/158-eva-builtins-string-return-top-crash-mr.md)
- **Reproducer:** [`./repro/158-eva-builtins-string-return-top-crash.sh`](./repro/158-eva-builtins-string-return-top-crash.sh) ([`158-eva-builtins-string-return-top-crash.ml`](./repro/158-eva-builtins-string-return-top-crash.ml))
- **Patch:** [`./patches/158-eva-builtins-string-return-top-crash.patch`](./patches/158-eva-builtins-string-return-top-crash.patch)

## Diagnosis

In `plugins/eva/src/domains/cvalue/builtins_string.ml` (lines 302–305 and 382–383):

```ocaml
let return_top ~length str =
  if length then Cvalue.V.top_int else
    let null = Cvalue.V.(add Base.null Ival.zero bottom) in
    Cvalue.V.fold_bases (fun b acc -> Cvalue.V.add b Ival.top acc) str null
```

`do_search` catches `Abstract_interp.Error_Top` and `Cvalue.V.Not_based_on_null` and calls `return_top ~length str`. When `length = false` (`strchr`, `wcschr`, `memchr`, `wmemchr`, `rawmemchr`), `return_top` invokes `Cvalue.V.fold_bases` on `str`. For a finite garbled mix (`Top (Base.SetLattice.Set _, _)`), `fold_bases` iterates over the known base set; for `Cvalue.V.top` (`Top (Base.SetLattice.Top, _)`), `fold_bases` raises `Abstract_interp.Error_Top`, which escapes `do_search`'s handler and aborts Frama-C with exit code 125.

In standard C analysis, garbled pointers carry a finite `Base.SetLattice.Set` rather than `Base.SetLattice.Top`, so `Cvalue.V.top` was not observed to reach `return_top` from C; the crash is reachable via the exported `Eva__Builtins_string` wrappers (`builtins_string.mli`).

## Verification & Fix

- Wrapped `Cvalue.V.fold_bases` in `return_top` with `try ... with Abstract_interp.Error_Top -> Cvalue.V.top` (strictly lines 302–305, stacking cleanly with `156` and `157`).
- Verified offline in `framac-master-audit:438c6df4`: standalone reproducer transitions from exit 1 (before, on both `34.0~beta` and `master` `438c6df4`) to exit 0 (after), regression test `plugins/eva/tests/builtins/string_return_top.i` fails on unpatched `master` and passes with the patch, `plugins/eva/tests/builtins` passes with zero diffs on existing oracles, and `./dev/check-files.sh -p HEAD~1` passes.
