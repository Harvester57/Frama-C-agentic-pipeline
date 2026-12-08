# [kernel] Lmap.merge: merging into top gives top

- Source branch: `fix/kernel-lmap-merge-into-top` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/120-kernel-lmap-merge-into-top.patch`](../patches/120-kernel-lmap-merge-into-top.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

`Lmap.merge ~into:Top m` returns `m`: the bases that `m` does not bind go from unknown to their default value. `merge ~into:m Top` already returns `Top`.

Before this change, on `master` at `438c6df4` and on 34.0~beta, the test module of this merge request prints:

```text
empty_into_top: empty map expected=top (ok: false)
map_into_top: map expected=top (ok: false)
top_into_map: top expected=top (ok: true)
bottom_into_map: bottom expected=bottom (ok: true)
bottom_into_top: bottom expected=bottom (ok: true)
map_into_map: map expected=map (ok: true)
```

After this change:

```text
empty_into_top: top expected=top (ok: true)
map_into_top: top expected=top (ok: true)
top_into_map: top expected=top (ok: true)
bottom_into_map: bottom expected=bottom (ok: true)
bottom_into_top: bottom expected=bottom (ok: true)
map_into_map: map expected=map (ok: true)
```

Eva stops the analysis when the cvalue state becomes top, so I found no C program that reaches `merge` with `~into:top`. The defect is on the kernel API, as seen by an external plug-in.

## Change

- In `src/kernel/services/abstract_interp/lmap.ml`, make `merge` return `Top` when either argument is `Top` (a `Bottom` second argument still gives `Bottom`, and `merge ~into:Bottom m` is still `m`).
- Add regression test `tests/misc/lmap_merge_into_top.i` (kernel API test through `MODULE:`).

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (2 of 6 cases, exit 1); passes after installing the patch (exit 0).
- **New test:** `tests/misc/lmap_merge_into_top.i` fails with the sources of `master` and passes with the patch.
- **ptests:** the whole default configuration (`./dev/test.sh -p`, every test directory of the tree) passes with zero diffs on existing oracles, on a tree that holds this patch together with the nine other patches of the same series on `src/kernel/services/abstract_interp`.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** the non-default test configurations.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
