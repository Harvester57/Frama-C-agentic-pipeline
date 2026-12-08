# [wp] reject -wp-par values below 1 at option parsing time

- Source branch: `fix/wp-par-range-check` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/71-wp-par-range-check.patch`](../patches/71-wp-par-range-check.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

`Wp_parameters.Procs` (`-wp-par`, in `plugins/wp/src/wp_parameters.ml`) had no range constraint. Passing `-wp-par 0` or any negative value passed command-line parsing and crashed inside Why3's `Prove_client.set_max_running_provers` with an unexpected `Invalid_argument` exception (exit 125).

## Reproducer

Reproduces identically on master (438c6df4) and 34.0~beta:

```c
/* par_repro.c */
/*@ requires x > 0;
    ensures \result > 0; */
int f(int x) {
  return x + 1;
}
```

```sh
frama-c -wp -wp-rte -wp-par 0 par_repro.c
frama-c -wp -wp-rte -wp-par -1 par_repro.c
```

- **Before:** both commands crash with exit 125 (`Unexpected error (Invalid_argument("Prove_client.set_max_running_provers"))`).
- **Expected / after:** both commands exit 1 at option parsing time with `[wp] User Error: argument of -wp-par must be at least 1.`.

## Change

- Added `Procs.set_range ~min:1 ~max:max_int` in `plugins/wp/src/wp_parameters.ml`.
- Added regression test `plugins/wp/tests/wp_acsl/par_range.i` (2 runs and 2 oracles for 0 and -1, exiting 1). No existing oracle changes.

Stacks cleanly via `git am --3way` in both orders with the `-wp-time-margin` validation fix in `wp_parameters.ml`.

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0, Alt-Ergo 2.6.4), verified on upstream master (438c6df4, originally drafted on 189053d4a2):

- **ptests on master (438c6df4):** `./dev/test.sh -p plugins/wp/tests/wp_acsl/par_range.i` passes cleanly.
- **New test on unpatched master:** fails with exit 125; passes with the patch (exit 1).
- **ptests suites:** full `./dev/test.sh -p plugins/wp` passes with zero diffs on existing oracles.
- **Standalone reproducer (3 cases):** 0 and -1 exit 1 with the user error and 1 exits 0.
- **Lint:** `./dev/check-files.sh -p HEAD~1` is clean (4 files).
- **Not run:** suites outside WP.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
