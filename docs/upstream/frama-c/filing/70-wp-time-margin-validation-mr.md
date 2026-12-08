# [wp] validate -wp-time-margin as a finite non-negative float and fix manual default

- Source branch: `fix/wp-time-margin-validation` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/70-wp-time-margin-validation.patch`](../patches/70-wp-time-margin-validation.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

`Wp_parameters.TimeMargin` (`-wp-time-margin`) was declared as a string parameter and parsed lazily via unguarded `float_of_string` in `VCS.ml` and `ProofEngine.ml`. Passing `-wp-time-margin 1s` (invited by the WP manual, which stated the default was 5s while the code defaulted to 0.5) passed option parsing, ran all provers, and then crashed with an unexpected error (exit 125). Non-finite and negative values (nan, inf, -1) were accepted silently.

## Reproducer

Reproduces identically on master (438c6df4) and 34.0~beta:

```c
/* margin.c */
/*@ requires 0 <= x && x < 100;
    ensures \result == x * x && \result >= 0; */
int sq(int x) {
  return x * x;
}
```

```sh
frama-c -wp -wp-timeout 5 -wp-time-margin 1s margin.c
frama-c -wp -wp-timeout 5 -wp-time-margin nan margin.c
```

- **Before:** `-wp-time-margin 1s` runs Alt-Ergo and then crashes with `Unexpected error (Failure("float_of_string"))` (exit 125). Passing nan, inf, or -1 exits 0 silently.
- **Expected / after:** invalid, non-finite, and negative values are rejected at command-line parsing time with a clean user error (exit 1) before provers run, and the manual documents the 0.5-second default.

## Change

- Changed `TimeMargin` in `plugins/wp/src/wp_parameters.{ml,mli}` from string to float (default 0.5) with a non-negative range and a set-hook rejecting non-finite floats.
- Removed the lazy `float_of_string` calls in `plugins/wp/src/VCS.ml` and `plugins/wp/src/ProofEngine.ml`.
- Updated `plugins/wp/doc/manual/wp_plugin.tex` so the default reads 0.5 seconds, and updated `tests/misc/oracle/help-messages.32.res.oracle` for the float option help text.
- Added regression test `plugins/wp/tests/wp_acsl/time_margin.i` (4 runs and 4 oracles covering 1s, nan, inf, and -1). No other existing oracle changes.

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0, Alt-Ergo 2.6.4), verified on upstream master (438c6df4, originally drafted on 189053d4a2):

- **ptests on master (438c6df4):** `./dev/test.sh -p plugins/wp/tests/wp_acsl/time_margin.i tests/misc/help-messages.i` passes cleanly.
- **New test on unpatched master:** fails with exit 125 / silent exit 0; passes with the patch.
- **Standalone reproducer (5 cases):** invalid inputs exit 1 cleanly and 0.25 exits 0.
- **Lint:** `./dev/check-files.sh -p HEAD~1` is clean (11 files).
- **Not run:** LaTeX manual build (no LaTeX in container) and suites outside WP and `tests/misc/help-messages.i`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
