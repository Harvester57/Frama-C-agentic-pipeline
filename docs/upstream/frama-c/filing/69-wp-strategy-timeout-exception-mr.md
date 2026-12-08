# [wp] catch Failure when parsing strategy prover timeouts

- Source branch: `fix/wp-strategy-timeout-exception` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/69-wp-strategy-timeout-exception.patch`](../patches/69-wp-strategy-timeout-exception.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

In `plugins/wp/src/ProofStrategy.ml` (`parse_provers`), both `int_of_string` and `float_of_string` were wrapped in an `Invalid_argument` handler to emit an invalid-timeout error. Because those OCaml functions raise `Failure`, the handler was unreachable: any strategy prover timeout with a suffix (such as 2u or 2.5f) or an overflowing integer aborted Frama-C with an internal error (exit 4) instead of a clean annotation error (exit 1).

## Reproducer

Reproduces identically on master (438c6df4) and 34.0~beta:

```c
/* strat_int.i */
/*@ lemma dummy: \forall integer i; i < 0 ==> i < 1; */
/*@
  strategy S: \prover("Alt-Ergo", 2u);
  proof S: dummy;
*/
```

```sh
frama-c -wp -wp-timeout 5 strat_int.i
```

Using 2.5f or 99999999999999999999 as the timeout triggers the same internal error.

- **Before:** aborts with exit 4 (`Failure: Typechecking ACSL extension strategy raised exception Failure("int_of_string")` or `Failure("float_of_string")`).
- **Expected / after:** exits 1 cleanly with the `Invalid timeout` annotation error.

## Change

- In `plugins/wp/src/ProofStrategy.ml`: catch `Failure _` instead of `Invalid_argument _` around both string conversions, and reject non-finite or negative float timeouts.
- Added regression test `plugins/wp/tests/wp_acsl/strategy_timeout.c` (3 runs and 3 oracles covering 2u, 2.5f, and integer overflow, exiting 1). No existing oracle changes.

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0), verified on upstream master (438c6df4, originally drafted on 189053d4a2):

- **ptests on master (438c6df4):** `./dev/test.sh -p plugins/wp/tests/wp_acsl/strategy_timeout.c` passes cleanly.
- **New test on unpatched master:** fails with exit 4; passes with the patch (exit 1).
- **ptests suites:** full `./dev/test.sh -p plugins/wp` passes with zero diffs on existing oracles.
- **Standalone reproducer (3 cases):** flips from 3 of 3 aborting with exit 4 to 3 of 3 exiting 1 with `Invalid timeout`.
- **Lint:** `./dev/check-files.sh -p HEAD~1` is clean (5 files).
- **Not run:** suites outside WP.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
