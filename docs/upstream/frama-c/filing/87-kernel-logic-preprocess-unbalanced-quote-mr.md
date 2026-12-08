# [kernel] avoid fatal error when logic preprocessing aborts on malformed input

- Source branch: `fix/kernel-logic-preprocess-unbalanced-quote` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/87-kernel-logic-preprocess-unbalanced-quote.patch`](../patches/87-kernel-logic-preprocess-unbalanced-quote.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

When `Logic_preprocess` (`src/kernel/internals/parsing/logic_preprocess.mll`) encountered an unbalanced quote or a C23 digit separator (`1'000`) inside an ACSL annotation, the character or string lexer scanned to EOF and called `abort_preprocess` without writing a closing annotation marker. `preprocess_annots` then ran `cpp` and hit end-of-file, aborting Frama-C with an internal error (`too few annotations in result file while preprocessing annotations`, exit 4).

## Reproducer

Reproduces identically on master (438c6df4) and 34.0~beta:

```c
/* unbalanced_str.c */
void f(void) {
  //@ check o5: "abc == 1;
}
```

```c
/* c23_sep.c */
void f(void) {
  //@ check c23: 1'000 == 1000;
}
```

```sh
frama-c -no-autoload-plugins unbalanced_str.c
frama-c -no-autoload-plugins c23_sep.c
```

- **Before:** prints a user error and then aborts with exit 4 (`Frama-C aborted: internal error (too few annotations in result file while preprocessing annotations)`).
- **Expected / after:** reports the user error cleanly and exits 1 (`invalid user input`) without triggering an internal error.

## Change

- In `src/kernel/internals/parsing/logic_preprocess.mll`: track in-annotation and aborted state (reset on each file), close any open annotation and strip surrounding quotes from the current filename inside `abort_preprocess`. Handle EOF in `annot`, and skip invoking `cpp` when aborted so preprocessing falls back directly to the unpreprocessed file.
- Added regression test `tests/spec/pp_unbalanced_quote.c` (plus 6 oracles covering unbalanced string, C23 digit separator, and unbalanced char). No existing oracle changes.

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0), verified on upstream master (438c6df4, originally drafted on 189053d4a2):

- **ptests on master (438c6df4):** `./dev/test.sh -p tests/spec/pp_unbalanced_quote.c` passes cleanly.
- **New test on unpatched master:** aborts with exit 4 instead of exiting 1; passes with the patch.
- **ptests suites:** `tests/spec` passes with zero diffs on existing oracles.
- **Standalone reproducer (3 cases):** flips from 3 of 3 aborting with exit 4 to 3 of 3 exiting 1 with clean user errors.
- **Lint:** `./dev/check-files.sh -p HEAD~1` is clean (8 files).
- **Not run:** suites outside `tests/spec`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
