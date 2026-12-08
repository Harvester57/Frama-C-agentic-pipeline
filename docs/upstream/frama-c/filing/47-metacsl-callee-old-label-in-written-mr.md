# [meta] do not copy callee Old/Pre/Here labels into \written and \read instances

- Source branch: `fix/meta-callee-labels-in-written` on the fork of `pub/meta`; target branch `master`.
- Based on: `0549954`. Patch: [`../patches/47-metacsl-callee-old-label-in-written.patch`](../patches/47-metacsl-callee-old-label-in-written.patch)
- `pub/meta` has no merge request template, so the description has no contribution checkboxes.

<!-- Everything below this line is the merge request description. Tracker: pub/meta (MetAcsl), not pub/frama-c. -->

Related to pub/frama-c#2832.

## Problem

At a call to a function known by its contract, `inspect_contract` in `meta_annotate.ml` substitutes actual arguments for formals in the callee's assigns, from, and assumes clauses, and places the resulting instance as an assertion in the caller. Because the contract's logic labels are copied unchanged:

- The Old label (from explicit `\old` or an implicitly labelled logic function such as `strlen(s)` in an assigns clause) is invalid in a statement annotation. `-check` aborts with an AST integrity error, printed code fails to re-parse, WP aborts with `LabelError`, and E-ACSL aborts with an internal error.
- The Pre label is accepted in the caller, but refers to the caller's entry state rather than the state before the call, letting WP prove false properties.
- The Here label in a callee's assumes or assigns clause denotes the callee's pre-state, but under an After property the assertion follows the call so Here evaluates in the post-state instead, again letting WP prove false properties.

## Reproducer

Reproduces on pub/meta (0549954) with Frama-C master (438c6df4), and on MetAcsl 0.12~beta with Frama-C 34.0~beta:

```c
/* callee_labels.c */
char out[8];
int secret;
int n;

/*@ logic integer len{L}(int *p) = \at(*p, L); */

#if defined(USE_PRE)
/*@ assigns d[0 .. \at(*p, Pre)]; */
#else
/*@ assigns d[0 .. len(p)]; */ /* typed as len{Old}(p) */
#endif
void fill(char *d, int *p);

/*@ assigns n; ensures n == 7; */
void set7(void) { n = 7; }

/*@ requires n == 2; */
void caller(void) {
  set7();
  fill(out, &n); /* writes out[0 .. 7] */
}

/*@ meta \prop, \name(stays_in_prefix), \targets({caller}), \context(\writing),
      \subset(\written, out + (0 .. 3));
*/
```

```sh
frama-c -check callee_labels.c -meta -then-last -wp
frama-c -cpp-extra-args=-DUSE_PRE callee_labels.c -meta -then-last -wp
```

- **Before:** the default run keeps `len{Old}(&n)` and aborts `-check` (undeclared label Old), WP (`LabelError`), and E-ACSL. With `-DUSE_PRE`, the assertion keeps `\at(*(&n), Pre)` (reading n == 2 at caller entry instead of 7 before fill), so WP proves all goals including the false stays_in_prefix property.
- **Expected / after:** the pre-state labels map to Before, which resolves to Here before the call (and `meta_pre_N` after the call under After properties); `-check`, re-parse, and E-ACSL succeed, and WP does not prove the false property.

## Change

- In `meta_annotate.ml` (`inspect_contract`, 11 lines added): map `BuiltinLabel (Old | Pre | Here)` to MetAcsl's Before label inside the substitution visitor, leaving Init and Post unchanged. `replace_after_before` then turns Before into Here for pre-call assertions and into a call-site `meta_pre_N` label for After properties across writing, reading, and assumes clauses.
- Added regression test `tests/meta/callee_labels.c` (4 oracles across default and fold configurations, with and without `-meta-quantify-range`) and a `CHANGELOG.md` entry under Version dev. No existing oracle changes.

Scope note: Post in an assigns clause and unlabelled memory reads (`*p`) under After properties are not changed.

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, gcc 14.2.0), verified on pub/meta (0549954) built against Frama-C master (438c6df4), and earlier on 4f43801390 with 34.0~beta:

- **Suites on 0549954 + Frama-C 438c6df4:** `frama-c-test.sh -p tests/meta tests/meta-wp` passes in both default and fold configurations with zero diffs on existing oracles.
- **New test on unpatched master:** all 4 runs of `tests/meta/callee_labels.c` fail `-check` with exit 4 (undeclared label Old); all 4 pass and re-parse cleanly with the patch.
- **Reproducer cases:** default, `-DUSE_OLD`, `-DUSE_PRE`, After with Here in assumes, and reading instances all pass (false properties are no longer proved by WP; E-ACSL and `-check` succeed).
- **Not run:** `tests/meta-deduce` (SWI-Prolog not installed) and header/lint checks.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
