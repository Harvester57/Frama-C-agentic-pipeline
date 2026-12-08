# [qed] fix Acst equality, substitution/binding, and consequence on Or/Imply

- Source branch: `fix/qed-term-acst-consequence` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/191-wp-qed-term-acst-consequence-soundness.patch`](../patches/191-wp-qed-term-acst-consequence-soundness.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2836.

## Problem

Three soundness defects in `src/lib/qed/term.ml` break extensional equality, logical equivalence, and variable binding/substitution for constant arrays and boolean formulas:

- `eq_symb` and `neq_symb` rewrote comparisons between an array update and a constant array by equating or separating the base array directly with the constant array, ignoring that the update overwrites an index. When the base array differs from the constant value only at the overwritten index, substituting the base array disagrees with direct evaluation.
- `consequence_aux` called `consequence_and` instead of `consequence_or` in the disjunction branch, inverting filtering and absorption on `Or`, and caught `Absorbent` in the implication branch by returning false instead of true when a premise contradicts the hypothesis.
- `lc_alpha` and `rebuild` returned constant-array terms without applying their callback to the stored value expression, leaving bound variables open under quantifiers and free variables untouched by substitution.

## Change

- Restrict the `Acst` vs `Aset` rules in `eq_symb` and `neq_symb` so they only discharge the comparison directly when the updated value is already known to differ from the constant-array value, keeping the symbolic equality or disequality otherwise.
- Switch the `Or` branch of `consequence_aux` to `consequence_or` and return true when `Absorbent` is raised on an `Imply` premise.
- Recurse into the value expression of `Acst` in both `lc_alpha` and `rebuild`.
- Add regression test `plugins/wp/tests/wp/qed_term_acst_consequence.i` (with companion OCaml module and oracle).

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on `master` `438c6df4` (8 of 8 checks fail); passes after installing the patch (8 of 8 checks pass, exit 0).
- **ptests:** `./dev/test.sh -p plugins/wp/tests/wp/qed_term_acst_consequence.i` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/wp/tests/wp plugins/wp/tests/wp_acsl plugins/wp/tests/wp_bts plugins/wp/tests/wp_plugin plugins/wp/tests/wp_typed` passes with zero diffs on existing oracles, both standalone and stacked with the companion WP `Cmath`/`Cint` simplifier patch.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** `qualif` prover suites and test suites outside `plugins/wp/tests`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
