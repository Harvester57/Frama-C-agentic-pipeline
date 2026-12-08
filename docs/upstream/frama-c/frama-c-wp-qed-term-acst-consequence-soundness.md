# WP Qed.Term: Soundness Defects in Constant-Array Equality, Consequence Simplification, and Acst Substitution/Binding

- **Package:** `191`
- **Tracker:** `pub/frama-c` (`[WP]`)
- **Severity:** Three soundness defects in `Qed.Term` (`src/lib/qed/term.ml`)
- **Affected versions:** Frama-C `master` (`438c6df4`, `35.0~~dev (Bromine)`) (originally identified during differential verification against `34.0~beta (Selenium)`)
- **Affected files:** `src/lib/qed/term.ml` (`consequence_aux`, lines 1742–1772; `eq_symb`, lines 1868–1871; `neq_symb`, lines 1933–1936; `lc_alpha`, line 2170; `rebuild`, line 2256)
- **Filing text:** [`./filing/191-wp-qed-term-acst-consequence-soundness-issue.md`](./filing/191-wp-qed-term-acst-consequence-soundness-issue.md)
- **Reproducer:** [`./repro/191-wp-qed-term-acst-consequence-soundness.sh`](./repro/191-wp-qed-term-acst-consequence-soundness.sh) ([`repro.ml`](./repro/191-wp-qed-term-acst-consequence-soundness.ml))
- **Patch:** [`./patches/191-wp-qed-term-acst-consequence-soundness.patch`](./patches/191-wp-qed-term-acst-consequence-soundness.patch) ([MR text](./filing/191-wp-qed-term-acst-consequence-soundness-mr.md))
- **Tracking issues (`Harvester57/Frama-C-verification`):** `#154`, `#155`, `#156`

## Diagnosis

All three defects live in `src/lib/qed/term.ml` on `master` (`438c6df4`):

1. **`eq_symb` / `neq_symb` drop index overwrite on `Aset` vs `Acst` (`#154`, soundness):**
   - Lines 1869–1870 rewrite `Acst(_, v0) = Aset(m, _, v)` and `Aset(m, _, v) = Acst(_, v0)` into `conjunction [e_eq v v0; e_eq m y]`, and lines 1934–1935 apply the dual disjunction for `neq_symb`.
   - When `m = Aset([0..], 5, 1)`, `Aset(m, 5, 0)` is extensionally equal to `[0..]` (`direct = true`), yet substituting `m` into the rewritten equality `[0..] = m` evaluates to `false` (and `neq_symb` evaluates to `true`).
   - Only when `v != v0` can the equality be discharged directly to `false` (and disequality to `true`).

2. **`consequence_aux` uses `consequence_and` on `Or` and returns `e_false` on contradictory `Imply` premise (`#155`, soundness):**
   - `src/lib/qed/logic.ml:526–527` specifies that `consequence h a` returns `b` satisfying `h -> (a <-> b)`.
   - Line 1751 of `term.ml` calls `consequence_and hs xs` in the `| Or xs ->` arm instead of `consequence_or hs xs` (defined on line 1699 and used properly by `implication_or` on line 1719). As a result, `consequence (a && b) (a || b)` filters out both disjuncts and returns `false`, while `consequence a (!a || b)` hits `Absorbent` on `!a` and returns `true` (false when `a = true, b = false`).
   - Line 1769 in the `| Imply (xs, b) ->` arm catches `Absorbent` from `consequence_and hs xs` and returns `e_false` instead of `e_true`, turning a vacuously true implication `(!a && b) ==> c` under `a` into `false`.

3. **`lc_alpha` and `rebuild` skip recursing into `Acst(t, v)` (`#156`, soundness):**
   - Line 2170 (`lc_alpha`) writes `| Acst(t, v) -> c_const t v` without applying `f` to `v`. Closing a bound variable with `e_forall [x] (m = [x..])` leaves `x` free in the quantified term and breaks alpha-opening via `e_unbind`.
   - Line 2256 (`rebuild`) writes `| Acst(t, v) -> e_const t v` without applying `f` to `v`, so `e_subst_var x 42 [x..]` returns `[x..]` unchanged.

## Reachability Note

Inspection of `plugins/wp/src/` on `438c6df4` confirms:

- `Cvalues.init_value` (`plugins/wp/src/Cvalues.ml:162–164`) constructs `Acst` terms only from closed ground boolean constants (`e_true`/`e_false`) for array initialization, and WP does not equate an `Aset` update term with `Acst` in `MemVar`.
- `Qed.Term.consequence` is exported in `src/lib/qed/logic.ml:526` but has no current callers in `plugins/wp/src/` (`WpTac.ml:230, 316` contain `TODO` comments for adopting it).
- Therefore all three defects are currently reached via the public `Qed.Term` / `Wp.Lang.F` OCaml API and are reproduced cleanly via `frama-c -load-module`.

## Formal Witness Reference

Each defect is formally refuted against its specification in `wp-qed-verified/rocq/NegativeWitnesses.v`:

- `refute_buggy_qed_acst_aset_eq` / `fixed_qed_acst_aset_eq_satisfies_spec`
- `refute_buggy_qed_consequence_or_imply` / `fixed_qed_consequence_or_imply_satisfies_spec`
- `refute_buggy_qed_acst_subst_alpha` / `fixed_qed_acst_subst_alpha_satisfies_spec`

## Duplicate Search

Checked [`./README.md`](./README.md) and ran read-only `glab api` searches on `pub/frama-c` (issues and merge requests, all states, 2026-12-08) for `Acst`, `consequence`, `lc_alpha`, and `term.ml`. No duplicate issue or merge request exists.

## Verification

Verified offline (`--network=none`) inside `framac-dropin-src:local` (`35.0~~dev (Bromine)`, `master` `438c6df4c2ad8f2de022cf866ed56a30e685117a`, Debian GNU/Linux 13 trixie, glibc 2.41, gcc 14.2.0):

- [`./repro/191-wp-qed-term-acst-consequence-soundness.sh`](./repro/191-wp-qed-term-acst-consequence-soundness.sh) exits `1` before the patch (`RESULT: bug present (8 of 8 checks fail)`) and exits `0` after installing [`./patches/191-wp-qed-term-acst-consequence-soundness.patch`](./patches/191-wp-qed-term-acst-consequence-soundness.patch) (`RESULT: fixed`, 8 of 8 checks pass).
- Regression test `plugins/wp/tests/wp/qed_term_acst_consequence.i` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/wp/tests/wp plugins/wp/tests/wp_acsl plugins/wp/tests/wp_bts plugins/wp/tests/wp_plugin plugins/wp/tests/wp_typed` passes with zero diffs on existing oracles (standalone and stacked with `192`); `./dev/check-files.sh -p HEAD~1` passes.
