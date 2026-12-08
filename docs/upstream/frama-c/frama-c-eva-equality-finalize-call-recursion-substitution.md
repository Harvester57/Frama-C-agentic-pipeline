# Eva Equality Domain: `finalize_call` Ignores Recursion Substitution, Proving a True Assertion Invalid

- **Package:** `184`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness (Equality domain proves a concretely true assertion `invalid` and stops propagation)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:**
  - `plugins/eva/src/domains/equality/equality_domain.ml` (`finalize_call`, lines 501–514)
- **Filing text:** [`./filing/184-eva-equality-finalize-call-recursion-substitution-issue.md`](./filing/184-eva-equality-finalize-call-recursion-substitution-issue.md)
- **Reproducer:** [`./repro/184-eva-equality-finalize-call-recursion-substitution.sh`](./repro/184-eva-equality-finalize-call-recursion-substitution.sh) ([`184-eva-equality-finalize-call-recursion-substitution.c`](./repro/184-eva-equality-finalize-call-recursion-substitution.c))
- **Patch:** none (draft issue package; from `Frama-C-verification` GH `#181` in `dropin-integration/`)

## Diagnosis

In `plugins/eva/src/domains/equality/equality_domain.ml` (lines 501–514), `finalize_call ~pos:_ call _recursion ~pre ~post` discards its `_recursion` argument and kills `pre` directly with `post`'s `modif` zone. During a recursive call (`-eva-unroll-recursive-calls 2`), Eva renames the caller frame's bases into copy bases; the recursive callee's write `*p = 99` into `&a` therefore lands in `modif` under the renamed copy base of `a`. Killing `pre` with the un-reverted `modif` leaves `{a = b}` alive in the caller, so `out_d = a - b` evaluates to `0` and `assert d_ge_97: out_d >= 97` is reported `invalid`.

This defect is distinct from package `130` (`Make.kill` subtracting `Deleted` zones from `modified_zone`): here `a` is a formal parameter not written locally before `leave_scope`, so fixing `Make.kill` alone does not eliminate it. It belongs to the same family as packages `139` (Octagons), `164` (SymbolicLocs), and `181` (Inout).

## Proposed Fix

When `recursion` is `Some r`, revert copy bases in `post`'s modified zone through `r.base_substitution` (or kill the caller's substituted/withdrawn variables in `pre`) before computing `pre'` and merging with `post`.

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv); distinct from package `130` (cross-referenced as `#ISSUE-130`).

## Verification

Verified offline in both `framac-analysis:latest` (`34.0~beta`) and `framac-dropin-src:local` (`master` `438c6df4`):

- Both images report `assertion 'd_ge_97' got status invalid (stopping propagation)` under `-eva-domains equality -eva-unroll-recursive-calls 2` (cvalue-only reports `unknown`; `gcc -std=c99 -Wall -Wextra -fsanitize=undefined,address` exits 0).
- `184-eva-equality-finalize-call-recursion-substitution.sh` exits 1 on `master` `438c6df4`.
