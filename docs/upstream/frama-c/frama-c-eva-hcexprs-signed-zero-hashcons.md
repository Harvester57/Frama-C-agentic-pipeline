# Eva Hcexprs: Signed-Zero Hash-Consing Conflation (`+0.0` vs `-0.0`) Causes Equality Domain to Prove True Assertion Invalid

- **Package:** `182`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness (Equality domain proves a true assertion `invalid` under `-warn-special-float none`)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:**
  - `plugins/eva/src/domains/hcexprs.ml` (`E.equal`/`E.hash`, lines 36–53; `HCE`, lines 74–94)
  - `plugins/eva/src/ast/eva_ast_types.ml` (`CReal`, line 61)
- **Filing text:** [`./filing/182-eva-hcexprs-signed-zero-hashcons-issue.md`](./filing/182-eva-hcexprs-signed-zero-hashcons-issue.md)
- **Reproducer:** [`./repro/182-eva-hcexprs-signed-zero-hashcons.sh`](./repro/182-eva-hcexprs-signed-zero-hashcons.sh) ([`182-eva-hcexprs-signed-zero-hashcons.c`](./repro/182-eva-hcexprs-signed-zero-hashcons.c))
- **Patch:** none (draft issue package; from `Frama-C-verification` GH `#117` in `inout-sign-verified/`)

## Diagnosis

`Hcexprs.E` (`hcexprs.ml:36–53`) compares and hashes expressions using `Eva_ast.Exp.equal` and `Eva_ast.Exp.hash`. Because `Eva_ast_types.constant` (`eva_ast_types.ml:61`) represents floating-point constants as `CReal of float * fkind * string option` with derived OCaml float equality (`+0.0 = -0.0`), folded constants produced by `Eva_ast.const_fold` (with source text `None`) conflate `+0.0` and `-0.0`.

In `182-eva-hcexprs-signed-zero-hashcons.c`, `w = a * -0.0` and `t = a * -(-0.0)` fold to `a * (-0.0)` and `a * (+0.0)` with `None` source text. `HCE.of_exp` hash-conses `a * -(-0.0)` to the `HCE` of `a * -0.0`, putting `t`, `w`, and `a * -0.0` in the same Equality equivalence class. Inside `if (a > 0)`, Eva evaluates `t` as `-0.0` and `r = 1.0 / t` as `-inf`, proving the true assertion `pos_inf: r > 0` invalid (while concrete C gives `t = +0.0`, `r = +inf`).

## Proposed Fix

Compare and hash `CReal` float payloads by their IEEE-754 bit representation (`Int64.bits_of_float`) in `Eva_ast` / `Hcexprs.E` so `+0.0` and `-0.0` are distinct hash-consing keys.

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv); zero duplicates found (distinct from `Ival.narrow {0} {-0.0}` and package `129` `Hcexprs.syntactic_lvalues`).

## Verification

Verified offline in both `framac-analysis:latest` (`34.0~beta`) and `framac-master-audit:438c6df4` (`master` `438c6df4`):

- Both images report `assertion 'pos_inf' got status invalid (stopping propagation)` under `-eva-domains equality -warn-special-float none` (control without equality reports `unknown`).
- `182-eva-hcexprs-signed-zero-hashcons.sh` exits 1 on `master` `438c6df4`.
