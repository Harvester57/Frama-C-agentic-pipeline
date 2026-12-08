# Eva Domain_builder.Restrict: Taint Drops on No-Write Modes and `cvalue` Mode Restriction Fails

- **Package:** `177`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness + Crash (`Taint_domain.logic_assign None` proves false `Valid` on `!\tainted(out)` under `taint:copy-` / `taint:copy+r`; `-eva-domains-function=cvalue:f+r` causes false sure invalid alarm and dead code; `cvalue:f+w` aborts with internal error exit 4)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:**
  - `plugins/eva/src/domains/taint_domain.ml` (`logic_assign`, lines 732–734)
  - `plugins/eva/src/domains/domain_builder.ml` (`Restrict.make_query`, lines 423–430; `Restrict.assign`, lines 469–478; `Restrict.start_call`, lines 499–512; `Restrict.lift`, lines 571–576)
  - `plugins/eva/src/engine/abstractions.ml` (`Config.configure`, lines 779–800)
- **Filing text:** [`./filing/177-eva-domain-restrict-taint-and-cvalue-mode-issue.md`](./filing/177-eva-domain-restrict-taint-and-cvalue-mode-issue.md)
- **Reproducer:** [`./repro/177-eva-domain-restrict-taint-and-cvalue-mode.sh`](./repro/177-eva-domain-restrict-taint-and-cvalue-mode.sh) ([`177-eva-domain-restrict-taint-and-cvalue-mode-taint.c`](./repro/177-eva-domain-restrict-taint-and-cvalue-mode-taint.c), [`177-eva-domain-restrict-taint-and-cvalue-mode-cvalue.c`](./repro/177-eva-domain-restrict-taint-and-cvalue-mode-cvalue.c))
- **Patch:** none (draft issue package; consolidates `Frama-C-verification` GH `#104` and `#105` from `domain-product-verified/`)

## Diagnosis

### 1. `Taint_domain.logic_assign None` retains stale untainted facts (GH `#104`)

`Abstract_domain.S.logic_assign None loc state` is contracted to remove from `state` every inferred property that depends on `loc`. `Domain_builder.Restrict.assign` (`domain_builder.ml:469–478`) relies on this contract whenever `mode.current.write` is false (`taint:copy-` or `taint:copy+r`), calling `Domain.logic_assign None lvalue.lloc state`.

In `plugins/eva/src/domains/taint_domain.ml:732–734`, `logic_assign` returns `state` unchanged for `None`. For a may-taint domain, the inferred property is that `loc` is not tainted; forgetting it requires adding `loc`'s written zone to the tainted zones. Leaving `state` unchanged lets `copy()` copy tainted `secret` into `pub` without tainting `pub`, and `main` then proves `!\tainted(out)` valid with zero alarms.

### 2. `-eva-domains-function` accepts `cvalue` (GH `#105`)

`Abstractions.Config.configure` (`abstractions.ml:779–800`) wraps any domain listed in `-eva-domains-function` with `Domain_builder.Restrict`. `Restrict` requires an absent-is-top invariant: when `write` is false, `Restrict.start_call` and `Restrict.lift` skip formal parameter binding and local scope entry/initialization; when `read` is false, `Restrict.make_query` answers with `Value.top`.

In `cvalue`, an absent variable means uninitialized/no value rather than top:

- Under `cvalue:f+r`, formal `p` is never bound inside `f`, so `*p = a` emits a sure invalid `\initialized(&p)` alarm and kills the path (`NON TERMINATING FUNCTION` for `f` and `main`, exit 0).
- Under `cvalue:f+w`, `p` evaluates to `Value.top` and `Cvalue_transfer.warn_imprecise_write` aborts Eva with an internal error (exit 4).

## Proposed Fix

1. In `Taint_domain.logic_assign`, handle `None` by marking `Precise_locs.enumerate_valid_bits Write location` tainted in every taint state map (rather than returning `state` unchanged).
2. Reject `cvalue` in `-eva-domains-function` with a user error (`Self.abort`), because `cvalue` violates the absent-is-top precondition of `Domain_builder.Restrict`.

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv); zero duplicate packages or upstream issues found.

## Verification

Verified offline in both `framac-analysis:latest` (`34.0~beta`) and `framac-master-audit:438c6df4` (`master` `438c6df4`):

- `taint:copy-` and `taint:main+,taint:copy+r` both prove `not_tainted` valid on both images (control `-eva-domains taint` reports `unknown`).
- `cvalue:f+r` emits sure invalid `\initialized(&p)` and `NON TERMINATING FUNCTION` (exit 0) on both images; `cvalue:f+w` aborts with internal error exit 4 and verbatim OCaml backtrace on both images.
- `177-eva-domain-restrict-taint-and-cvalue-mode.sh` exits 1 on `master` `438c6df4`.
