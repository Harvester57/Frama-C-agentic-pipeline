# Eva Inout Domain: Missing Call Argument Reads, Leaked Recursive `\copy` Bases, and Global Initializers in Entry Outputs

- **Package:** `181`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness (under-approximated `Over inputs` / `Operational inputs` on calls; over-claimed `Sure outputs` with non-existent `\copy` bases and unwritten initialized globals)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:**
  - `plugins/eva/src/domains/inout_domain.ml` (`start_call`, lines 232–233; `finalize_call`, lines 235–236; `empty`/`initialize_variable`, lines 244–246)
  - `plugins/eva/src/engine/transfer_inout.ml` (`call_args_access`, lines 89–108)
  - `plugins/eva/src/engine/initialization.ml` (`apply_eva_single_initializer`, lines 107–114; `compute_global_state`, lines 392–397)
- **Filing text:** [`./filing/181-eva-inout-domain-calls-recursion-entry-issue.md`](./filing/181-eva-inout-domain-calls-recursion-entry-issue.md)
- **Reproducer:** [`./repro/181-eva-inout-domain-calls-recursion-entry.sh`](./repro/181-eva-inout-domain-calls-recursion-entry.sh) ([`181-eva-inout-domain-calls-recursion-entry-args.c`](./repro/181-eva-inout-domain-calls-recursion-entry-args.c), [`181-eva-inout-domain-calls-recursion-entry-rec.c`](./repro/181-eva-inout-domain-calls-recursion-entry-rec.c), [`181-eva-inout-domain-calls-recursion-entry-init.c`](./repro/181-eva-inout-domain-calls-recursion-entry-init.c))
- **Patch:** none (draft issue package; consolidates `Frama-C-verification` GH `#114`, `#115`, and `#116` from `inout-sign-verified/`)

## Diagnosis

### 1. Call-argument and function-pointer reads dropped (GH `#114`)

In `plugins/eva/src/domains/inout_domain.ml:232–236`, `start_call` ignores `call` and `valuation` and returns `LatticeInout.empty`, and `finalize_call` simply returns `Transfer.catenate pre post`. Neither function records the zones read by actual arguments or indirect callee function pointers, so `inout_call_args.c` reports `Over inputs: \nothing` and `Operational inputs: \nothing` (while `-inout` reports `Operational inputs: g; h`).

### 2. Recursive `\copy` bases leaked into `Sure outputs` (GH `#115`)

`Inout_domain.finalize_call` ignores its `recursion` parameter and never reverts the recursive copy substitution on `post`'s zones. `\copy<l>[1]` and `\copy<l>[2]` therefore survive `leave_scope` and appear in `main`'s `Sure outputs` and `Over outputs` (and `-inout -eva-unroll-recursive-calls 4` likewise lists them).

### 3. Global initializers become sure outputs of entry point (GH `#116`)

Non-constant global initializers such as `int src = -1;` are executed by `Initialization.apply_eva_single_initializer` (`initialization.ml:107–114`) through `Transfer_stmt.assign`. `Inout_domain.assign` records those writes and nothing clears the state before `main` starts, so `src` appears in `main`'s `Sure outputs` even though `main` never writes `src`.

## Proposed Fix

1. Catenate the read zones of call arguments and indirect callee expressions between `pre` and `post` in `Inout_domain`.
2. Apply the reverted `recursion` substitution to `post`'s zones in `Inout_domain.finalize_call` (and in recursive access reporting for `-inout`).
3. Ignore global initialization positions in `Inout_domain.assign` or reset `Inout_domain` to `LatticeInout.empty` before analyzing the entry point.

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv); zero duplicates found (other recursive-unscope packages such as `130` and `151` target `Equality_domain` and `Taint_domain`, not `Inout_domain`).

## Verification

Verified offline in both `framac-analysis:latest` (`34.0~beta`) and `framac-master-audit:438c6df4` (`master` `438c6df4`):

- All three defects reproduce identically on both images.
- `181-eva-inout-domain-calls-recursion-entry.sh` exits 1 on `master` `438c6df4`.
