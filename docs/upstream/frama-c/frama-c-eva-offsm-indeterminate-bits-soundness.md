# Eva Bitwise Offsetmap: Flag-Stripping Soundness Defects on Indeterminate Bits

- **Package:** `142`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bugs (`read_bit` collapses `UNINITIALIZED`/`ESCAPINGADDR` to initialized `{0}`; `sign_bit`/`signed_default` turns `UNINITIALIZED`/`ESCAPINGADDR` sign bits into initialized `BOTVALUE`)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `plugins/eva/src/values/offsm_value.ml` (`read_bit`, lines 70–80; `sign_bit` and `signed_default`, lines 273–286)
- **Filing text:** [`./filing/142-eva-offsm-indeterminate-bits-soundness-issue.md`](./filing/142-eva-offsm-indeterminate-bits-soundness-issue.md)
- **MR text:** [`./filing/142-eva-offsm-indeterminate-bits-soundness-mr.md`](./filing/142-eva-offsm-indeterminate-bits-soundness-mr.md)
- **Reproducer:** [`./repro/142-eva-offsm-indeterminate-bits-soundness.sh`](./repro/142-eva-offsm-indeterminate-bits-soundness.sh) ([`142-eva-offsm-indeterminate-bits-soundness.ml`](./repro/142-eva-offsm-indeterminate-bits-soundness.ml))
- **Patch:** [`./patches/142-eva-offsm-indeterminate-bits-soundness.patch`](./patches/142-eva-offsm-indeterminate-bits-soundness.patch)

## Diagnosis

Two functions in `plugins/eva/src/values/offsm_value.ml` call `V_Or_Uninitialized.get_v`, stripping initialization and escaping flags and conflating indeterminate or bottom states with concrete integer values:

1. **`read_bit` (`offsm_value.ml:70-80`), called by `explode_range` (`:84-111`):**
   `read_bit` calls `V_Or_Uninitialized.get_v v` before inspecting the `Ival`, and maps `Ival.contains_zero i = false, Ival.contains_non_zero i = false (* bottom *) -> \`Zero`. Because `UNINITIALIZED` (`C_uninit_noesc V.bottom`), `ESCAPINGADDR` (`C_init_esc V.bottom`), and `BOTVALUE` (`C_init_noesc V.bottom`) all have `get_v = V.bottom`, `read_bit` classifies every bit as known `0`, and `explode_range` overwrites the slice via `basic_add` with `V_Or_Uninitialized.initialized V.singleton_zero` (`{0}`). Likewise, a possibly uninitialized `{0}` (`C_uninit_noesc {0}`) has its uninitialized flag discarded and is overwritten with initialized `{0}`.
2. **`sign_bit` and `signed_default` (`offsm_value.ml:273-286`), called by `shift` (`:288-305`) and `cast` (`:309-322`):**
   `sign_bit` extracts `Cvalue.V_Or_Uninitialized.get_v sign_v`, discarding initialization and escaping flags, and `signed_default` wraps the extracted `Cvalue.V.t` in `V_Or_Uninitialized.initialized default_v`. When the sign bit is `UNINITIALIZED` or `ESCAPINGADDR` (`get_v = V.bottom`), signed `cast` (including `Offsm.forward_cast`) and signed right `shift` fill all extended high bits with `C_init_noesc V.bottom` (`BOTVALUE`).

## Reachability from C

Under `-eva -eva-domains bitwise`, `Offsm_domain` (`plugins/eva/src/domains/offsm_domain.ml`) never propagates `V_Or_Uninitialized.uninitialized` or `ESCAPINGADDR` (`get_v = V.bottom`) into `Offsm_value` from C programs: `Default_offsetmap` initializes memory to `V_Or_Uninitialized.top` (`get_v = V.top`), `kill` writes `V_Or_Uninitialized.top`, `to_offsm` wraps `CVal` using `V_Or_Uninitialized.initialized`, and `CVal` emits initialization/dangling alarms and yields `` `Bottom `` before `Offsm` transfer functions run on fully indeterminate operands. The defect is therefore directly exposed on the `Offsm_value` OCaml API (`Offsm_value.cast`, `Offsm.forward_cast`, `Offsm.forward_binop`) exported by `plugins/eva/src/values/offsm_value.mli`.

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv); zero matching issues found.

## Fix & Validation

In `plugins/eva/src/values/offsm_value.ml`:

- In `read_bit`, return `` `ZeroOne `` when `V_Or_Uninitialized.is_indeterminate v` holds, and also map `(false, false)` (`V.bottom`) to `` `ZeroOne `` so `explode_range` leaves indeterminate and bottom slices intact.
- Change `sign_bit` to return `basic_find ~start:sign_bit ~size:Z.one offsm` (`V_Or_Uninitialized.t`) directly without stripping flags, and pass it straight to `V_Offsetmap.create ~size ~size_v:Z.one` in `signed_default`.

Verified offline in `framac-master-audit:438c6df4`:

- Standalone OCaml reproducer transitions from exit 1 (8 of 9 checks fail on both `34.0~beta` and `master` `438c6df4`) to exit 0 (9 of 9 checks pass).
- Regression test `plugins/eva/tests/value/offsm_indeterminate.i` fails on unpatched `master` and passes with the patch.
- Existing bitwise tests (`bitwise.i`, `bitwise_reduction.i`, `bitwise_pointer.i`, `bitwise_float.c`, `unit_tests.i`) pass in both default and `-c bitwise` configs with zero oracle diffs.
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
