# Frama-C reproducers

- **Parent index and coverage table:** [`../README.md`](../README.md)

One POSIX `sh` script per bug, `NN-<slug>.sh`, with its C sources (`NN-<slug>.c`, and
`NN-<slug>-<variant>.c|.h` where there is more than one case). Each script's header says which
Frama-C it needs, the command to run, and the real output before and after the fix.

Run a script from this folder inside a Frama-C image, for example:

```sh
docker run --rm -v "$PWD:/w" -w /w --entrypoint sh framac-analysis:fc34 NN-<slug>.sh
```

- `framac-analysis:fc34` is the `34.0~beta` release.
- The 2026-11-15 audit also used `framac-master-audit:3dff90f`, a local build of upstream `master`
  `3dff90fc70`. That image is scratch, not part of the pipeline, and its MetAcsl plug-in does not
  load.
- E-ACSL reproducers that abort on purpose are slow on a Docker Desktop / WSL2 host. Run them under
  `prlimit --core=1:1`; see "Every `abort()`" in
  [`../../../troubleshooting/resources-and-infra.md`](../../../troubleshooting/resources-and-infra.md).
  The scripts of 28 to 31 use `prlimit --core=0`, which a piped `core_pattern` ignores: they give
  the right result, only more slowly, and print "core dumped".
- **2026-11-17:** `framac-master-audit:3dff90f` and the patched images below no longer exist. The
  current one is `framac-master-audit:9540804` (`master` `95408044f7`), built from
  [`../../../../tools/upstream_audit/Dockerfile`](../../../../tools/upstream_audit/Dockerfile);
  [`../../../../tools/upstream_audit/revalidate.sh`](../../../../tools/upstream_audit/revalidate.sh)
  runs a reproducer before and after its patch. An abort in a container now takes 6 ms on this
  host with the core limit at 0, so the slowness described above is gone.
- The scripts of 32, 33, 36, 37 and 38 print a table and always exit 0: compare their output with the
  "before" and "after" blocks in their headers. Their optional `EACSL_SHARE` points `e-acsl-gcc` at
  another copy of the runtime sources. 34 has no patch and 40's patch only changes the manual, so both have only a "before" output.
  41 prints one line per `TIOCM_*` name and exits 1 while the bug is present, 0
  once it is fixed. Its "before" and "after" outputs were taken on `master` `b80fcac74f`: the audit
  image's tree fast-forwarded (`git fetch https://git.frama-c.com/pub/frama-c.git master`), rebuilt
  and reinstalled.
  42 runs one C file four times (`-DCASE_contract`, `lemma`, `suffix`, `real`) with
  `-wp-prover none -wp-print`, so it needs no prover; it exits 1 while the bug is present and 0
  once it is fixed. Its outputs were taken on `master` `b80fcac74f` in the same way as 41's.
  43 builds one C file six times with `e-acsl-gcc` (`-DCASE_exponent`, `tolerance`,
  `exponent_false`, `hexadecimal`, `long_double`, `long_double_false`) and runs each binary. It
  prints one line per case, and exits 1 while the bug is present (6 of 6 cases fail) and 0 once
  it is fixed. It finds the script under either name: the audit image installs `e-acsl-gcc`,
  other installations `e-acsl-gcc.sh`. Its outputs were taken on `b80fcac74f` too.
  44 runs nine checks on four C files: five Eva checks compared with the compiled program,
  two WP callers (one whose postcondition is false at run time and must not be proved), a
  byte-loop `strlcat` that WP must prove against the contract of `<string.h>`, and an
  overlapping call that Eva must reject. It needs gcc and
  Alt-Ergo, prints one line per check, and exits 1 while the bug is present (9 of 9 checks
  fail) and 0 once it is fixed. Its outputs were taken on the image
  `framac-master-audit:b80fcac`; `34.0~beta` gives the same "before" lines.
  45 is about the MetAcsl plug-in: it needs `framac-analysis:latest` (the audit image's MetAcsl
  does not load) and Alt-Ergo, prints one line per case, and exits 1 while `\result` is refused
  in a `\postcond` property (0 once fixed). Its "after" output was taken with a patched MetAcsl
  built in a throwaway container of the same image, as for 47 to 49.
  46 runs four parse checks (`basic` on `gcc_x86_64` and `x86_32`, `macros` and `dynamic_s` on
  `gcc_x86_64`) with both `frama-c` and `gcc -fsyntax-only -Wall -Wextra`; it exits 1 while
  `<sched.h>` lacks `cpu_set_t` / `CPU_*` / `sched_{set,get}affinity` (4 of 4 checks fail on
  `34.0~beta` and `master` `189053d4a2`) and 0 once patched (`RESULT: fixed`).
  47, 48 and 49 are about MetAcsl too and need `framac-analysis:latest`. Each prints one line per
  case and exits 1 while the defect is present. 47 runs three labels (`Old` through a labelled
  logic function, `\old`, `Pre`) through a kernel reparse, WP and E-ACSL (`Here` under `After` is
  covered in the patch's test); 48 compares a folded and an unfolded instance in `-report` and in
  an `e-acsl-gcc` binary; 49 compares the Frama-C libc with the system headers and runs nine
  `e-acsl-gcc` binaries (including a plain `*p = 1` out-of-bounds write; needs gcc). Their "after"
  outputs were taken with a patched MetAcsl built in a throwaway container of the same image.
  50 builds one C file twelve times with `e-acsl-gcc -q -c -M -G gcc --validate-format-strings`
  (`-DCASE_unsigned_enum`, `signed_enum`, `long_enum`, `typedef_const_bf`, `packed_enum`,
  `enum_ptr_n`, `snprintf_enum`, `enums_int`, `mismatch_str`, `mismatch_width`, `mismatch_sign`,
  `mismatch_ptr_n`) and runs each binary. It prints one line per case, exits 1 while the bug is
  present (12 of 12 cases fail on both `master` `189053d4a2` and `34.0~beta`), and exits 0
  (`RESULT: fixed`) once fixed (8 valid calls exit 0 and 4 mismatched calls abort cleanly at run
  time with exit 134). Its outputs were taken on `framac-master-audit:189053d` and
  `framac-analysis:latest`.
  51 to 87 (37 reproducers from the 2026-11-18 hunt, validated on 2026-11-23) are POSIX `sh`
  scripts with LF endings. Each exits 1 (`RESULT: bug present`) on both stock
  `framac-master-audit:189053d` (`35.0~~dev`, `189053d4a2`) and stock `framac-analysis:latest`
  (`34.0~beta`), and every patchable package (`51`–`62` and `64`–`87`; `63` is issue-only) flips to
  exit 0 (`RESULT: fixed`) after applying and installing its patch on `189053d4a2`. On `master`
  `28dbd8c23b` (checked 2026-12-04), `58` (`H7`) now exits 0 on stock `master` (fixed upstream by
  `261491d1` / `!6009`), and `55` (`H14`) was extended to 7 cases covering `FLT_MAX` intervals and
  `INFINITY` under `-warn-special-float none` (exits 1 with 5/7 failing on stock `28dbd8c23b` and
  7/7 failing on `34.0~beta`; exits 0 on patched `28dbd8c23b`). Each script's header records exact
  commands and before/after outputs.
  88, 89, and 90 (3 reproducers from the 2026-11-30 Eva backward-transfer audit, validated on
  `master` `382121def1` and `34.0~beta` `framac-analysis:latest`) are POSIX `sh` scripts with LF
  endings. 88 runs `frama-c -eva` on `88-eva-backward-shiftlt.c` (exits 1 with `0 valid, 5 unknown`
  before fix; exits 0 with `5 valid, 0 unknown` after). 89 compiles and loads
  `89-kernel-ival-backward-mult-neg-bound.ml` via `ocamlfind ocamlopt` + `frama-c -load-module`
  (exits 1 with 2 failing soundness cases before fix; exits 0 after). 90 runs `frama-c -eva` on
  `90-eva-backward-mult.c` (exits 1 with `0 valid, 4 unknown` before fix; exits 0 with
  `4 valid, 0 unknown` after installing `89 + 90`).
  91 to 99 (9 reproducers from Soundness CI Prototypes 1 & 2, validated on `master` `382121def1`
  and `34.0~beta` `framac-analysis:latest` on 2026-12-03) are POSIX `sh` scripts with LF endings.
  Each exits 1 (`RESULT: bug present`) on both stock `382121def1` and stock `34.0~beta`, and flips
  to exit 0 (`RESULT: fixed`) after applying and installing its patch on `382121def1`: 91 runs
  `frama-c -eva -warn-special-float none` on `91-kernel-fval-backward-cast-inf.c`; 92 loads
  `92-kernel-ival-complement-under-clamp.ml` via `ocamlfind ocamlopt` + `frama-c -load-module`
  (7 `Int_set`/`Int_interval` cases); 93 runs WP (`-wp-prover qed -wp-smoke-tests`) and Eva on
  `93-libc-realpath-overlapping-behaviors.c`; 94 runs `frama-c -print`, WP Qed smoke tests, and
  Eva under C11 and C17 on `94-libc-aligned-alloc-stdc-version-typo.c`; 95 runs `frama-c -wp` on
  `95-wp-dangling-in-predicate-soundness.c` (4 unsound postconditions); 96 runs `frama-c -eva` on
  `96-libc-freopen-stream-assigns.c` (`freopen` + `fdopen`); 97 runs `frama-c -eva` on
  `97-libc-iconv-errno-missing-from.c` (`iconv_open`, `iconv`, `iconv_close`); 98 builds and runs
  `98-kernel-ival-c-rem-max-zero.c` with default `e-acsl-gcc` vs `-e-acsl-gmp-only` (default exits
  0 on a false quantified assertion before fix; aborts with exit 134 after); 99 compiles and loads
  `99-kernel-fval-backward-add-inf-crash.ml` via `ocamlfind ocamlopt` + `frama-c -load-module`
  (10 `Fval.backward_add`/`backward_sub` cases across `Single`/`Double` that all hit `Kernel.fatal`
  before fix and pass after).
  100 (`100-wp-prover-schedule.sh` + `100-wp-prover-schedule.c`, validated on `master` `382121def1`
  and `34.0~beta` on 2026-12-03) runs stock parallel (`-wp-prover alt-ergo,z3,cvc5`) vs
  `-wp-prover-schedule staged` plus a `-wp-cache update` warm rerun: exits 1 on `34.0~beta` and
  unpatched `382121def1` (`option '-wp-prover-schedule' is unknown`), and exits 0 (`RESULT: fixed`,
  `11 / 13` proved in `5s` vs `13s` wall, `[wp] [Cache] found:10` with zero updates) on patched
  `master`.
  101 (`101-libc-stdio-format-length-reads.sh` + `101-libc-stdio-format-length-reads.c`) and 102
  (`102-libc-wchar-wformat-length-reads.sh` + `102-libc-wchar-wformat-length-reads.c`, both
  validated on `master` `382121def1` and `34.0~beta` on 2026-12-03) run `frama-c -wp -wp-prover qed`
  on in-place format-string mutation + `snprintf`/`swprintf` overflow cases: each exits 1 before
  fix (WP emits `interpreted as reads nothing` and Qed proves both invariance and the overflowing
  precondition) and exits 0 (`RESULT: fixed`) after applying its `reads` clause patch.
  103 (`103-eacsl-float32-assert-register.sh` + `103-eacsl-float32-assert-register.c`), 104
  (`104-eacsl-non-finite-float-gmp-set-d.sh` + `104-eacsl-non-finite-float-gmp-set-d.c`), and 105
  (`105-eacsl-old-term-under-guard.sh` + `105-eacsl-old-term-under-guard.c`, all validated on
  `master` `382121def1` and `34.0~beta` on 2026-12-04): 103 instruments `_Float32` and `_Float64`
  assertions with `e-acsl-gcc` (exits 1 before fix on `Rtl.Symbols.Unregistered`, 0 after); 104
  tests `+inf`/`-inf`/`NaN` in `float`/`double` real comparisons plus finite/short-circuit controls
  (exits 1 before fix on `SIGFPE` 136, 0 after clean `SIGABRT` 134 diagnostic); 105 runs 7 guarded
  `\old`/`\at` cases against plain `gcc` vs `e-acsl-gcc` (issue-only, exits 1 while E-ACSL aborts
  with `\valid_read` / division-by-zero RTE on valid calls).
  106 (`106-kernel-offsetmap-paste-slice-bottom-crash.{sh,ml}`), 107
  (`107-kernel-offsetmap-update-under-overlap.{sh,ml}`), 108
  (`108-kernel-cvalue-v-or-uninit-widen-flags.{sh,ml}`), and 109
  (`109-kernel-offsetmap-update-itv-isotropic.{sh,c,ml}`, all validated on `master` `438c6df4` and
  `34.0~beta` on 2026-12-05): 106–108 compile and load OCaml drivers via `ocamlfind ocamlopt` +
  `frama-c -load-module` (each exits 1 before fix and 0 after installing its patch on `438c6df4`);
  109 runs both `frama-c -eva` on a standard ISO C99 bitfield/union program (proving 2 false
  assertions `Valid` with 0 alarms before fix while `gcc` concretely produces `240` and `112`; `0
  valid, 2 unknown` after) and an OCaml `V_Offsetmap.update` driver (exits 1 before, 0 after).
  110 (`110-kernel-int-val-forward-eq-intersects-typo.{sh,ml}`) and 111
  (`111-kernel-ival-narrow-zero-neg-zero.{sh,ml}`, both validated on `master` `438c6df4` and
  `34.0~beta` on 2026-12-05): OCaml drivers loaded via `frama-c -load-module` (each exits 1 with
  4 of 4 cases failing before fix and 0 after fix).
  112 (`112-eva-octagon-self-indirect-sub-delta.{sh,c}`), 113
  (`113-eva-octagon-minuspp-unscaled.{sh,c}`), and 114
  (`114-eva-octagon-eval-ne-missing.{sh,c}`, all validated on `master` `438c6df4` and `34.0~beta`
  on 2026-12-05): standalone header-free C99 reproducers run with `frama-c -eva -eva-domains
  octagon` (each exits 1 before fix and 0 after installing its patch on `438c6df4`).
  115 (`115-kernel-stale-status-tuning-revert.{sh,c}`, validated on `master` `438c6df4` and
  `34.0~beta` on 2026-12-05): header-free C program run with `frama-c -eva -main m1 -then
  -eva-slevel 40 -then -eva-slevel 0 -then -main m2 -then -report` (exits 1 while `-report` shows a
  dead property for a reachable, failing assertion; 0 after installing the patch).
  116 to 122 and 124 to 126 (`NN-kernel-*.{sh,ml}`, all validated on `master` `438c6df4` and
  `34.0~beta` on 2026-12-05): OCaml drivers of the kernel API loaded via `frama-c -load-module`,
  without any C input; each prints one `(ok: true|false)` line per case and exits 1 before fix
  and 0 after installing its patch on `438c6df4`. Each `.ml` is also the test module of its patch.
  127 (`127-eva-gauges-pointer-narrow-cast.{sh,c}`) and 128
  (`128-eva-gauges-absolute-pointer-wrap.{sh,c}`, both validated on `master` `438c6df4` and
  `34.0~beta` on 2026-12-06): standalone C99 reproducers run with `frama-c -eva -eva-domains
  gauges` (plus `-warn-unsigned-overflow` for 128); each exits 1 before fix and 0 after installing
  its patch on `438c6df4`.
  129 to 137 (`129-eva-equality-stale-addrof-kill.{sh,c}`,
  `130-eva-equality-recursive-unscope-diff.{sh,c}`, `131-eva-equality-set-union-choose.{sh,ml}`,
  `132-eva-multidim-unsigned-wrap-bounds.{sh,c}`, `133-eva-multidim-addrof-bounds.{sh,*-soundness.c,*-crash.c}`,
  `134-eva-multidim-stale-referers.{sh,c}`, `135-eva-multidim-union-padding.{sh,c}`,
  `136-eva-multidim-pointer-index-range.{sh,c}`, `137-eva-multidim-partition-empty-crash.{sh,c}`,
  all validated on `master` `438c6df4` and `34.0~beta` on 2026-12-06): standalone C99 reproducers
  (and an OCaml driver via `-load-module` for 131) run with `frama-c -eva -eva-domains equality`
  or `-eva-domains multidim`; each exits 1 before fix and 0 after installing its patch on
  `438c6df4`.
  138 to 153 (`138-eva-cvalue-assume-pointer-float.{sh,ml}`,
  `139-eva-octagon-recursive-finalize-modified.{sh,c}`, `140-eva-subdivided-eval-volatile-lval.{sh,c}`,
  `141-eva-offsm-merge-list-negative-rem.{sh,ml}`, `142-eva-offsm-indeterminate-bits-soundness.{sh,ml}`,
  `143-eva-offsm-shift-cast-strengthen.{sh,c}`, `144-eva-offsm-bnot-float-crash.{sh,ml}`,
  `145-eva-offsm-merge-list-size-mismatch-crash.{sh,ml}`,
  `146-eva-offsm-domain-store-top-size-crash.{sh,ml}`, `147-eva-taint-is-included-assume-stmts.{sh,c}`,
  `148-eva-taint-start-call-fnptr.{sh,c}`, `149-eva-taint-logic-assign-soundness.{sh,c}`,
  `150-eva-taint-auto-arg-buffer-size.{sh,c}`, `151-eva-taint-recursive-unscope.{sh,c}`,
  `152-eva-taint-memexec-acsl-dropped.{sh,c}`, `153-eva-taint-slevel-one-sided-branch.{sh,c,-flag.c}`,
  all validated on `master` `438c6df4` and `34.0~beta` on 2026-12-06): OCaml API drivers via
  `-load-module` (`138`, `141`, `142`, `144`–`146`) and standalone C99 reproducers (`139`, `140`,
  `143`, `147`–`153`); `138`–`152` each exit 1 before fix and 0 after installing their patch on
  `438c6df4`, while issue-only `153` exits 1 demonstrating false `Valid` under `-eva-slevel 2` on
  both pointer and pointer-free witnesses.
  154 to 164 (`154-eva-builtins-memset-imprecise-oob.{sh,c}`,
  `155-eva-builtins-is-base-aligned-div-zero.{sh,c}`,
  `156-eva-builtins-string-read-exact-char.{sh,c}`,
  `157-eva-builtins-string-return-pointer-null.{sh,c}`,
  `158-eva-builtins-string-return-top-crash.{sh,ml}`,
  `159-eva-builtins-vla-free-weak-base.{sh,c}`,
  `160-eva-builtins-realloc-imprecise-loses-data.{sh,c}`,
  `161-eva-builtins-calloc-reallocarray-max-bytes.{sh,c}`,
  `162-eva-symbolic-locs-memexec-soundness-crash.{sh,c}`,
  `163-eva-symbolic-locs-free-dangling.{sh,c}`,
  `164-eva-symbolic-locs-recursion.{sh,c}`,
  all validated on `master` `438c6df4` and `34.0~beta` on 2026-12-06): standalone C99 reproducers
  (and an OCaml driver via `-load-module` for 158); each exits 1 before fix and 0 after installing
  its patch on `438c6df4`.
  165 to 182 (`165-eva-init-union-volatile-lib-entry.sh`, `166-eva-cvalue-init-special-float.sh`,
  `167-eva-clobbered-locals-recursion-memset.sh`, `168-eva-partitioning-store-and-flow-bugs.sh`,
  `169-eva-widen-hints-logic-lval-crash.sh`, `170-eva-traces-lattice-and-graph-soundness.sh`,
  `171-eva-traces-loops-calls-post-analysis.sh`, `172-eva-eval-terms-types-casts-crashes.sh`,
  `173-eva-eval-terms-predicate-reduction-soundness.sh`,
  `174-eva-transfer-logic-unknown-assumes-behavior.sh`,
  `175-eva-mthread-register-lockset-and-hooks.sh`,
  `176-eva-mthread-interferences-and-shared-vars.sh`,
  `177-eva-domain-restrict-taint-and-cvalue-mode.sh`,
  `178-eva-float-interval-pow-nan-and-builtins-crash.sh`,
  `179-eva-numerors-ieee754-rounding-error-soundness.sh`,
  `180-eva-eval-transfer-bitfield-asm-f2u128.sh`,
  `181-eva-inout-domain-calls-recursion-entry.sh`, `182-eva-hcexprs-signed-zero-hashcons.sh`,
  all validated offline on `master` `438c6df4` and `34.0~beta` on 2026-12-07): standalone C99
  reproducers (plus OCaml API drivers via `-load-module` in 170–171), each exiting 1 on unpatched
  `master` and `34.0~beta` and 0 once fixed.
  183 to 184 (`183-kernel-translate-lightweight-private-formal-crash.{sh,c}`,
  `184-eva-equality-finalize-call-recursion-substitution.{sh,c}`, all validated offline on `master`
  `438c6df4` and `34.0~beta` on 2026-12-07): standalone C99 reproducers exiting 1 on unpatched
  `master` and `34.0~beta` and 0 once fixed.
  185 to 200 (`185-rte-float-to-int-typedef-enum-and-real-sum.sh`,
  `186-rte-zero-length-array-and-constant-shift.sh`,
  `187-kernel-cil-constfold-ub-float-and-logic.sh`,
  `188-kernel-cil-substitute-const-globals.sh`,
  `189-kernel-cil-packed-bitfields-and-designated-init.sh`,
  `190-kernel-cil-valid-c99-rejected.sh`,
  `191-wp-qed-term-acst-consequence-soundness.sh`,
  `192-wp-cint-cmath-simplifier-soundness-and-crash.sh`,
  `193-wp-cfloat-and-why3-float-soundness-and-crash.sh`,
  `194-wp-memtyped-memloader-memaddr-soundness.sh`,
  `195-wp-memvar-and-typed-ref-soundness.sh`,
  `196-eva-ast-and-eval-typ-soundness-crashes.sh`,
  `197-eva-queries-results-widen-and-annotations.sh`,
  `198-eva-builtins-dispatch-scoping-and-assert.sh`,
  `199-eva-logic-eval-behaviors-freeable-and-minmax.sh`,
  `200-eva-equality-coop-eval-suppresses-dangling-alarms.sh`, all validated offline on `master`
  `438c6df4c2` in `framac-dropin-src:local` on 2026-12-08): standalone C99 reproducers (plus OCaml
  API drivers via `-load-module` in 191, 192, 196, and 197), each exiting 1 on unpatched `master`
  and 0 once fixed.
- Patched images `framac-master-audit:3dff90f-p28` to `-p31` held `master` with one patch each
  (the "after" runs of 28 to 31). In the master image, install a rebuilt tree with
  `dune install --release --prefix /home/opam/.opam/5.5` (plain `dune install` fails with
  "The mandir installation directory is unknown").
