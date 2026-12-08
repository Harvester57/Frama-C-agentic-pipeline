# Frama-C patches

- **Parent index, coverage table and filing order:** [`../README.md`](../README.md)

Each file, `NN-<slug>.patch`, is one `git format-patch` commit on upstream `master` `3dff90fc70`
(2026-11-13). It holds the fix, a regression test and the test's oracles. 13's also carries 57
promoted oracles, and some others update existing oracles; each MR text lists them.

- **Applies on its own** to pristine `3dff90fc70` (`git apply --check`, rechecked 2026-11-15): every
  patch except `10-*`, which applies on top of `12-*`.
- **Apply with `git am --keep-non-patch`**, so the subject keeps its `[e-acsl]` / `[kernel]` /
  `[wp]` / `[libc]` prefix.
- **Validated** on a build of `3dff90fc70` with the patch: reproducer before and after, the new test
  failing without the fix, and ptests of the touched suites. Details are in each long draft and MR
  text.
- **Not run:** `make check-lint` and `make check-headers`.

No patch for 15 (a design choice for the maintainers) or 34 (issue only); 23 is fixed by `27-*`.
`40-*` changes two sentences of the WP manual and nothing else (no test; the manual was not built):
the feature request of its issue has no patch.

**28 to 31 (2026-11-16, not filed):** same standard, and in addition each was checked with
`git am --3way` after the 22 earlier patches, and with upstream's `./dev/check-files.sh -p HEAD~1`
in `framac-lint:3dff90f`. `28-*` also touches the kernel (`Demote_string_literal.demote_list`).
`30-*` and `31-*` change the same runtime function and apply together in either order. The commits
are authored with the GitLab noreply address, not the personal one of the earlier patch files.

**2026-11-17, upstream `master` at `95408044f7`:** 28 to 31 were re-validated on the new base, and
`32-*`, `33-*`, `35-*` to `39-*` were written on it (not filed). Each of these eleven was run with
[`../../../../tools/upstream_audit/revalidate.sh`](../../../../tools/upstream_audit/revalidate.sh)
in the image `framac-master-audit:9540804`: `git am --keep-non-patch`, the new test against
`master`'s sources (fails) and against the patch (passes), the default configuration of the whole
E-ACSL suite, any other touched test directory, `./dev/check-files.sh -p HEAD~1`, and the
reproducer before and after.

- `30-*`, `31-*` and `32-*` change the same runtime file and apply as a stack in any order.
- `33-*` regenerates three existing `format/` oracles; with 30 to 32, the `gen_*.0.c` oracles of
  their tests need regenerating.
- `37-*` and `38-*` apply in either order; 38's fix is complete under `-G clang` only with 37.
- `35-*` and `39-*` touch the kernel and the libc (`tests/syntax` and `tests/libc` were run).
- A patch must not change the mode of a file or create an executable one: a file copied into the
  container with `docker cp` from Windows has mode 755. `revalidate.sh` reports both.

**2026-11-18:** 28 to 33 and 35 to 40 are filed as merge requests !46 to !57, one branch per patch
from `95408044f7`. The branches were built with `git am --keep-non-patch` inside the audit
container and pushed from a bundle, because the host clone converts line endings.

**`41-*` (2026-11-18, filed as merge request !58)** is one commit on upstream `master` `b80fcac74f`, the head since
2026-11-17 (it also applies on `95408044f7`: the two differ only under `plugins/wp`). It adds
eleven macros to `share/libc/sys/ioctl.h` and a `tests/libc` test with its oracle, and changes no
existing oracle. It was run with `revalidate.sh package 41` in a container of
`framac-master-audit:9540804` whose tree had been fast-forwarded to `b80fcac74f` and rebuilt;
`tests/variadic` was run by hand in addition.

**`42-*` (2026-11-18, filed as !59)** is one commit on `b80fcac74f`, authored and committed with the
GitLab noreply address. It changes `Cfloat.parse_literal` in `plugins/wp/src/Cfloat.ml` (21 lines
added, 4 removed) and adds `plugins/wp/tests/wp_acsl/float_literals.i` with four oracles (default
and `qualif`, Float and Real model). No existing oracle changes. `revalidate.sh package` is shaped
for E-ACSL patches (`-c dev`, the E-ACSL suite), so the steps were run by hand in a container of
the audit image moved to `b80fcac74f`; the long draft lists them.

**`43-*` (2026-11-18, not filed)** is one commit on `b80fcac74f`, authored and committed with the
GitLab noreply address. It changes `Gmp.Q.normalize_str` in
`plugins/e-acsl/src/code_generator/gmp.ml` (12 lines added, 20 removed) and one sentence of
`gmp.mli`, and adds `plugins/e-acsl/tests/arith/real_constants.c` with two oracles. No existing
oracle changes. It was run with `revalidate.sh package 43` in a container of the audit image moved
to `b80fcac74f`; the `dev` configuration of `plugins/e-acsl/tests/arith` was run by hand in
addition.

**`44-*` (2026-11-18, not filed)** is one commit on `b80fcac74f`, authored and committed with the
GitLab noreply address. It rewrites four clauses of the contract of `strlcat` in
`share/libc/string.h` (6 lines added, 4 removed; the fourth, the `separation` precondition, came
with the second version of the patch), adds `tests/libc/strlcat.c` with its oracle, and
updates `tests/libc/oracle/string_h.0.res.oracle` (an unknown check and two unknown preconditions
become valid; two line numbers move). `fc_libc.0.res.oracle` does not change. It was run with
`revalidate.sh package 44` in a container of `framac-master-audit:b80fcac`.

**`46-*` (2026-11-22, not filed)** is one commit on `master` `189053d4a2`, authored and committed
with the GitLab noreply address. It adds `cpu_set_t` (`struct __fc_cpu_set_t`), `__cpu_mask`,
`CPU_SETSIZE`, the `CPU_*` and `CPU_*_S` macros (`CPU_ZERO`, `CPU_SET`, `CPU_CLR`, `CPU_ISSET`,
`CPU_COUNT`, `CPU_EQUAL`, `CPU_AND`, `CPU_OR`, `CPU_XOR`, `CPU_ALLOC_SIZE`),
`__FC_EXTERN_FOR_MACRO(CPU_ZERO_S) void __fc_cpu_zero_s`, `__sched_cpucount`, `sched_setaffinity`,
and `sched_getaffinity` to `share/libc/sched.h`, and adds `tests/libc/sched_cpu_set.c` with two
oracles (`x86_32` and `x86_64`). No existing oracle changes (`fc_libc` and `sched_h` are
untouched). Validated with `revalidate.sh package 46` in `framac-master-audit:189053d` (`tests/libc`,
`plugins/e-acsl`, `./dev/check-files.sh -p HEAD~1`, and reproducer before/after), plus WP spot
checks (`81 / 81` proved on both `x86_64` and `x86_32`).

**`45-*`, `47-*`, `48-*` and `49-*` (2026-11-20, not filed)** are patches for MetAcsl (`pub/meta`),
not `pub/frama-c`, one commit each on `pub/meta` `master` `4f43801390`, authored with the GitLab
noreply address. Apply them to a clone of `pub/meta` with `git am --keep-non-patch` (subjects
`[meta]` and `[fold]`):

- **45:** threads `?(with_result=false)` from `process_property` (true only for `Postcond`) to
  `process_meta_termassoc` in `meta_parse.ml`, adding `\result` via `Logic_typing.add_result` with
  `Kernel_function.get_return_type` (plus `Ast_types.C.add_ghost` for ghost functions, guarded on
  `Ast_types.C.is_fun` for `Meta_deduce.dummy_unpack`), documents `\result` in `README.md` and
  `CHANGELOG.md`, and adds `tests/meta/postcond_result.c` with ten oracles (`oracle/` and
  `oracle_fold/`, `.0` through `.4`).
- **47:** maps the callee's `Old`/`Pre`/`Here` labels to MetAcsl's `Before` in `meta_annotate.ml`
  and adds `tests/meta/callee_labels.c` with four oracles.
- **48:** passes the property's location to folded calls and to the
  `external_assigns`/`passthrough_from` wrappers, adds a `CHANGELOG.md` entry and
  `tests/meta/fold_location.c` (two oracles), and updates
  `tests/meta-wp/oracle_fold/typing.0.res.oracle`.
- **49:** puts all three missing-footprint warnings (unspecified callee, `WritesAny` and
  `\reading`'s `FromAny`) under warning category `no-footprint` with call-site locations (`~loc`),
  documents it in `README.md` and `CHANGELOG.md`, and adds `tests/meta/no_footprint.i` covering
  `\writing` and `\reading` (four oracles).

Stacked with `git am --keep-non-patch --3way` (tested both `45, 47, 48, 49` and `47, 48, 49, 45`),
`meta_parse.ml`, `meta_annotate.ml`, `README.md` and all tests merge cleanly (only the
`# Version dev` line of `CHANGELOG.md` conflicts), all four reproducers exit 0, and all 31 + 31
`tests/meta` and 12 + 12 `tests/meta-wp` runs match their oracles byte-for-byte. They were built
and both `tests/meta` and `tests/meta-wp` (default and `fold` configurations) were run in throwaway
containers of `framac-analysis:latest` (34.0~beta), with `meta_parse.ml`'s `PLpointer_comparable`
line removed because 34.0~beta lacks it; that removal is not in the patches. Lint, the header
check and the `meta-deduce` Prolog proofs (SWI-Prolog absent) were not run. The oracles of 45, 47
and 49 contain trailing spaces or blank lines at EOF as Frama-C prints them; `git am` warns about
them.

**`50-*` (2026-11-22, not filed)** is one commit (`53ebd5fc4a`) on upstream `master` `189053d4a2`,
authored with the GitLab noreply address. It updates `Functions.Libc.get_printf_argument_str` in
`plugins/e-acsl/src/libraries/functions.ml` (4 lines added, 2 changed: maps `TEnum { ekind }` via
`get_ikind_str ekind` and recurses in `get_pkind_str` on `Cil_const.mk_tint ekind`) and adds
`plugins/e-acsl/tests/format/printf_enum.c` (14 sub-tests) with its three oracles
(`oracle/gen_printf_enum.0.c`, `oracle/printf_enum.0.res.oracle`,
`oracle_dev/printf_enum.0.e-acsl.err.log`). No existing oracle changes. Validated in fresh
containers of `framac-master-audit:189053d` with `revalidate.sh package 50` (fail-before /
pass-after in default and `dev`, full `plugins/e-acsl` default suite, `./dev/check-files.sh -p
HEAD~1`, and installed 12-case reproducer), plus the full `plugins/e-acsl/tests/format` `dev` suite
and `revalidate.sh combined 30 50` / `combined 50 30` (auto-merges `functions.ml` cleanly with `!48`
in either order and passes both `printf_promoted.c` and `printf_enum.c` in `dev`).

**`51-*` to `87-*` (2026-11-23, not filed; 36 patches, no patch for issue-only `63`)** are each
one clean `git format-patch` commit on upstream `master` `189053d4a2bd460c5c557dba8569474ff0419e73`,
authored and committed with the GitLab noreply address (`1315-Harvester57@users.noreply.git.frama-c.com`),
with zero file-mode changes (`mode change` / `create mode 100755`). Every patch includes its fix, a
regression test and oracles that fail on unpatched `master` and pass patched, passes the full
touched upstream ptest suites with zero unintended existing oracle diffs, passes
`./dev/check-files.sh -p HEAD~1`, and flips its standalone reproducer from exit 1 to exit 0 inside
`framac-master-audit:189053d`:

- **Kernel printer (`51`, `77`, `78`, `79`):** `51` (`H10+N4`, `cil_printer.ml` exact finite float
  round-trip + C expressions for non-finite `CReal`), `77` (`H12+N14`, `escape.ml` wide-string
  escapes and trigraph state; updates 1 line in `tests/spec/oracle/string.0.res.oracle`), `78`
  (`N12`, `cil_printer.ml` `LWStr` double-escape + empty `L""`), `79` (`N5`, `cil_printer.ml`
  `__int128` printing; updates 2 lines in `plugins/e-acsl/tests/constructs/oracle/gen_typedef.0.c`).
  4-way stacking on `cil_printer.ml` (`20`/`!43` + `51` + `78` + `79`, forward and reverse) applies
  cleanly via `git am --3way --keep-non-patch` and passes `tests/pretty_printing` and
  `plugins/e-acsl`.
- **E-ACSL & Eva (`52`, `53`, `54`, `55`):** `52` (`H11`, exact IEEE 754 round-to-nearest-even RTL
  helpers `__e_acsl_mpq_get_d`/`__e_acsl_mpq_get_f` + `gmp.ml`; updates 5 E-ACSL oracles), `53`
  (`H15`, `interval.ml` + `translate_terms.ml` non-finite real constant guard), `54` (`L4`,
  `typing.ml` `do_both`/`do_all`/`with_opt_ctx` sibling typing before re-raising `Not_yet`;
  verified distinct from `16`/`!37`), `55` (`H14`, `rational.ml` + `IEEE754.ml` Eva `numerors`
  float literal parsing). Stacking verified clean: `43` + `52` and `52` + `43` on `gmp.ml`; 4-way
  `04` + `05` + `16` + `54` on `typing.ml`.
- **Kernel front-end (`56`–`62`, `80`–`87`; `63` `N1` is issue-only):** `56` (`H4`,
  `Cil.isExactFloat`), `57` (`N8`, `Cil.fitsInInt`/`truncateInteger64` for `IBool`), `58` (`H7`,
  `logic_typing.ml` `unescape` before `typeOf_string_literal`), `59` (`H6+H18`, `logic_lexer.mll` +
  `logic_typing.ml` hex/octal escapes and `wchar_t` truncation), `60` (`N11`, `logic_typing.ml`
  wide-string octal digits `'0'..'7'` + `\v`), `61` (`H5`, `Cil.charConstToInt` unsigned `char`),
  `62` (`H8`, `Cil.interpret_character_constant` `int` type; updates 1 line in
  `tests/syntax/oracle/define_string_logic_pp_bts2101.0.res.oracle`), `80` (`N7`, `typed_float.ml`
  exact hex float single rounding), `81` (`N9`, `logic_parser.mly` adjacent string literal escape
  normalization), `82` (`N10`, `logic_lexer.mll` `\e`/`\E` + unknown escape error), `83` (`N13`,
  `clexer.mll` C99/C11 UCNs in literals), `84` (`N15`, `logic_utils.ml` `Div` zero guard), `85`
  (`N17`, `machdep.ml` YAML positive size/alignment check), `86` (`N18`, `cparser.mly` narrow char
  escape range `0..255`), `87` (`N19`, `logic_preprocess.mll` clean fallback on unbalanced quotes).
  Stacking verified clean (both orders): 4-way `56` + `57` + `61` + `62` (`cil.ml`), 3-way `58` +
  `59` + `60` (`logic_typing.ml`), `58` + `81`, and `59` + `82` (`logic_lexer.mll`, with the two
  semantic interactions documented in `82`'s MR and draft).
- **WP (`64`–`71`):** `64` (`L1`, `ctypes.ml` `TVoid` -> `c_char ()`), `65` (`H1`, `Cmath.ml` exact
  Zarith `Z.fdiv`/`Z.cdiv`/`Q.to_bigint`), `66` (`H3+N2`, `Vset.{mli,ml}` + `Cvalues.ml`
  non-emptiness guards), `67` (`H2`, `Cfloat.ml` exact `q_to_float32`), `68` (`N3`, `Cfloat.ml`
  non-finite guards), `69` (`H16`, `ProofStrategy.ml` `Failure _` + finite timeout), `70` (`H17`,
  `wp_parameters.{ml,mli}` `TimeMargin` `Float` + `VCS.ml`/`ProofEngine.ml`/`wp_plugin.tex`/help
  oracle), `71` (`N16`, `wp_parameters.ml` `Procs.set_range ~min:1`). Stacking verified clean (both
  orders): 3-way `42` (`!59`) + `67` + `68` (`Cfloat.ml`) and 2-way `70` + `71` (`wp_parameters.ml`).
- **Libc (`72`–`76`):** `72` (`L2`, `share/libc/stdio.h` ghost `__fc_pipe_status` for `popen`/`pclose`),
  `73` (`L3`, `share/libc/signal.h` `sigaction` `oldact` assigns + `\old`; cleans 2 `signal_c_h`
  oracles), `74` (`N6` + `utmp.h`, `pwd.h` + `utmp.h` reentrant result-pointer `assigns`), `75`
  (`L5`, `syslog.h` includes `__fc_string_axiomatic.h`), `76` (`N20`, `__fc_define_file.h` +
  `stdio.h` moves `__fc_{stdin,stdout,stderr}` for `<wchar.h>`). Stacking verified clean (both
  orders): `72` + `76` (`share/libc/stdio.h`).

**`88-*`, `89-*`, and `90-*` (2026-11-30, not filed; 3 patches)** are each one clean
`git format-patch` commit on upstream `master` `382121def1e508b3c80c6a126d18a0e9cb7f21af` (`90`
stacked on `89`), authored and committed with
`Harvester57 <1315-Harvester57@users.noreply.git.frama-c.com>`, with zero file-mode changes:

- **`88` (`1dc1503b`):** implements sound `backward_shiftlt` in
  `plugins/eva/src/values/cvalue_backward.ml`, adds `plugins/eva/tests/value/backward_shiftlt.c`
  (2 oracles), and updates `plugins/eva/tests/value/oracle/shift_big.0.res.oracle` (strictly
  tighter `[0..31] -> [0..30]` and `{1; 10; 31} -> {1; 10}`). Passes full
  `./dev/test.sh -p plugins/eva/tests/value`, `./dev/check-files.sh -p HEAD~1` (`Lint 5 file(s)`),
  and Bitwuzla soundness checks (`1,440` cases).
- **`89` (`8639d5f729`):** fixes `Z.one` -> `Z.minus_one` in `Ival.backward_mult_int_left`
  (`src/kernel/services/abstract_interp/ival.ml:645`) and adds `tests/misc/ival_backward_mult.i`
  (+ `.ml` + oracle). Passes full `./dev/test.sh -p tests/misc` with 0 existing oracle diffs and
  `./dev/check-files.sh -p HEAD~1` (`Lint 4 file(s)`).
- **`90` (`67758d76`, stacked on `89`):** enables overflow-guarded `backward_mult` in
  `plugins/eva/src/values/cvalue_backward.ml`, adds `plugins/eva/tests/value/backward_mult.c`
  (2 oracles), and updates 3 strictly tighter existing Eva oracles (`modulo.0.res.oracle`,
  `overflow.0.res.oracle`, `hierarchical_convergence.0.res.oracle`). Passes full
  `./dev/test.sh -p plugins/eva/tests/value`, `./dev/check-files.sh -p HEAD~1` (`Lint 7 file(s)`),
  Z3 soundness checks (`688` queries), and 3-way stacking (`89+90`, `88+89+90`, `89+90+88`).

**`91-*` to `99-*` (2026-12-03, not filed; 9 patches)** are each one clean `git format-patch`
commit on upstream `master` `382121def1e508b3c80c6a126d18a0e9cb7f21af`, authored and committed
with `Harvester57 <1315-Harvester57@users.noreply.git.frama-c.com>`, with zero file-mode changes
(all new files `100644`):

- **`91` (`d3241259`):** preserves `+/-INFINITY` in `Float_interval.backward_cast`
  (`src/kernel/services/abstract_interp/float_interval.ml`), adds
  `plugins/eva/tests/float/backward_cast_inf.c` (2 oracles) and extends
  `plugins/eva/tests/float/fval_test.{i,ml}` (`168 -> 0` witness failures). Proved sound via Z3
  `QF_FPBV` (6 lemmas `unsat`), passes `./dev/test.sh -p plugins/eva/tests/float` (0 existing
  oracle diffs) and `./dev/check-files.sh -p HEAD~1` (`Lint 5 file(s)`).
- **`92`:** clamps candidate bounds to `[min..max]` and handles `min > max` in both
  `Int_interval.complement_under` (`int_interval.ml`) and `Int_set.complement_under` (`int_set.ml`),
  and adds `tests/misc/ival_complement_under.{i,ml}` (+ oracle; exhaustive unsound counts drop
  `683/2550`, `3327/4080`, `73/168` to `0`). Passes `./dev/test.sh -p tests/misc` and
  `plugins/eva/tests/value` with 0 existing oracle diffs.
- **`93` (`4650929dba`):** fixes `realpath` in `share/libc/stdlib.h` (removes overlapping
  `filesystem_error` behavior, fixes default `assigns \result`, adds `errno` to
  `not_enough_memory`, adds `complete`/`disjoint` behaviors), adds `tests/libc/realpath.c` (WP +
  Eva oracles), and updates 2 E-ACSL oracles (`hidden_malloc`, `t_fun_lib`). Passes full
  `./dev/test.sh -p tests/libc` and `plugins/e-acsl/tests`.
- **`94` (`80d7ef2510`):** fixes `__STDC__VERSION` / `__STDC_VERSION` typos in `aligned_alloc`
  (`share/libc/stdlib.h`), moves `#if __STDC_VERSION__ == 201112L` outside `/*@ ... */` to avoid
  `logic_preprocess.mll` `-7` line drift, adds `tests/libc/aligned_alloc.c` (4 C11/C17 WP+Eva
  oracles), and updates `gen_memalign`/`memalign` plus `+12` line-number shifts across affected
  oracles. Passes `tests/libc`, `plugins/eva/tests/builtins`, `plugins/wp/tests/wp_acsl`,
  `plugins/e-acsl/tests`, and 6 other suites; `share/libc/stdlib.h` auto-merges cleanly with `93`
  in both orders.
- **`95` (`653c6ae8`):** switches `compile_lbpred` and both passes of `compile_lbinduction` in
  `plugins/wp/src/LogicCompiler.ml` from `` `Positive `` to `` `NoPolarity `` and records `ERR`
  signatures so unsupported predicates re-raise `Warning.error` cleanly at call sites instead of
  emitting unsound `false`/`true` definitions; adds `plugins/wp/tests/wp_acsl/predicate_unsupported.i`
  (+ oracle). Passes all 15 WP test suites (`./dev/test.sh -p plugins/wp/tests`, 0 existing oracle
  diffs) and `./dev/check-files.sh -p HEAD~1` (`Lint 3 file(s)`).
- **`96` (`2660217b`):** fixes `freopen` (`*stream` assigns, `\result == stream` postcondition) and
  adjacent `fdopen` (`__fc_fopen[fd]` assigns) in `share/libc/stdio.h`, adds
  `tests/libc/freopen_fdopen.c` (2 oracles), and updates 1 line in `stdio_h.0.res.oracle`. Passes
  `tests/libc`, `tests/variadic`, `plugins/e-acsl/tests/libc`, `./dev/check-files.sh -p HEAD~1`
  (`Lint 5 file(s)`), and stacks cleanly 3-way with `72` and `76`.
- **`97` (`4872692a55`):** fixes `iconv`, `iconv_close`, and `iconv_open` in `share/libc/iconv.h`
  (adds missing `\from` on `assigns errno`, missing `assigns \result \from ...`, missing parentheses
  on `(*outbuf)[...]`/`(*inbuf)[...]`, and missing pointer/length updates), and adds
  `tests/libc/iconv_h.c` (+ oracle). Passes full `./dev/test.sh -p tests/libc` (0 existing oracle
  diffs), `./dev/check-files.sh -p HEAD~1` (`Lint 3 file(s)`), and WP `-wp-rte -wp-smoke-tests`.
- **`98` (`8edbef5154`):** fixes `Int_interval.c_rem` (`src/kernel/services/abstract_interp/int_interval.ml:641`)
  to check `Z.is_zero min2 && Z.is_zero max2` instead of `Z.is_zero max2` before returning
  `` `Bottom ``, and adds `tests/misc/ival_c_rem.{i,ml}` (+ oracle; exhaustive unsound counts drop
  `749/11449` and `42/484` to `0`). Passes `./dev/test.sh -p tests/misc`,
  `plugins/e-acsl/tests`, and `plugins/eva/tests/value/modulo.i` with 0 existing oracle diffs, and
  stacks cleanly with `92` in both orders.
- **`99` (`93bf7f33`):** narrows `other` via `backward_is_finite ~positive:true prec other` inside
  `reduced_for_finite_values` in `Float_interval.Make.backward_add_one`
  (`src/kernel/services/abstract_interp/float_interval.ml`), preventing `(-inf) - (-inf) = -nan`
  from reaching `FRange.inject`, and adds `tests/misc/fval_backward_add_inf.{i,ml}` (+ oracle;
  `36 -> 0` crashes each across 5,329 `Double` and 5,329 `Single` add/sub pairs). Proved sound via
  Z3 5.4.1 `QF_FPBV` (3 lemmas `unsat` across `Float16`/`Float32`/`Float64`), passes
  `./dev/test.sh -p tests/misc` and `plugins/eva/tests/float` with 0 existing oracle diffs, and
  stacks cleanly on top of `91`.

**`100-*` (2026-12-03, not filed; WP feature request)** is one clean `git format-patch` commit
(`db1c5c46`) on upstream `master` `382121def1e508b3c80c6a126d18a0e9cb7f21af`, authored and committed
with `Harvester57 <1315-Harvester57@users.noreply.git.frama-c.com>`, with zero file-mode changes
(all 23 new test/oracle files `100644`):

- **`100` (`100-wp-prover-schedule.patch`):** adds opt-in `-wp-prover-schedule` (`staged`, `fast`,
  `parallel`/`""`, and explicit `<prover>:<budget>,...`) across 5 OCaml files under
  `plugins/wp/src/` (`wp_parameters.{mli,ml}`, `ProverTask.{mli,ml}`, `register.ml`, `+165 / -8`
  lines) plus `plugins/wp/tests/wp_plugin/prover_schedule.i`, `prover_schedule_cache.i`,
  `prover_schedule_cache.sh`, and 20 oracles. Passes full `./dev/test.sh -p plugins/wp -- -j 8`
  (`371` test files, 0 existing oracle diffs), new `qualif` tests (`prover_schedule.i` and
  `prover_schedule_cache.i`), `dune runtest -j 4 plugins/wp/src`, and clean `git am --keep-non-patch`
  on pristine `382121def1`.

**`101-*` and `102-*` (2026-12-03, not filed; Soundness CI Prototype 2 `share/libc` audit)** are
two clean `git format-patch` commits on upstream `master` `382121def1e508b3c80c6a126d18a0e9cb7f21af`,
authored and committed with `Harvester57 <1315-Harvester57@users.noreply.git.frama-c.com>`, with
zero file-mode changes:

- **`101` (`2585fd49`):** adds `reads format[0..strlen(format)];` to `format_length` in
  `share/libc/stdio.h:228-230` (net 0 line delta, stacking 4-way with `72`, `76`, and `96`), and
  adds `tests/libc/format_length_wp.c` (+ oracle). Passes `./dev/test.sh -p tests/libc`,
  `tests/variadic`, `plugins/e-acsl/tests/libc` (0 existing oracle diffs), and
  `./dev/check-files.sh -p HEAD~1` (`Lint 3 file(s)`).
- **`102` (`0a619a62`):** adds `reads format[0..];` to `wformat_length` in
  `share/libc/wchar.h:246` (net 0 line delta), and adds `tests/libc/wformat_length_wp.c` (+ oracle).
  Passes `./dev/test.sh -p tests/libc`, `tests/variadic`, `plugins/e-acsl/tests/libc` (0 existing
  oracle diffs), and `./dev/check-files.sh -p HEAD~1` (`Lint 3 file(s)`).

**2026-12-04, upstream `master` at `28dbd8c23b` (23 soundness MRs `!60`–`!82` opened):**
all 24 Kernel/Eva, WP, and Libc soundness packages (`44`, `56`, `57`, `64`–`68`, `72`–`75`, `89`,
`91`–`99`, `101`+`102`) were verified on `framac-master-audit:28dbd8c`. `56-*` and `68-*` were
re-exported on `28dbd8c23b` with refreshed decimal-float warning oracles for upstream commit
`e2fd4d38`; `94-*` was rebased on `28dbd8c23b` (34 files, passing `tests/libc`,
`plugins/eva/tests/builtins`, `plugins/wp/tests/wp_acsl`, and `plugins/e-acsl/tests`); and
`101-102-libc-format-length-reads.patch` (6 files) combines `101` and `102` into one single-commit
patch for `!70` while keeping the individual `101-*` and `102-*` patches intact for
`tools/sync_opam_patches.py`. All 23 branches were built with `make_branches.sh`, pushed to
`Harvester57/frama-c`, and opened as `!60`–`!82` (`Related to #2832`). In addition, a check of
recent `master` commits up to `28dbd8c23b` showed that `58` (`H7`, `logic_typing.ml`) was
independently fixed on `master` by commit `261491d1` (`5dfd0ad7` / `!6009`; patch kept only for
`34.0~beta` in `opam/`), and `55` (`H14`, Eva `numerors` literal parsing) was rebased on `28dbd8c23b` (`26650798fa`, 5 files, on
top of `9c34e464`, preserving `dr.i` and `parse.i` and passing both `plugins/eva/tests/numerors`
and `-c numerors plugins/eva/tests/float`) and opened as `!83` (`Related to #2832`).

**`103-*` and `104-*` (2026-12-04, not filed; Soundness CI Prototype 3 differential fuzzer; `105` is
issue-only)** are two clean `git format-patch` commits on upstream `master`
`382121def1e508b3c80c6a126d18a0e9cb7f21af`, authored and committed with
`Harvester57 <1315-Harvester57@users.noreply.git.frama-c.com>`, with zero file-mode changes:

- **`103` (`bf0329b0`):** replaces `Format.asprintf "%a" Printer.pp_fkind` in `Assert.fkind_to_string`
  (`plugins/e-acsl/src/code_generator/assert.ml`) with an exhaustive match mapping
  `FFloat | FFloat32` to `"float"`, `FDouble | FFloat64` to `"double"`, and `FLongDouble` to
  `"longdouble"`, and adds `plugins/e-acsl/tests/arith/float32_float64.c` (+ 3 oracles). Passes
  full `./dev/test.sh -p plugins/e-acsl -- -j 8` (0 existing oracle diffs) and `dev` arith tests.
- **`104` (`5377f4c6`):** adds `__e_acsl_mpq_set_d` in
  `plugins/e-acsl/share/e-acsl/numerical_model/e_acsl_floating_point.{h,c}` (checking `isfinite(d)`
  and calling `private_abort` with a clear diagnostic instead of GMP `SIGFPE`), routes non-constant
  float/double-to-`mpq_t` assignments in `Gmp.generic_assign`
  (`plugins/e-acsl/src/code_generator/gmp.ml`) through `__e_acsl_mpq_set_d`, adds
  `plugins/e-acsl/tests/arith/non_finite_float.c` (+ 3 oracles), and updates 7 existing `gen_*.c`
  oracles. Passes full `./dev/test.sh -p plugins/e-acsl -- -j 8` and `dev` arith tests.

**2026-12-05, upstream `master` at `438c6df4` and `pub/meta` at `0549954` (29 remaining bug MRs opened: `!84`–`!110`, `pub/meta!2`, `pub/meta!3`):**
all 27 remaining `pub/frama-c` bug patches (`43`, `50`–`54`, `59`–`62`, `69`–`71`, `76`–`87`, `103`,
`104`) were verified on `master` `438c6df4` and both `pub/meta` bug patches (`47`, `48`) were
verified on `pub/meta` `0549954` (default and `fold` configurations of `tests/meta` and
`tests/meta-wp`). Six `pub/frama-c` patches were rebased or had their oracles refreshed on
`438c6df4` and re-exported with zero file-mode changes: `51-*` and `80-*` (float warning oracle
format for `e2fd4d38`), `52-*` (3-way rebase + 5 refreshed E-ACSL oracles, full `plugins/e-acsl`
passes), `54-*` (rebased `typing.ml` onto `0e0cd12f` + `d7907a77`, confirmed fail-before on
`438c6df4`, full `plugins/e-acsl` passes), and `60-*` and `82-*` (refreshed oracles for
`4dcac4ea`). All 27 `pub/frama-c` branches and 2 `pub/meta` branches were built inside Linux
Docker with the GitLab noreply address (1 commit each, exact file counts, 0 mode changes), pushed
to `Harvester57/frama-c` and `Harvester57/meta`, and opened as `!84`–`!110` (`Related to #2832.`)
and `pub/meta!2`, `pub/meta!3` (`Related to pub/frama-c#2832.`).

**`106-*` through `109-*` (2026-12-05, opened as `!111`–`!114`, `Related to #2832.`; Kernel / Eva
`Offsetmap` & `V_Or_Uninitialized` formal-verification findings)** are four clean `git format-patch`
commits on upstream `master` `438c6df4c2ad8f2de022cf866ed56a30e685117a`, authored and committed with
`Harvester57 <1315-Harvester57@users.noreply.git.frama-c.com>`, with zero file-mode changes and
passing `./dev/check-files.sh -p HEAD~1` (with `ocp-indent 1.10.0` and `headache 1.08`):

- **`106` (`!111`, `f3dc2ddfe4`, 4 files):** returns `` `Bottom `` at entry of `Offsetmap.Make.paste_slice`
  (`src/kernel/services/abstract_interp/offsetmap.ml`) when `validity` is `Base.Invalid` or
  `Ival.is_bottom offsets` holds, before checking `Z.is_zero size` and calling
  `Ival.min_max_r_mod`, and adds `tests/misc/offsetmap_paste_slice_bottom.{i,ml}` + oracle. Passes
  full `tests/misc` and `plugins/eva/tests/value` (0 existing oracle diffs).
- **`107` (`!112`, `44da3d4d8f`, 4 files):** returns `true` for `Tr_offset.Overlap _` in
  `Offsetmap.Make.update_aux_tr_offsets_approximates`
  (`src/kernel/services/abstract_interp/offsetmap.ml`), and adds
  `tests/misc/offsetmap_update_under_overlap.{i,ml}` + oracle. Passes full `tests/misc` (0 existing
  oracle diffs).
- **`108` (`!113`, `6b984cf714`, 4 files):** joins flags via `(get_flags t1) land (get_flags t2)` in
  `Cvalue.V_Or_Uninitialized.widen` (`src/kernel/services/abstract_interp/cvalue.ml`), and adds
  `tests/misc/v_or_uninitialized_widen.{i,ml}` + oracle. Passes full `tests/misc` and
  `plugins/eva/tests/value` (0 existing oracle diffs).
- **`109` (`!114`, `b201fe3d11`, 6 files):** replaces `size >~ new_node_size` in
  `Offsetmap.Make.update_itv_with_rem` with `same_write_slot ()` (`Z.ediv (new_offset -~ offset)
  size = Z.ediv (write_max -~ offset) size`), passes `size = Z.one` alongside the topified value in
  `update_aux_tr_offsets` when `period mod size <> 0`, and adds
  `tests/misc/offsetmap_update_itv_isotropic.{i,ml}` and
  `plugins/eva/tests/value/weak_isotropic_update.c` + oracles. Passes full `tests/misc` and
  `plugins/eva/tests/value` (0 existing oracle diffs).
- **Stacking:** `106`, `107`, and `109` all touch `offsetmap.ml` and apply cleanly together via
  `git am --3way --keep-non-patch` with all 4 regression tests and full `tests/misc` +
  `plugins/eva/tests/value` passing.

**`112-*` through `114-*` (2026-12-05, not filed; Eva Octagons formal-verification findings)** are
three clean `git format-patch` commits on upstream `master`
`438c6df4c2ad8f2de022cf866ed56a30e685117a`, authored and committed with
`Harvester57 <1315-Harvester57@users.noreply.git.frama-c.com>`, with zero file-mode changes and
passing `./dev/check-files.sh -p HEAD~1`:

- **`112` (`66b7369f1c`, 3 files):** moves `Memory_zone.intersects lvalue_deps.data
  lvalue_deps.indirect` ahead of `State.sub_delta` and `assign_interval` in
  `Octagons.Domain.assign_variable` (`plugins/eva/src/domains/octagons.ml`), removing the variable
  when data and indirect zones overlap, and adds `plugins/eva/tests/value/octagon_self_indirect.c`
  + oracle.
- **`113` (3 files):** skips `right_linearized` in `Octagons.Rewriting.rewrite` when pointer
  element size differs from 1 byte, scales `MinusPP` intervals by `bytesSizeOf (direct_pointed
  e1.typ)` in `Rewriting.make_octagons` (`plugins/eva/src/domains/octagons.ml`), and adds
  `plugins/eva/tests/value/octagon_minuspp_scale.c` + oracle.
- **`114` (`8835db75`, 3 files):** adds a `BinOp (Ne, e1, e2, _)` branch in
  `Octagons.Rewriting.evaluate_through_octagons` (`plugins/eva/src/domains/octagons.ml`), and adds
  `plugins/eva/tests/value/octagon_eval_ne.c` + oracle.
- **Stacking:** `112`, `113`, and `114` all touch `plugins/eva/src/domains/octagons.ml` and apply
  cleanly together via `git am --3way --keep-non-patch`, passing all existing octagon tests
  (`octagons.c`, `octagons-pointers-simple.c`, `octagons-pointers-intermediate.c`,
  `octagons-pointers.c`), all 3 new regression tests, and `./dev/check-files.sh -p HEAD~3`.

**`115-*` through `122-*` and `124-*` through `126-*` (2026-12-05, not filed; Kernel findings of the
`Engine_core` and `Model_core` differential probes; number `123` is unused)** are eleven clean
`git format-patch` commits on upstream `master` `438c6df4c2ad8f2de022cf866ed56a30e685117a`,
authored and committed with `Harvester57 <1315-Harvester57@users.noreply.git.frama-c.com>`, with
zero file-mode changes and passing `./dev/check-files.sh -p HEAD~1`:

- **`115` (4 files):** hashes `Emitter_with_properties` through `Usable_emitter.hash` in
  `src/kernel/services/ast_data/property_status.ml`, and adds
  `plugins/report/tests/report/stale_status_tuning_revert.i` with two configurations + oracles.
- **`116` (4 files):** asks `Addresses.Bits.overlaps` for a partial overlap only when both sizes
  are equal, in `Locations.overlaps` (`locations.ml`); test `tests/misc/locations_overlaps_partial_sizes`.
- **`117` (4 files):** uses `decide_fast_inclusion` only when `V.default_is_bottom` in
  `Lmap_bitwise.is_included_map` (`lmap_bitwise.ml`); test `tests/misc/lmap_bitwise_is_included_default`.
- **`118` (4 files):** guards `exact` with `Locations.cardinal_zero_or_one` in `Lmap.add_binding`
  (`lmap.ml`); test `tests/misc/lmap_add_binding_exact_imprecise`.
- **`119` (4 files):** the same guard in `Lmap_bitwise.add_binding_loc` (`lmap_bitwise.ml`); test
  `tests/misc/lmap_bitwise_add_binding_loc_exact`.
- **`120` (4 files):** returns `Top` when either argument of `Lmap.merge` is `Top` (`lmap.ml`);
  test `tests/misc/lmap_merge_into_top`.
- **`121` (4 files):** returns the state unchanged for a size of 0 in the imprecise-destination
  branch of `Lmap.paste_offsetmap` (`lmap.ml`); test `tests/misc/lmap_paste_zero_size_garbled`.
- **`122` (4 files):** rounds the bounds to the congruence before comparing them in
  `Ival.inject_interval` (`ival.ml`); test `tests/misc/ival_inject_interval_empty_congruence`.
- **`124` (4 files):** uses `size - 1` as upper bound and binds nothing for a base of size 0 in
  `Memory_zone.of_bases` (`memory_zone.ml`); test `tests/misc/memory_zone_of_bases`.
- **`125` (4 files):** matches the bottom map before a top zone in `Lmap_bitwise` `find`,
  `add_binding` and `add_binding_loc` (`lmap_bitwise.ml`); test `tests/misc/lmap_bitwise_bottom_top_zone`.
- **`126` (4 files):** sets the flag of `Lmap.paste_offsetmap` only when `Offsetmap.paste_slice`
  returns an offsetmap (`lmap.ml`); test `tests/misc/lmap_paste_all_invalid`.
- **Tests:** each test of `116` to `126` is a kernel API test (`tests/misc/<name>.i` with
  `MODULE: @PTEST_NAME@`, `<name>.ml`, one oracle); the `.ml` is the file of `../repro/`.
- **Stacking:** `118`, `120`, `121` and `126` touch `lmap.ml`, and `117`, `119` and `125` touch
  `lmap_bitwise.ml`. The eleven patches apply together in numeric order via
  `git am --3way --keep-non-patch`, with `tests/misc` and `plugins/report/tests` passing and
  `./dev/check-files.sh -p HEAD~11` passing. The whole default ptests configuration
  (`./dev/test.sh -p`) passes with zero oracle diffs on the source changes of `116` to `126`
  together, and on `115` alone.

**`127-*` and `128-*` (2026-12-06, not filed; Eva Gauges findings of the `Gauges_core`
differential probe)** are two clean `git format-patch` commits on upstream `master`
`438c6df4c2ad8f2de022cf866ed56a30e685117a`, authored and committed with
`Harvester57 <1315-Harvester57@users.noreply.git.frama-c.com>`, with zero file-mode changes and
passing `./dev/check-files.sh -p HEAD~1`:

- **`127` (3 files):** checks `ir.i_bits >= (pointer_range ()).i_bits` in the non-null base branch
  of `fits_in_type` (`plugins/eva/src/domains/gauges/gauges_domain.ml`), raising `Untranslatable`
  on pointer casts to narrower integer types, and adds
  `plugins/eva/tests/value/gauges_pointer_narrow_cast.c` + oracle.
- **`128` (3 files):** restricts the `SignedOverflow` / `UnsignedOverflow` shortcut in
  `fits_in_type` (`plugins/eva/src/domains/gauges/gauges_domain.ml`) to `TSInt`, keeping the
  `Base.null` range check active for `TSPtr` under `-warn-unsigned-overflow`, and adds
  `plugins/eva/tests/value/gauges_absolute_pointer_wrap.c` + oracle.
- **Stacking:** `127` and `128` touch non-overlapping lines of `gauges_domain.ml` and apply
  cleanly together via `git am --3way --keep-non-patch`, passing both new regression tests,
  `plugins/eva/tests/value/gauges.c` (default and `-c gauges` configs), and
  `./dev/check-files.sh -p HEAD~2`.

**`129-*` through `137-*` (2026-12-06, not filed; Eva Equality and Multidim findings of
`Equality_core` and `Multidim_core`)** are nine clean `git format-patch` commits on upstream
`master` `438c6df4c2ad8f2de022cf866ed56a30e685117a`, authored and committed with
`Harvester57 <1315-Harvester57@users.noreply.git.frama-c.com>`, with zero file-mode changes and
each passing `./dev/check-files.sh -p HEAD~1` and its domain ptests (`equality.c`, `multidim.c`,
`multidim-relations.c`):

- **`129` (`hcexprs.ml` + `equality_addrof_kill.c`):** recurses into `Mem` hosts and `Index`
  offsets in `syntactic_lvalues` and delegates `AddrOf`/`StartOf` in `E.replace`.
- **`130` (`equality_domain.ml` + `equality_recursive_unscope.c`):** keeps `modified_zone`
  unchanged on `Hcexprs.Deleted` in `Make.kill`.
- **`131` (`equality.ml` + `equality_set_union_choose.{i,ml}`):** adds `bind_all` in
  `transitive_closure` and skips empty equalities in `Set.choose` (stacks cleanly with `129` and
  `130`).
- **`132` (`segmentation.{mli,ml}`, `typed_memory.ml`, `cell_memory.ml` + `multidim_unsigned_wrap.c`):**
  adds `Bound.may_overflow`/`can_overflow` guards in `Bound.of_exp`, `Bound.linearity`, and
  `Cell_memory.Model.update_var_references`.
- **`133` (`segmentation.ml` + `multidim_addrof_bounds.c`):** raises `UnsupportedBoundExpression`
  on `AddrOf`/`StartOf` in `Bound.linearity`.
- **`134` (`cell_memory.ml` + `multidim_stale_referers.c`):** propagates referees in `replace`,
  retains referenced variables in `set_tracking`, and implements `Model.relate` + `overwrite`
  bound invalidation for memexec.
- **`135` (`typed_memory.ml` + `multidim_union_padding.c`):** joins `u.union_padding` in
  `ProtoMemory.raw`.
- **`136` (`abstract_offset.{mli,ml}`, `cell_location.ml` + `multidim_pointer_index_range.c`):**
  passes `~base_typ` to `Abstract_offset.add_index` and validates the shifted index range with
  `assert_valid_index`.
- **`137` (`segmentation.{mli,ml}`, `typed_memory.ml` + `multidim_partition_empty_crash.c`):**
  exposes `Bound.lt` and requires a strictly ordered pair in `add_segmentation_bounds` before
  calling `A.single` (stacks cleanly with `135` and `136`).

**`138-*` through `152-*` (2026-12-06, not filed; Eva findings across `Cvalue_core`, `MemExec_core`,
`SubdividedEval_core`, `BitwiseOffsm_core`, and `Taint_core`; `153` is issue-only)** are fifteen
clean `git format-patch` commits on upstream `master` `438c6df4c2ad8f2de022cf866ed56a30e685117a`,
authored and committed with `Harvester57 <1315-Harvester57@users.noreply.git.frama-c.com>`, with
zero file-mode changes and each passing `./dev/check-files.sh -p HEAD~1`:

- **`138` (`cvalue_forward.ml` + `cvalue_assume_pointer_float.{i,ml}`):** handles `Float` values at
  `Base.null` in `assume_pointer`.
- **`139` (`octagons.ml` + `octagon_recursive_modified.c`):** applies `Recursion.revert` to
  `post.modified` before `kill` in `Octagons.Domain.finalize_call` (stacks cleanly after `112`–`114`,
  passing `octagons*.c` and `recursion.c`).
- **`140` (`subdivided_evaluation.ml` + `subdiv_volatile.c`):** excludes `volatile_expr` lvalues in
  `Make.make_info_list` (full 419-test `plugins/eva/tests/value` passes).
- **`141` (`offsm_value.ml` + `offsm_merge_list_rem.{i,ml}`):** reduces shifted slice remainders modulo
  `size_v` with `Rel.erem` in `merge_list`.
- **`142` (`offsm_value.ml` + `offsm_indeterminate.{i,ml}`):** preserves indeterminate flags in
  `read_bit`, `sign_bit`, and `signed_default`.
- **`143` (`offsm_value.ml` + `bitwise_shift_cast.c`):** strengthens `CVal` on shifts,
  `rewrap_integer`, and `forward_cast` in the reduced product (full `plugins/eva/tests/value` under
  `-c bitwise` passes).
- **`144` (`offsm_value.ml` + `offsm_bnot_float.{i,ml}`):** reinterprets float slices in `bnot`.
- **`145` (`offsm_value.ml` + `offsm_merge_list_size_mismatch.{i,ml}`):** returns `Top` on width
  mismatch in `merge_list` / `map2`.
- **`146` (`offsm_domain.ml` + `offsm_domain_store_top_size.{i,ml}`):** falls back to `kill` when
  `loc.size` is `` `Top `` in `D.store`.
- **`147` (`taint_domain.ml` + `taint_is_included.c` + `secure_flow/loop3` oracles):** checks
  `assume_stmts` and `tainted_call` in `LatticeSingleTaint.is_included`.
- **`148` (`taint_domain.ml` + `taint_call_fnptr.c` + `secure_flow/funcall12` oracle):** checks
  indirect `Mem callee_exp` taint in `TransferSingleTaint.start_call`.
- **`149` (`taint_domain.ml` + `taint_logic_assign.c` + `value/secureflow` oracle):** fixes control
  scope, LHS `Eval_terms.tlval_deps` taint, and indirect `\from` classification in
  `logic_assign_per_taint` / `logic_assign`.
- **`150` (`taint_domain.ml` + `taint_auto_buffer.c`):** taints full valid buffer suffix for
  `char *` and `void *` arguments in `TransferSingleTaint.arg_to_zone`.
- **`151` (`taint_domain.ml` + `taint_recursive_unscope.c`):** applies and reverts `recursion`
  substitutions and `base_withdrawal` in `TransferSingleTaint.{start_call,finalize_call}`.
- **`152` (`taint_domain.ml` + `taint_memexec_acsl.c`):** tracks `MultiTaint.acsl_bases` across calls
  so `Domain.filter` preserves ACSL-tainted bases across `Mem_exec` cache hits.
- **Stacking:** `141`–`146` stack cleanly via `git am --3way --keep-non-patch` (passing
  `./dev/check-files.sh -p HEAD~6`, all 6 new tests, `bitwise*` default/`-c bitwise` tests, and all
  6 installed reproducers). `147`–`152` stack cleanly via `git am --3way --keep-non-patch` (passing
  `./dev/check-files.sh -p HEAD~6`, all 6 new tests, `value/secureflow.c`, `plugins/eva/tests/secure_flow`,
  and all 6 installed reproducers). `112`–`114` + `139` stack cleanly (passing
  `./dev/check-files.sh -p HEAD~4`, `octagons*.c`, `recursion.c`, and all 4 installed reproducers).

**`154-*` through `164-*` (2026-12-06, not filed; Eva findings across `BuiltinsMem_core` and
`SymbolicLocs_core`)** are eleven clean `git format-patch` commits on upstream `master`
`438c6df4c2ad8f2de022cf866ed56a30e685117a`, authored and committed with
`Harvester57 <1315-Harvester57@users.noreply.git.frama-c.com>`, with zero file-mode changes and
each passing `./dev/check-files.sh -p HEAD~1`:

- **`154` (`builtins_memory.ml` + `memset_imprecise_oob.c`):** adds `Model.is_reachable` guard in
  `frama_c_memset_imprecise`.
- **`155` (`builtins_memory.ml` + `is_base_aligned.c`):** guards `is_aligned_by` with
  `Z.gt alignment Z.zero`.
- **`156` (`builtins_string.ml` + `string_periodic.c`):** rounds `min` up via `Z.round_up_to_r` and
  guards `Ival.is_singleton_int` in `read_exact_char`.
- **`157` (`builtins_string.ml` + `string_null_base.c`):** uses `Cvalue.V.join Cvalue.V.singleton_zero`
  in `return_pointer`.
- **`158` (`builtins_string.ml` + `string_return_top.{i,ml}`):** catches `Abstract_interp.Error_Top`
  in `return_top`.
- **`159` (`builtins_malloc.ml` + `vla_imprecise.c`):** computes `strong = card_to_remove <= 1` in
  `frama_c_vla_free`.
- **`160` (`builtins_malloc.ml` + `realloc_imprecise_copy.c`):** copies existing `bases` via
  `realloc_copy_one` in `realloc_imprecise_weakest`.
- **`161` (`builtins_malloc.ml` + `calloc_overflow.c`):** uses `Bit_utils.max_byte_address ()` in
  `zero_to_max_bytes` and narrows `size` in `calloc_builtin`.
- **`162` (`symbolic_locs.ml` + `symbolic_locs_memexec.c`):** restricts `Memory.filter` to zone
  bases and resolves overlapping keys in `K2V.merge`.
- **`163` (`symbolic_locs.ml` + `symbolic_locs_free.c`):** handles `Eval.Frees` in `D.logic_assign`.
- **`164` (`symbolic_locs.ml` + `symbolic_locs_recursion.c`):** removes recursion base dependencies
  across zone, `v_deps`, and `syntactic_deps` in `start_call` and `finalize_call`.
- **Stacking:** `154`–`161` stack cleanly via `git am --3way --keep-non-patch` (passing
  `./dev/check-files.sh -p HEAD~8`, `plugins/eva/tests/builtins`, and all 8 installed reproducers).
  `162`–`164` stack cleanly via `git am --3way --keep-non-patch` (passing `./dev/check-files.sh -p HEAD~3`,
  `plugins/eva/tests/value`, `plugins/eva/tests/builtins`, `-c symblocs`, and all 3 installed
  reproducers).

**`185-*` through `199-*` (2026-12-08, opened as `!115`–`!129` linked to `#2836`; Tier 1 RTE, Kernel/CIL, WP/Qed, and Eva findings)**
are fifteen clean single-commit `git format-patch` commits on upstream `master`
`438c6df4c2ad8f2de022cf866ed56a30e685117a`, authored and committed with
`Harvester57 <1315-Harvester57@users.noreply.git.frama-c.com>`, with zero file-mode changes,
regression tests failing on unpatched `master` and passing with each patch, and each passing
`./dev/check-files.sh -p HEAD~1` (package `200` remains issue-only pending separate `#198` work):

- **`185` (`rte.ml`, `visit.ml`, `alarms.ml`, `logic_utils.ml` + `float_to_int_typedef_enum.c`):**
  unrolls `TNamed` and handles `TEnum` in `float_to_int`, preserves IEEE-754 rounding in `Alarms`
  `Float_to_int`, and fixes unary float coercion in `Logic_utils.expr_to_term`.
- **`186` (`rte.ml` + `gnu_zero_length_var.c`, `shift_const_overflow.c`):** guards GNU zero-length
  array `Var` accesses with `\valid`/`\valid_read`, fixes `>=` vs `>` in `shift_overflow_assertion`,
  and guards constant shifts >= 2^62 against `Z.Overflow`.
- **`187` (`floating_point.{mli,ml}`, `fc_float.ml`, `cil.ml` + `constfold_enum_divzero.i`, `constfold_soundness.c`):**
  guards signed UB and absorbing rules in `constFold`, adds single-step `single_of_integer`, and
  normalizes `&&`/`||` folding to 0/1.
- **`188` (`substitute_const_globals.ml` + `substitute_const_globals.c`):** skips `const volatile`
  globals and preserves non-constant / out-of-bounds `const` array reads.
- **`189` (`cil.ml`, `cabs2cil.ml` + `packed_bitfields_and_desig_init.c`):** matches GCC/Clang
  `packed` bit-field layout and resets subobject preinit on designated brace re-initialization.
- **`190` (`cabs2cil.ml` + `c99_union_vla_lnot.c`):** accepts C99 union multi-designators,
  `sizeof(int[f()])` VLA calls, and `!` as LHS of `&&`/`||` in integer constant expressions.
- **`191` (`src/lib/qed/term.ml` + `qed_term_acst_consequence.{i,ml}`):** fixes `Acst`/`Aset`
  equality, `consequence_aux` on `Or`/`Imply`, and `Acst` traversal in `lc_alpha`/`rebuild`.
- **`192` (`Cmath.ml`, `Cint.ml` + `cint_cmath_simplifiers.{i,ml}`):** guards `builtin_pow`, fixes
  `Cint` shift/bit-test simplifiers, and guards `Z.Overflow` in shift helpers.
- **`193` (`Cfloat.{mli,ml}`, `cfloat.mlw`, `CodeSemantics.ml`, `LogicSemantics.ml`, `Cvalues.ml`, `logic_utils.ml` + `float_ieee.i`):**
  preserves `-0.0`, removes unsound `to_f32(of_f32 b)` rewrite, fixes `cfloat.mlw` overflow/NaN/sign/directed-rounding
  axioms, and fixes Why3 typing of C boolean float conditions.
- **`194` (`term.ml`, `MemLoader.ml`, `MemTyped.ml`, `MemAddr.ml` + `memtyped_soundness.i`, `memtyped_chunkrank.i`, `memtyped_int_of_addr_32.i`):**
  fixes 2D `getmatrix` order, `MemLoader` bounds, `Chunk.rank`, `MemAddr.range`/`phi_int_of_addr`,
  `s_valid` `OBJ`, `Layout.fits` tail padding & `T1**`/`T2**`, and upgrades `Typed+cast` `Unsafe`
  warning to severe (`Degenerated`).
- **`195` (`MemVar.ml` + `memvar_soundness.i`):** fixes 2D `range_check`, `loc_compare` ordering,
  `Typed+ref` `CREF` initialization, and `valid_base` `const` check on non-globals.
- **`196` (`eva_ast_builder.ml`, `eva_ast_utils.ml`, `eval_typ.ml` + `nan_neg_cond.c`, `cast_elision_and_bf0.c`, `ast-and-eval-typ.t`):**
  fixes float condition negation (`NaN`), `need_cast` pointer alignment/int-to-pointer, `const_fold`,
  `FRAMA_C_BITFIELD_SIZE(0)`, and `Build.field`/`Build.lval`/`refine_fun_ptr`.
- **`197` (`widen.ml`, `eva_annotations.ml`, `partitioning_parameters.ml`, `cvalue_queries.ml`, `eva_results.ml`, `results.ml`, `red_statuses.ml`, `eval_annots.ml` + `split_cases_literal.c`, `backward_padded_struct.c`, `queries-results-widen-red.t`):**
  fixes `Widen.dynamic_bases_of_lval`, `SplitTermAnnotation`, `backward_location` on padded structs,
  `Eva_results` `IPReachable`, `Results` API, and `Red_statuses.is_red`.
- **`198` (`builtins.ml`, `compute_functions.ml`, `builtins_misc.ml` + `dispatch_scoping_and_assert.c`):**
  propagates `clobbered_set` for `Result` builtins, fixes `inconsistent_builtin_typ`/`compute_arguments`
  crashes, and fixes `Frama_C_assert` on uninitialized and zero-containing structs.
- **`199` (`logic_inout.ml`, `transfer_logic.ml`, `builtins_malloc.{mli,ml}`, `eval_terms.ml`, `eval_op.ml` + `logic_eval_soundness.c`):**
  fixes `-from-verify-assigns`, `-eva-use-spec` postconditions, per-behavior & `for`-behavior unknown
  `assumes`, `\freeable` after `free`, `\max`/`\min` `Ival.project_float` crash, and `find_offsm_under`.
- **Stacking:** All 15 patches (`185`–`199`) apply cleanly together on `master` `438c6df4c2` via
  `git am --3way --keep-non-patch` with zero conflicts and zero file-mode changes.
