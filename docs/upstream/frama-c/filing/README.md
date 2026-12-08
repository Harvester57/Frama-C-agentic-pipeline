# Frama-C filing texts

- **Parent index, coverage table and filing order:** [`../README.md`](../README.md)
- **Dedicated reporting & filing skill:** [`../../../../skills/upstream-bug-report/SKILL.md`](../../../../skills/upstream-bug-report/SKILL.md) (`/upstream-bug-report`)
- **Upstream reporting guidelines:** [Guidelines for reporting bugs](https://git.frama-c.com/pub/frama-c/-/wikis/Guidelines-for-reporting-bugs)
- **Automated validator & filer:** [`../../../../tools/upstream_audit/file_upstream.py`](../../../../tools/upstream_audit/file_upstream.py)

Invoke `/upstream-bug-report` whenever drafting, auditing, updating, or filing any text in this folder.

## Mandatory reporting guidelines & enforcement

Every `NN-<slug>-issue.md` (other than the `00` overview discussion) must follow upstream's [Guidelines for reporting bugs](https://git.frama-c.com/pub/frama-c/-/wikis/Guidelines-for-reporting-bugs) and `bug_report.md` template:

- **English only**, LF line endings, balanced Markdown code fences, title <= 255 characters, and a single `<!-- Everything below this line... -->` description marker.
- **Category:** start the H1 title with a bracketed component tag (`[E-ACSL]`, `[e-acsl-gcc]`, `[Kernel]`, `[Libc]`, `[WP]`, `[Eva]`, `[RTE]`, `[Installation]`, `[GUI]`, `[Documentation]`) on `pub/frama-c`, and populate `Plug-in used:` in `### Contextual information` (note `kernel (Frama-C libc)` for libc issues). On `pub/meta`, omit the title tag and put `Tracker: pub/meta (MetAcsl), not pub/frama-c.` in the HTML marker.
- **Self-contained minimal reproducer (`### Steps to reproduce the issue`):** inline every minimal input file and exact command line; inline file line numbers must match every `file.c:N:` diagnostic quoted in `### Actual behaviour`. Never link into this repository (`](../`, `](./`) or refer to an unattached file. When using `-no-frama-c-stdlib` or `e-acsl-gcc` with non-freestanding host headers, state the host libc/compiler version (or provide a preprocessed `.i` file).
- **Obtained and expected behavior:** separate `### Expected behaviour` and `### Actual behaviour` sections with verbatim output and exit status. Place `Cause`, `Fix`, and workarounds under `### Additional information (optional)`.
- **Crashes, backtraces, and journals:** on any Frama-C OCaml crash (`Unexpected error`, `aborted: internal error`, `Please report as 'crash'`), include the verbatim backtrace (`-debug 1` / `OCAMLRUNPARAM=b`, collapsed in `<details>` if long) rather than stripping it. Record a `-journal-enable` journal (`frama_c_journal.ml`) when reproduction is stateful or GUI-driven.
- **Contextual information (`### Contextual information`):** include `Frama-C installation mode`, `Frama-C version`, `Plug-in used`, `OS name`, and `OS version`.

Validate every draft before handoff or filing:

```powershell
$env:PYTHONIOENCODING="utf-8"
python tools/upstream_audit/file_upstream.py check            # validate all issue drafts
python tools/upstream_audit/file_upstream.py check NN         # validate one package
```

`file_upstream.py show`, `issue`, and `mr` also run this check automatically and refuse to post any non-compliant draft or any `Tracker: pub/meta` text onto `pub/frama-c`. All issue drafts in this folder (01 through 109) pass `file_upstream.py check`.

---

Paste-ready texts for [`pub/frama-c`](https://git.frama-c.com/pub/frama-c):

- **`NN-<slug>-issue.md`:** the issue. The first line is the title, prefixed by the plug-in tag
  upstream asks for (`[E-ACSL]`, `[Kernel]`, `[WP]`, `[Libc]`, `[e-acsl-gcc]`). Everything below the
  HTML comment is the description, laid out like upstream's `bug_report.md` template.
- **`NN-<slug>-mr.md`:** the merge request.
  - The first line is the MR title, which is also the patch subject.
  - The two lines above the comment give the source branch, the base commit and the patch file.
  - Below the comment is the description, starting with upstream's `external_contribution.md`
    checkboxes, left unticked for the owner.

There is no MR text for 15, 34, 63, or 105 (no patch) or 23 (fixed by 27's MR). 40's MR text corrects two
sentences of the WP manual only: it says "Related to", not "Closes", because the feature request of
its issue stays open. The texts are self-contained: they quote the reproducer and its output, and
they link nothing in this repository.

[`./00-reports-overview-issue.md`](./00-reports-overview-issue.md) is not a bug report: it is an
overview of the 39 filed issues for the maintainers (where they come from, the five that
matter, an index by component, the findings of the hunt of 2026-11-18 that are not filed, three
questions and the CLA status). It is filed as
[#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) (2026-11-18). If the issue is
edited on the tracker, edit this file the same way.

43 (E-ACSL real constants, drafted on 2026-11-18) was opened as self-contained MR !104 on
2026-12-05 (`Related to #2832.`, no duplicate issue). 44 (`strlcat`) was opened as !78 on
2026-12-04. 46 (`<sched.h>` `cpu_set_t`, `CPU_*`, and `sched_{set,get}affinity`, rewritten with an
MR text and validated patch on 2026-11-22) remains **not filed** (header gap; MR text still holds
`#<issue>`).

45 (MetAcsl refuses `\result` in a `\postcond` property; feature request, issue drafted on
2026-11-18, MR text added on 2026-11-20) remains **not filed**. Like 47, 48 and 49, it is written
for the MetAcsl tracker, [`pub/meta`](https://git.frama-c.com/pub/meta/-/issues), so its issue
title carries no plug-in tag, and its MR text has no CONTRIBUTING/CLA checkboxes (`pub/meta` has no
merge-request template) and holds `#<issue>`.

47 and 48 (MetAcsl bugs: callee labels in `\written`/`\read` instances, folded instances without
location; drafted on 2026-11-20) were opened on `pub/meta` as self-contained MRs `pub/meta!2` and
`pub/meta!3` on 2026-12-05 (`Related to pub/frama-c#2832.`, no duplicate issues; `pub/meta` has no
merge-request template so checkboxes are omitted). 49 (MetAcsl feature request: missing-footprint
warning for unspecified callees) remains **not filed** and cites 47 and 48 as `#ISSUE-47` and
`#ISSUE-48`.

50 (E-ACSL `--validate-format-strings` crashing with `Assertion failed` in `functions.ml:156` on
`enum` arguments and `Options.fatal` on `enum *` pointers; drafted on 2026-11-22) was opened as
self-contained MR !105 on 2026-12-05 (`Related to #2832.`, checkboxes unticked).

51 to 87 (37 packages from the 2026-11-18 Frama-C hunt: 36 with validated patches + MR texts and
1 issue-only report, 63 for enumeration constant typing `N1`; drafted and validated on 2026-11-23
against stock `master` `189053d4a2` and stock `34.0~beta`):
- `56`, `57`, `64`–`68`, `72`–`75` were opened as self-contained MRs `!71`–`!77` and `!79`–`!82` on
  2026-12-04, and `55` was opened as `!83` on 2026-12-04.
- `58` (`H7`) was independently fixed on `master` by `261491d1` / `!6009` on 2026-11-27 (no MR needed).
- `51`–`54`, `59`–`62`, `69`–`71`, `76`–`87` were opened as self-contained MRs on 2026-12-05
  (`Related to #2832.`, checkboxes unticked): Kernel `51` -> !84, `59` -> !85, `60` -> !86,
  `61` -> !87, `62` -> !88, `77` -> !89, `78` -> !90, `79` -> !91, `80` -> !92, `81` -> !93,
  `82` -> !94, `83` -> !95, `84` -> !96, `85` -> !97, `86` -> !98, `87` -> !99; WP `69` -> !100,
  `70` -> !101, `71` -> !102; Libc `76` -> !103; E-ACSL `52` -> !106, `53` -> !107, `54` -> !108.
- `63` (`N1`, issue-only design question) remains **not filed** (already asked in `#2832`).
- Candidate `H13` (compilation-database shell quoting) has an internal analysis draft only and
  deliberately has no file in this folder pending an owner disclosure-channel decision.

88, 89, and 90 (3 packages from the 2026-11-30 Eva backward-transfer audit): `89`
(`Ival.backward_mult_int_left` `Z.one` -> `Z.minus_one` soundness bug) was opened as self-contained
MR !60 on 2026-12-04. `88` (Eva `backward_shiftlt` enhancement) and `90` (Eva overflow-guarded
`backward_mult` enhancement, citing `#ISSUE-89`) remain **not filed** (MR texts hold `#<issue>` and
leave the CONTRIBUTING/CLA checkboxes unticked).

91 to 99 (9 packages from Soundness CI Prototypes 1 & 2, drafted and validated on 2026-12-03
against `master` `382121def1` and `34.0~beta`) were all opened as self-contained MRs on 2026-12-04
(`Related to #2832.`, no duplicate issues: `91` -> !61, `92` -> !62, `98` -> !63, `99` -> !64,
`95` -> !65, `93` -> !66, `94` -> !67, `96` -> !68, `97` -> !69).

100 (WP feature request: opt-in `-wp-prover-schedule` staged multi-prover scheduling, drafted and
validated on 2026-12-03 against `master` `382121def1` and `34.0~beta`) remains **not filed**
(feature request; MR text holds `#<issue>` and leaves the CONTRIBUTING/CLA checkboxes unticked).

101 and 102 (2 packages from Prototype 2 strict `share/libc` audit run `47008264859`) were
combined into one self-contained MR (`101-libc-stdio-format-length-reads-mr.md`, opened as !70 on
2026-12-04 alongside the 22 other Kernel/Eva, WP, and Libc soundness MRs !60 to !82, all
referencing `Related to #2832.` without opening duplicate issues, per André Maroneze's guidance on
`#2832`: `89` -> !60, `91` -> !61, `92` -> !62, `98` -> !63, `99` -> !64, `95` -> !65, `93` -> !66,
`94` -> !67, `96` -> !68, `97` -> !69, `101`+`102` -> !70, `56` -> !71, `57` -> !72, `64` -> !73,
`65` -> !74, `66` -> !75, `67` -> !76, `68` -> !77, `44` -> !78, `72` -> !79, `73` -> !80,
`74` -> !81, `75` -> !82). All individual `*-issue.md` files stay intact and pass
`file_upstream.py check`.

103, 104, and 105 (3 packages from Soundness CI Prototype 3 cross-oracle differential fuzzing,
drafted and validated on 2026-12-04): `103` (E-ACSL `_Float32`/`_Float64` assertion registration
crash) and `104` (runtime non-finite float/double `__gmpq_set_d` `SIGFPE`) were opened as
self-contained MRs !109 and !110 on 2026-12-05 (`Related to #2832.`, checkboxes unticked). `105`
(issue-only for guarded `\old`/`\at` eager pre-state evaluation `old-guard`) remains **not filed**.

106, 107, 108, and 109 (4 Kernel / Eva `Offsetmap` and `V_Or_Uninitialized` packages drafted and
validated on 2026-12-05 against `master` `438c6df4` and `34.0~beta`) were opened as self-contained
MRs on 2026-12-05 (`Related to #2832.`, CONTRIBUTING/CLA checkboxes unticked, no duplicate issues):
`106` (`Offsetmap.paste_slice` `Error_Bottom` crash on `Ival.bottom` and `Base.Invalid` with
`size = 0`) -> !111, `107` (`Offsetmap.update_under` over-approximating `Tr_offset.Overlap`) ->
!112, `108` (`V_Or_Uninitialized.widen` dropping `t1`'s uninitialized/escaping flags) -> !113, and
`109` (unsound weak isotropic update in `Offsetmap.update_itv_with_rem`, reproducible in pure C via
`frama-c -eva` with 0 alarms) -> !114. All four `*-issue.md` texts stay intact and pass
`file_upstream.py check`.

110 and 111 (2 Kernel `Int_val` / `Ival` issue packages drafted and validated on 2026-12-05 against
`master` `438c6df4` and `34.0~beta`, **not filed**): `110` (`Int_val.forward_eq_int` `intersects i2 i2`
typo at `int_val.ml:549`) and `111` (`Ival.narrow` using `Fval.zeros` instead of `Fval.plus_zero` at
`ival.ml:354`, violating `narrow a b <= a`).

112, 113, and 114 (3 Eva Octagons issue + MR packages drafted and validated on 2026-12-05 against
`master` `438c6df4` and `34.0~beta`, **not filed**): `112` (`Octagons.Domain.assign_variable`
unsound self-indirect `sub_delta` at `octagons.ml:1745-1755`), `113` (`Octagons.Rewriting` unsound
pointer element scaling in `PlusPI`/`MinusPI` `right_linearized` and `MinusPP` `make_octagons` at
`octagons.ml:375-382, 446-449`), and `114` (`Octagons.Rewriting.evaluate_through_octagons` omitting
`Ne` comparisons at `octagons.ml:520-530`).

115 to 122 and 124 to 126 (11 Kernel issue + MR packages drafted and validated on 2026-12-05 against
`master` `438c6df4` and `34.0~beta`, **not filed**; number 123 is unused): `115` (statuses that
survive a change of `-main` after a tuning parameter is set back, `property_status.ml:65`,
reproduced from C), `116` (`Locations.overlaps ~partial:true` on different sizes), `117`
(`Lmap_bitwise.is_included` empty-map shortcut), `118` (`Lmap.add_binding ~exact:true` on an
imprecise location), `119` (the same in `Lmap_bitwise.add_binding_loc`), `120`
(`Lmap.merge ~into:Top`), `121` (`Lmap.paste_offsetmap` of 0 bits to a garbled mix), `122`
(assertion failure in `Ival.inject_interval` through `Base.valid_offset ~bitfield:false`, with the
verbatim backtraces), `124` (`Memory_zone.of_bases` extra bit), `125` (`Lmap_bitwise` bottom map
and top zone) and `126` (`Lmap.paste_offsetmap` to an entirely invalid destination). `116` to `126`
are defects of the kernel API that no C program was found to reach with the plug-ins of the tree;
each issue text says so in its "Reach" paragraph.

127 and 128 (2 Eva Gauges issue + MR packages drafted and validated on 2026-12-06 against
`master` `438c6df4` and `34.0~beta`, **not filed**): `127` (`Gauges_domain.G.translate_exp`
`fits_in_type` keeping non-null pointer gauges across narrowing integer casts at
`gauges_domain.ml:1031-1051`, proving a false check Valid and marking a reachable `else` branch
dead with 0 alarms on clean ISO C99) and `128` (`fits_in_type` skipping the `Base.null` range
check for `TSPtr` under `-warn-unsigned-overflow` at `gauges_domain.ml:1035-1039`, marking
post-loop code `NON TERMINATING FUNCTION` with 0 alarms under Eva's wrapping absolute-address
semantics).

129 to 137 (9 Eva Equality and Multidim issue + MR packages drafted and validated on 2026-12-06
against `master` `438c6df4` and `34.0~beta`, consolidating 14 live defects, **not filed**):
`129` (`Hcexprs.syntactic_lvalues` skipping `Mem`/`Index` reads inside `AddrOf`/`StartOf`),
`130` (`Equality_domain.Make.kill` subtracting deleted locals from `modified_zone` on recursive
calls), `131` (`Eva__Equality.Set.union` partition corruption and `Set.choose` empty class /
`Not_found` crash, OCaml API level), `132` (`Multidim` unsigned wraparound in `Bound.of_exp` and
`update_var_references`), `133` (`Bound.linearity` accepting `AddrOf`/`StartOf`, causing silent
unsoundness and oracle exit-4 crash with verbatim backtrace), `134` (`cell_memory.ml` stale
referers across struct copy, `eva_domain_scope`, and memexec replay), `135` (`Typed_memory.raw`
dropping union padding), `136` (`Abstract_offset.add_index` missing inner-array range check), and
`137` (`array_partition` with equal bounds triggering `Assert_failure` at `segmentation.ml:517`,
with verbatim backtrace).

138 to 153 (16 Eva packages drafted and validated on 2026-12-06 against `master` `438c6df4` and
`34.0~beta`, consolidating 18 defects from `Cvalue_core`, `MemExec_core`, `SubdividedEval_core`,
`BitwiseOffsm_core`, and `Taint_core`, **not filed**): `138` (`Cvalue_forward.assume_pointer`
collapsing non-zero floats at `Base.null`, OCaml API level), `139` (`Octagons.Domain.finalize_call`
ignoring `Recursion.revert` on `post.modified`), `140` (`Subdivided_evaluation.make_info_list`
subdividing volatile lvalues), `141` (`Offsm_value.merge_list` negative remainders, OCaml API level),
`142` (`Offsm_value.read_bit` and `sign_bit`/`signed_default` stripping `V_Or_Uninitialized` flags,
OCaml API level), `143` (`Offsm_value` reduced product omitting `strengthen_v` on shifts/casts),
`144` (`Offsm_value.bnot` crashing on float slices, OCaml API level with verbatim backtrace),
`145` (`Offsm_value.merge_list` crashing on mismatched widths, OCaml API level with verbatim
backtrace), `146` (`Offsm_domain.D.store` crashing on `` `Top `` location size, OCaml API level
with verbatim backtrace), `147` (`LatticeSingleTaint.is_included` ignoring `assume_stmts` and
`tainted_call`), `148` (`TransferSingleTaint.start_call` ignoring tainted indirect function pointers),
`149` (`Domain.logic_assign_per_taint` / `logic_assign` control-scope, LHS dependency, and indirect
`\from` soundness), `150` (`TransferSingleTaint.arg_to_zone` under `-eva-taint-auto` tainting only
1 byte for `char *`/`void *` buffers), `151` (`Taint_domain` recursive call scoping and
substitution), `152` (`Mem_exec` cache filtering dropping ACSL `/*@ taint g; */` outside C `Inout`
outputs), and `153` (`-eva-slevel >= 2` splitting one-sided tainted branches across post-dominators;
issue-only with 3 design options for Eva maintainers, no MR file).

154 to 164 (11 Eva Builtins & Symbolic Locations issue + MR packages drafted and validated on
2026-12-06 against `master` `438c6df4` and `34.0~beta`, consolidating 13 defects from
`BuiltinsMem_core` and `SymbolicLocs_core`, **not filed**): `154` (`frama_c_memset_imprecise` missing
`Model.is_reachable` guard on out-of-bounds tail writes), `155` (`Frama_C_is_base_aligned`
`Division_by_zero` crash on non-positive alignment, with verbatim backtraces), `156`
(`Builtins_string.read_exact_char` truncating `offset <= max(from)` instead of rounding up),
`157` (`Builtins_string.return_pointer` overwriting `Base.null` via `V.add` instead of `V.join`),
`158` (`Builtins_string.return_top` re-raising `Error_Top` on `Cvalue.V.top`, OCaml API level with
verbatim backtraces), `159` (`frama_c_vla_free` using `~strong:true` on weak VLA bases under
`-eva-alloc-builtin imprecise`), `160` (`realloc_imprecise_weakest` dropping copied contents), `161`
(`zero_to_max_bytes` using `SIZE_MAX + 1` instead of `SIZE_MAX`, causing `Cil.Not_representable`
crash on `x86_64` with verbatim backtraces and missed overflow on `x86_32`/imprecise), `162`
(`Symbolic_locs` `Mem_exec` stale re-injection and `K2V.merge` `Assert_failure` crash with verbatim
backtraces), `163` (`Symbolic_locs` keeping keys pointing into freed bases and masking `!\dangling`
alarms), and `164` (`Symbolic_locs` `start_recursive_call` syntactic-only removal and
`finalize_call` ignoring `recursion`).

165 to 182 (18 Eva issue-only packages drafted and validated on 2026-12-07 against `master`
`438c6df4` and `34.0~beta`, consolidating 56 defects from `InitScoping_core`, `Partitioning_core`,
`Traces_core`, `LogicEval_core`, `Mthread_core`, `DomainProduct_core`, `BuiltinsFloat_core`,
`EvalTransfer_core`, and `InoutSign_core`, **not filed**): `165` (`initialization.ml` union
volatile init, `-lib-entry` const union overwrite, and `fc_mutable` `StrInit` fatal crash),
`166` (`Cvalue_init.initialize_var_using_type` hardcoding `Fval.top_finite`), `167` (`clobbered_set`
recursion copy-base renaming and `frama_c_memset` `c_clobbered = bottom`), `168` (`Trace_partitioning`
stale `store_index` under `-eva-hierarchical-convergence`, `Skip` annotation rationing hang, and
`find_next_branches` cycle hang), `169` (`Widen_hints_ext` `Logic_to_c.No_conversion` crash),
`170` (`Traces_domain` `Base`/`Top`/`UnrollLoop`/`OpenLoop` lattice & `not_same_origin` crash +
backward `epsilon_path`), `171` (`Traces_domain` unify-loop recursion divergence, `start_call`
formal shadowing, `copy_edges` `Not_found` crash, `Top`/`Base` loop-op crashes, and `post_analysis`
abort), `172` (`eval_terms.ml` `~` unsigned `etype`, `(_Bool)` no-op, `\block_length` crash,
float-to-int range drop, and real-narrowing `Ival` crash), `173` (`eval_terms.ml` negated `\exists`,
`!\aligned`, `\subset`, `!\initialized` aggregate, `\valid` const empty, `\valid{L}` label, and
set comprehension `\separated`), `174` (`transfer_logic.ml` unknown `assumes` emitting raw
`Invalid`), `175` (`Mthread` imprecise register strong updates, error unlock stale `Locked`,
`update_cfg_contexts` `state_after`, and dropped imprecise `thread_create`/`thread_start`), `176`
(`Mthread` self-replicated threads, `Interference.is_included` footprint, `-mt-write-races=false`,
escaped stack-local pointers, and non-Cvalue unlock injection), `177` (`Restrict` taint `logic_assign`
havoc and `cvalue` accepted in `-eva-domains-function`), `178` (`Float_interval.pow` NaN special
values, `Frama_C_builtin_split` `Z.Overflow`, and `Frama_C_watch_*` fatal crash), `179` (`Numerors`
`IEEE754.ml` subnormal error threshold and real-vs-float `is_linear_exact`), `180` (bitfield
truncation equality, `written_formals` `asm` outputs, and float-to-`__int128` `Z.Overflow`),
`181` (`Inout_domain` call-argument/fnptr reads, recursion `\copy` sure outputs, and entry
initializers), and `182` (`Hcexprs` signed-zero hash-consing via OCaml float `=`).

183 to 184 (2 Kernel/Eva issue-only packages drafted and validated on 2026-12-07 against `master`
`438c6df4` and `34.0~beta`, from live drop-in integration GH `#180` and `#181`, **not filed**):
`183` (`Translate_lightweight.annotateFunFromDeclspec.annotate_var` `Assertion failed` crash on
`__attribute__((private))` / `((public))` formal parameters, with verbatim backtrace) and `184`
(`Equality_domain.finalize_call` ignoring recursion substitution, distinct from `130`).

185 to 200 (16 Tier 1 RTE, Kernel/CIL, WP/Qed, and Eva packages drafted and validated on
2026-12-08 offline against `master` `438c6df4c2`, consolidating 65 unique defects from `Rte_core`,
`Cil_core`, `WpQed_core`, `EvaInfra_core`, `LogicEvalExt_core`, and `Equality_core` GH `#198`;
`185`–`199` were opened as self-contained single-commit MRs `!115`–`!129` linked to `#2836` with no
duplicate issues and checkboxes unticked, while `200` remains issue-only and **not filed**): `185` (RTE `float_to_int` missing on typedefs/enums and `Alarms` real-arithmetic
float sum), `186` (RTE GNU zero-length array upper bound, `INT_MAX << 0` false guaranteed RTE, and
`Z.Overflow` crash on constant shift counts >= 2^62), `187` (`Cil.constFold` UB wrapping, absorbing
rules dropping UB operands, `int64->float` double rounding, and `-keep-logical-operators` folding),
`188` (`Substitute_const_globals` non-constant/OOB array replacement by 0 and `const volatile`
folding), `189` (`packed` struct bit-field byte alignment and designated brace initializer stale
value), `190` (valid ISO C99 rejected: multi-designator union init, `sizeof(int[f()])`, and `!` as
LHS of `&&`/`||` in integer constant expressions), `191` (`Qed.Term` `Aset`/`Acst` equality,
`consequence_aux` `Or`/`Imply`, and `lc_alpha`/`rebuild` `Acst` traversal), `192` (`Cmath.builtin_pow`
and `Cint` shift/bit-test simplifiers plus `smp_shift` `Z.Overflow` crash), `193` (WP `Cfloat` `-0.0`
collapse, `Cfloat.round`, `cfloat.mlw` `NaN`/overflow-gap/`RTZ`/`RTN`/`RTP` soundness, and
`CodeSemantics` bool-float Why3 type mismatch), `194` (WP `getmatrix` 2D index reversal, `MemLoader`
OOB rewrite, `MemTyped` `Chunk.rank`/`s_valid`/`Layout.fits`/`Typed+cast`, and `MemAddr`
`range`/`phi_int_of_addr`), `195` (WP `MemVar` 2D `range_check`, `loc_compare`, `Typed+ref`
`always_initialized`, and `valid_base` `const` locals), `196` (`Eva_ast_builder`, `Eva_ast_utils`,
and `Eval_typ` float NaN inversion, `need_cast`, `FRAMA_C_BITFIELD_SIZE(0)`, `const_fold`, and
`Build` crashes), `197` (`Widen.dynamic_bases_of_lval`, `SplitTermAnnotation`, `Cvalue_queries`,
`Eva_results`/`Results`, and `Red_statuses`), `198` (`Builtins.process_result` `clobbered_set`,
`inconsistent_builtin_typ`/`compute_arguments` crashes, and `Frama_C_assert` on structs), `199`
(`Logic_inout.check_from`, `-eva-use-spec`, per-behavior `refine_active`, `for`-behavior
`interp_annot`, `\freeable` after `free`, `\max`/`\min` `Ival.project_float` crash, and
`Eval_op.find_offsm_under`), and `200` (`Equality_domain.coop_eval` returning `Alarmset.none` and
suppressing `!\dangling` UB alarms after `free()`/`leave_scope`).

Every other text of this folder is filed (01 to 27 on 2026-11-15, 28 to 42 on 2026-11-18), and
their placeholders now hold the real numbers. For a new package, write `#<issue>` for its own issue and
`#ISSUE-NN` for another package's, file the issues in an order that lets each text cite the ones it
needs, and replace the placeholders before sending: 30 to 33 cite each other, and 38 cites 37.
