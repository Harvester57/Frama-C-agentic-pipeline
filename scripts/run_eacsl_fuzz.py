#!/usr/bin/env python3
"""
Drives Frama-C RTE + E-ACSL source-to-source instrumentation and Clang LibFuzzer execution.

Modes:
1. `campaign`: zero-ACSL dynamic bug hunting on a module slice (`--rte=all` + `-fsanitize=fuzzer`).
   Outcomes: crash_found | timeout_found | oom_found | clean | fuzzer_error | compile_error.
   Each crash artifact is replayed once to check reproducibility and to extract the
   E-ACSL failing predicate, which yields a stable fingerprint (scripts/fingerprint.py).
   Without `--dict` (and unless `--no-auto-dict`), the target sources' literals plus fixed numeric
   boundary tokens (scripts/fuzz_dictionary.py) become workspace/dicts/<module>.dict, passed as
   `-dict=`; the report's `dictionary` records `{path, auto, entries}` or why there is none.
   A campaign keeps going after a crash (unless `--stop-on-first-crash`): a `dispatch` harness
   reruns for the time left with the crashed cases skipped (-DFRAMAC_FUZZ_SKIP_CASES=<mask> for
   cases 0..63, -DFRAMAC_FUZZ_SKIP_CASES_<k> for 64k..64k+63), any other harness runs in libFuzzer
   fork mode with `-ignore_crashes=1`. When a round's new crashes cannot be skipped (a harness
   generated before every case was skippable, or a failed rebuild), the round records why and the
   time left goes to fork mode. `keep_going` in the report records the rounds, and duplicates of
   one fingerprint are listed at most 3 times. A binary that defines the libc functions libFuzzer
   starts its worker processes with (system, exec*, posix_spawn*, ...: an LD_PRELOAD interposer
   such as sudo_noexec.c), or whose multi-process campaign ends before any input ran, is fuzzed in
   one process (`single_process_reason`).
2. `guardrail`: the dynamic anti-hallucination oracle used inside `/framac-wp`.
   Replays the module corpus (plus a short mutation burst) against a binary compiled with
   the proposed ACSL contract. Outcomes:
     - passed_dynamic_oracle
     - rejected_overconstrained : an agent-written annotation (requires/ensures/invariant/assert)
                                  failed on a real input
     - code_fault               : an RTE assertion failed; this is a code defect candidate,
                                  not evidence against the contract
     - guardrail_error / compile_error
   Every report has `crash_input`: the run-relative path of the input libFuzzer wrote under the
   scratch -artifact_prefix on a failing replay, or null.
   Past `--max-corpus-inputs`, every promoted seed-* / crash-* file is replayed and the rest is
   a deterministic sample; `corpus_total`, `corpus_replayed`, `corpus_sampled` and
   `corpus_empty` say what was replayed. A pass on an empty corpus is not a pass on real inputs.
   A replayed input that crashes outside the checked functions (a seed that reproduces a known bug
   elsewhere in the module), with no E-ACSL report or with an E-ACSL failure in a function that is
   not checked and was not reached through one, is dropped and the rest replayed again, for at most
   GUARDRAIL_MAX_EXCLUDED_INPUTS root causes: an E-ACSL failure with a fingerprint counts once per
   `<kind>::<predicate hash>` (exclusion_root_cause), however many inputs and functions reach it (QCBOR
   run-2: nine inputs, one known defect), and any other dropped input counts on its own. Each input is still
   checked on its own stack and scope before it is dropped. `excluded_inputs` lists each dropped input with
   its crash (and the E-ACSL `failure` and `fingerprint`), and `excluded_root_causes` groups them
   (`root_cause`, `inputs`, `crash`). A pass after every corpus input was dropped (`corpus_replayed` 0) replayed
   no real input, and `reach.unreached` lists checked functions that no replayed input reached.
   no real input, and its diagnostic hint says so. Such a failure is never a `code_fault` or `rejected_overconstrained`
   of the contract under check. When the input is a mutation of the burst, not a corpus file, the
   corpus is replayed again without mutations and `mutations_skipped` holds the crash (and, for an
   E-ACSL failure, its `failure` and `fingerprint`), whether or not E-ACSL reported it. When the
   input still cannot be dropped, or past the limit, the status is `guardrail_error`; for an E-ACSL
   failure `outside_checked_functions` holds it, a sanitizer crash keeps the classifier's reason.
   A replayed input that hangs (libFuzzer's per-input `-timeout`) says nothing about the contract either: it is
   dropped the same way, its entry has `kind: timeout`, and a hanging mutation skips the burst. `timeout_s` bounds
   all the replays together. When the hang cannot be dropped, every input hung, the limit or the wall budget is
   reached, the status is `guardrail_error` and `replay_hang` holds the hang: never a pass, a `code_fault` or a
   rejected contract. `corpus_replayed` counts the inputs left, and a pass that dropped a hang is not cached.
   E-ACSL does not fail on a clause it cannot translate: it warns `Ignoring annotation` and checks nothing for
   it. The status keeps its meaning (what the executed checks did); `unchecked_clauses` names the clauses of the
   checked functions that were not executed, `dynamic_oracle_incomplete` is true when there is one, and
   `ignored_annotations` is the build's whole list (dynamic_oracle_fields).
3. `selftest`: builds the bundled canary through the production path (never cached).
4. `build`: compiles a module's fuzz binary only (no target code runs). Used by Make.
5. `replay`: replays given inputs once each on a given or built binary. The report's
   `artifacts[{artifact, kind, sha256, size_bytes, reproducible, failure, fingerprint}]`
   is the campaign's shape, which `ledger.py ingest-verifier --replay-report` accepts.
6. `replay-candidates`: replays the reproducers of every unverified candidate on its module's
   binary (built with Make's spec, `pipeline_make.module_build_spec`, so it is the cache entry
   of `make build`) and writes one report per candidate plus index.json.
7. `coverage`: measures which target functions and code regions a module's corpus executes, by
   replaying it on a plain Clang source-coverage build (no E-ACSL, no sanitizers). Outcomes:
   ok | partial | no_inputs | compile_error | coverage_error. Reach only: never proof or a verdict.
   The replay goes on past failing inputs until `--max-time`; inputs whose sha256 matches a file
   under `--known-crashes-dir` (default workspace/crashes/<module>) replay last (`known_crash`).
8. `minimize`: minimizes crash input(s) with cvise/creduce on a given or built binary.
9. `minimize-candidates`: minimizes the reproducers of every unverified candidate.
10. `minimize-interest`: the cvise interest test, called by the generated interest.sh.

All fuzzer, replay and guardrail executions run through scripts/sandbox_exec.py. The shared
corpus is never written by the guardrail: new units go to a scratch corpus directory.

Sizing and determinism (scripts/resources.py): campaigns scale the number of LibFuzzer workers
with the job budget (`--workers auto`) and turn a CPU-second budget into wall time
(`--fuzz-budget`), while `-rss_limit_mb` stays fixed at 2048. Guardrail and replay runs use a fixed
per-input `-timeout`, the same `-rss_limit_mb` and a deterministic `-seed` derived from the sha256
of the binary path and module, so rerunning them on the same build mutates and replays
identically. Builds outside agents/*/scratch are cached per run (scripts/cache.py,
namespace `eacsl-build`): an unchanged slice restores its binary instead of recompiling.
"""

import argparse
import json
import os  # noqa: F401
import shutil  # noqa: F401
import subprocess  # noqa: F401
import sys
import time  # noqa: F401
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import cache  # noqa: E402, F401
import crash_replay  # noqa: E402, F401
import fuzz_build  # noqa: E402, F401
import fuzz_coverage  # noqa: E402, F401
import prover_candidates  # noqa: E402, F401
import resources  # noqa: E402, F401
import sandbox_exec  # noqa: E402, F401
from crash_replay import (  # noqa: E402, F401
    _candidate_engine,
    _candidate_slug,
    _reproducer_paths,
    _sidecar_build_spec,
    _slim_compile,
    _unit_harness_module,
    acsl_include_dir,
    find_creduce,
    minimize_candidates,
    minimize_input,
    minimize_interest,
    prepare_replay_binary,
    replay_artifact,
    replay_build_spec,
    replay_candidates,
    replay_inputs,
    replay_report,
)
from eacsl_fuzz_campaign import (  # noqa: E402, F401
    _is_harness_self_fault,
    _run_fuzz_campaign_once,
    _single_process_result,
    classify_campaign,
    merge_engine_campaigns,
    run_campaign_rounds,
    run_floor_pass,
    run_fuzz_campaign,
)
from eacsl_fuzz_guardrail import (  # noqa: E402, F401
    _COVERAGE_LINE_RE,
    _CRASH_KIND_ORDER,
    _FINGERPRINT_ROOT_CAUSE_RE,
    _GMP_ONLY_FLAG_RE,
    _REPLAY_CRASH_RE,
    _SANITIZER_SUMMARY_RE,
    _SECURITY_PROPS_NO_INSTANCE,
    _STACK_FRAME_FN_RE,
    _UNCHECKED_HINT_STATUSES,
    CANARY_BENIGN_INPUT,
    CANARY_INPUT,
    CANARY_UNINIT_FUNCTION,
    CANARY_UNINIT_INPUT,
    GUARDRAIL_MAX_EXCLUDED_INPUTS,
    GUARDRAIL_VERDICT_FIELDS,
    MAX_HINTED_UNCHECKED_CLAUSES,
    TARGETED_CORPUS_PREFIXES,
    _add_excluded,
    _checked_names,
    _clip,
    _crash_headline_outside,
    _hang_entry,
    _list_corpus_names,
    _prefix_artifacts,
    _replayed_input_of,
    _replayed_inputs_of,
    _run_relative,
    _security_props_kwarg,
    _stage_replay_corpus,
    build_security_props,
    classify_guardrail,
    corpus_manifest,
    corpus_selection_fields,
    crash_outside_checked_functions,
    derive_eacsl_diagnostic_hints,
    dynamic_oracle_fields,
    exclusion_root_cause,
    failure_outside_checked_functions,
    guardrail_crash_input,
    harness_induced_failures,
    note_security_props,
    parse_guardrail_reach,
    replay_hang,
    resolve_canary_source,
    run_guardrail_check,
    run_selftest,
    security_props_warnings,
    select_replay_inputs,
    unchecked_clause_hints,
)
from eacsl_fuzz_judge import (  # noqa: E402, F401
    _SLOW_MOUNT_FSTYPES,
    JUDGE_BATCH_SIZE,
    JUDGE_CORPUS_CAP_BY_PROFILE,
    JUDGE_DEFAULT_MAX_TIME_S,
    JUDGE_FRONTIER_CAP_BY_PROFILE,
    JUDGE_MERGE_BUDGET_FRACTION,
    JUDGE_MERGE_FILES_PER_S,
    JUDGE_MERGE_MAX_TIMEOUT_S,
    JUDGE_MERGE_STAGE_MAX_BYTES,
    JUDGE_MERGE_STAGE_MIN_FREE_BYTES,
    JUDGE_MERGE_STAGE_WORKERS,
    JUDGE_MERGE_STDERR_TAIL_BYTES,
    JUDGE_MERGE_TIMEOUT_S,
    JUDGE_SCHEMA_VERSION,
    JUDGE_TARGET_REPLAY_S_BY_PROFILE,
    JUDGE_TIER2_HARD_CAP,
    FrontierMergeResult,
    _build_judge_report,
    _classify_judge_status,
    _count_grown_corpus_files,
    _deterministic_setup_blinding,
    _filesystem_type_for_path,
    _format_not_judged_by_case,
    _handle_judge_failure,
    _interleave_by_case,
    _is_slow_mount,
    _judge_error_report,
    _judge_input_running_at_exit,
    _JudgeLoopState,
    _load_dispatch_case_setup_info,
    _maybe_expand_judge_tier2,
    _record_judge_passes,
    _resolve_judge_frontier,
    _stage_corpus_for_merge,
    _unescape_mount_path,
    compute_judge_merge_timeout,
    compute_tier2_expansion,
    discover_judge_frontier,
    discover_judge_frontier_detailed,
    link_cross_engine_findings,
    run_judge,
    select_judge_inputs,
)
from eacsl_fuzz_modes import (  # noqa: E402, F401
    _SUMMARY_OMITTED,
    _build_options,
    _judge_skipped_cases,
    _run_build_mode,
    _run_campaign_mode,
    _run_eacsl_fuzz_mode,
    _run_explore_campaign_mode,
    _run_judge_mode,
    _sources_for_mode,
    _summary,
)
from eacsl_fuzz_telemetry import (  # noqa: E402, F401
    _DISPATCH_SWITCH_RE,
    _FATAL_ARTIFACT_KINDS,
    _INTERCEPTOR_PREFIXES,
    _LF_DONE_RUNS_RE,
    _LF_FORK_STATUS_RE,
    _LF_JOB_EXITED_RE,
    _LF_STAT_EXEC_S_RE,
    _LF_STAT_PEAK_RSS_RE,
    _LF_STAT_UNITS_RE,
    _LF_WORKER_STATUS_RE,
    _LIBFUZZER_PROGRESS_RE,
    _LIBFUZZER_RUNS_RE,
    _NM_GLOBAL_FUNCTION_TYPES,
    _NM_LINE_RE,
    _ORIG_RUN_SANDBOXED,
    _TEST_UNIT_WRITTEN_RE,
    BLINDING_CASE_THRESHOLD,
    BLINDING_FORK_JOBS_THRESHOLD,
    BLINDING_REMEDIES,
    CAMPAIGN_GATE_NEED,
    CRASH_POLL_INTERVAL_S,
    CROSS_ENGINE_ADJACENT_LINES,
    DEFAULT_MAX_TIME_S,
    DISPATCH_ONLY_CASE_ENV,
    FLOOR_PASS_BY_PROFILE,
    FLOOR_PASS_MAX_RESTARTS,
    FORK_BLIND_PROBE_S,
    FUZZ_MIN_MEMORY_MB,
    GUARDRAIL_PER_INPUT_TIMEOUT_S,
    HARNESS_IDENTITY_FIELDS,
    MAX_ARTIFACTS_PER_FINGERPRINT,
    MAX_REPLAYED_CRASHES,
    MAX_TELEMETRY_SERIES_POINTS,
    MIN_FUZZ_WALL_S,
    MIN_ROUND_CPU_S,
    NM_TIMEOUT_S,
    PLATEAU_CONFIG_BY_PROFILE,
    PLATEAU_MAX_FT_REL_GROWTH,
    PLATEAU_POLL_INTERVAL_S,
    PLATEAU_SIGTERM_GRACE_S,
    PROCESS_LAUNCH_FUNCTIONS,
    CaseBlindingTracker,
    ExecutionPlateauDetector,
    _collapse_duplicate_artifacts,
    _dispatch_sidecar_path,
    _downsample_series,
    _encode_dispatch_selector,
    _failure_fingerprint,
    _file_dispatch_case,
    _JobExitStream,
    _live_pgid_pids,
    _load_json_dict_optional,
    _poll_worker_logs,
    _run_sandboxed_with_plateau_monitor,
    _signal_process_group,
    _stop_process_group_gracefully,
    _worker_crash_triggers_stop,
    artifact_dispatch_case,
    campaign_gate_reasons,
    campaign_harness_identity,
    campaign_wall_time,
    defined_process_launchers,
    detect_fork_blinding,
    dispatch_case_count,
    dispatch_selector,
    dispatch_skip_cppflags,
    dispatch_skippable_cases,
    eacsl_fuzz_budget_cpu_s,
    effective_worker_fuzz_s,
    explore_budget_cpu_s,
    format_skip_cases_env,
    fuzz_required_memory_mb,
    harness_supports_only_case,
    harness_supports_runtime_skip_cases,
    libfuzzer_executed_inputs,
    load_smoke_skipped_cases,
    merge_telemetry,
    parse_defined_process_launchers,
    parse_libfuzzer_telemetry,
    plateau_config_for_profile,
    resolve_workers,
    stamp_harness_identity,
)
from eacsl_toolchain import (  # noqa: E402, F401
    is_eacsl_instrumented,
)
from failure_identity import (  # noqa: E402, F401
    _ASAN_ERR_RE,
    _ASAN_OP_RE,
    _EACSL_GEN_PREFIX,
    _ERR_RE,
    _FN_RE,
    _LIBC_FN,
    _LIBC_QUOTED_RE,
    _LIBC_TEMPLATES,
    _OLD_RE,
    _PRED_HEAD_RE,
    _PROCESS_FRAME_FNS,
    _RUNTIME_FILE_MARKERS,
    _RUNTIME_FN_PREFIXES,
    _SEGMENT_RE,
    _SIGNEDNESS_PAIRS,
    _STACK_FRAME_RE,
    _UBSAN_RE,
    _UBSAN_VALUE_RE,
    STACK_FRAMES_MAX,
    _caller_of_eacsl_runtime,
    _failing_predicate,
    _is_acsl_annotation_line,
    _map_sanitizer_alarm_kind,
    _parse_libc_failure,
    _parse_segment_failure,
    _resolve_function_at_line,
    _resolve_source_candidates,
    failure_fingerprint,
    is_harness_fuzz_function,
    is_pure_harness_crash,
    is_runtime_function,
    is_startup_failure,
    needs_attribution,
    parse_eacsl_failure,
    parse_eacsl_resource_abort,
    parse_link_stub_abort,
    parse_runtime_failure,
    parse_sanitizer_failure,
    stable_ubsan_message,
    stack_frames,
)
from fingerprint import (  # noqa: E402, F401
    make_fingerprint,
    normalize_file,
)
from framac_common import (  # noqa: E402, F401
    ArtifactError,
    atomic_write_json,
    normalize_flag_args,
    utc_now,
)
from fuzz_build import (  # noqa: E402, F401
    _ENVIRON_KEEP_SOURCE,
    _GETENV_CALL_RE,
    _GLOBAL_ARRAY_RE,
    _GLOBAL_POINTER_SLOT_RE,
    _GLOBAL_TAG_RE,
    _GLOBAL_TYPE_CHARS_RE,
    _PATCHED_STDIO_ERROR_RE,
    _UNDEFINED_REF_RE,
    LINK_GLOBALS_ASSUMPTION,
    LINK_GLOBALS_FILE,
    PrebuiltBinaryError,
    _build_environ_keep_object,
    _check_options,
    _compile_clang_binary,
    _compile_eacsl_binary_uncached,
    _dag_symbol_files,
    _dag_tree_path,
    _declaring_header,
    _decode,
    _discover_slice_functions,
    _eacsl_cache_material,
    _format_runtime_share,
    _link_unit_context,
    _model_global_variables,
    _normalize_dag_source,
    _note_cache_restore,
    _place_global,
    _resolve_eacsl_gcc,
    _run_tool,
    _runtime_patches,
    _sanitizer_attribution_builder,
    build_module_binary,
    compile_coverage_binary,
    compile_eacsl_binary,
    compile_sanitizer_binary,
    framac_version,
    global_definition_text,
    link_globals_source,
    parse_undefined_references,
    repair_sources_for_link,
    resolve_prebuilt_binary,
    selftest_blocks_eacsl,
)
from fuzz_common import (  # noqa: E402, F401
    ARTIFACT_KINDS,
    BUILD_TIMEOUT_S,
    DEFAULT_PER_INPUT_TIMEOUT_S,
    DEFAULT_SELFTEST_JSON,
    DUAL_ENGINE,
    SANITIZER_RUNTIME_ENV,
    _artifact_kind,
    _collect_inputs,
    _in_agent_scratch,
    derive_seed,
    replay_artifact_dir,
    sha256_file,
)
from fuzz_coverage import (  # noqa: E402, F401
    _INCLUDE_RE,
    _RUNNING_RE,
    COVERAGE_BATCH_SIZE,
    COVERAGE_EXTERNAL_PREFIXES,
    COVERAGE_LISTED_FAILED_INPUTS,
    COVERAGE_MAX_TIME_S,
    COVERAGE_MAX_UNCOVERED_RANGES,
    COVERAGE_SNAPSHOT_ROOT,
    COVERAGE_TOOL_TIMEOUT_S,
    COVERAGE_TRUNCATED_MAPPING,
    LLVM_COV_CODE_REGION,
    _coverage_file_role,
    _export_coverage,
    _includes_inside_braces,
    _input_running_at_exit,
    _known_crash_digests,
    _merge_line_ranges,
    _written_profiles,
    coverage_report,
    in_function_includes,
    replay_for_coverage,
    summarize_coverage_export,
)
from fuzz_dictionary import (  # noqa: E402, F401
    _DICT_LINE_RE,
    AUTO_DICT_DIR,
    _dict_stem,
    _dictionary_entry_lines,
    auto_dictionary_path,
    build_auto_dictionary,
    dictionary_target_sources,
    extra_dictionary_path,
    merge_extra_dictionary,
    resolve_campaign_dictionary,
    sanitize_dictionary_content,
    sanitize_dictionary_line,
    sanitize_dictionary_token,
    sanitize_fuzzer_dictionary,
)
from generate_harness import (  # noqa: E402, F401
    DISPATCH_RUNTIME_SKIP_MARKER,
    DISPATCH_RUNTIME_SKIP_MAX_CASES,
    DISPATCH_SELECTOR_MODULO,
    DISPATCH_SKIP_ALL_MARKER,
    DISPATCH_SKIP_FN,
    DISPATCH_SKIP_MACRO,
    DISPATCH_SWITCH_RE,
    dispatch_case_of_bytes,
    dispatch_selector_of,
    dispatch_selector_of_text,
    dispatch_selector_width,
)
from resources import (  # noqa: E402, F401
    FUZZ_RSS_LIMIT_MB,
    FUZZ_WORKER_OVERHEAD_MB,
    enforced_memory_mb,
    fuzz_workers,
)
from sandbox_exec import Limits, SandboxUnavailable  # noqa: E402, F401


def _add_build_args(p: argparse.ArgumentParser, sources_required: bool = True) -> None:
    p.add_argument("--sources", nargs="+", required=sources_required)
    p.add_argument("--machdep", default="gcc_x86_64")
    p.add_argument("--cppflags", default="-I.")
    p.add_argument("--ldflags", default="", help="Extra linker flags (e.g. '-lbsd -lm')")
    p.add_argument("--rte", default="all")
    p.add_argument(
        "--engine",
        choices=["auto", "eacsl", "sanitizers"],
        default="auto",
        help=(
            "Instrumentation engine: 'auto' tries E-ACSL first and falls back to Clang ASan+UBSan on compile "
            "error; a campaign with 'auto' and a working E-ACSL build fuzzes with both, half the time each"
        ),
    )
    p.add_argument("--functions", nargs="*", default=None, help="Explicit target functions to instrument in E-ACSL")
    p.add_argument(
        "--no-variadic-translation",
        action="store_true",
        help="Pass -no-variadic-translation to Frama-C (no <fn>_fallback_<N> symbols are emitted)",
    )
    p.add_argument(
        "--warn-unsigned-downcast",
        action="store_true",
        help="Enable -warn-unsigned-downcast in Frama-C E-ACSL instrumentation",
    )
    p.add_argument(
        "--no-rte-initialized",
        action="store_true",
        help="Do not check uninitialized reads (-rte-initialized); recorded in reduced_checks",
    )
    p.add_argument(
        "--no-libc-checks",
        action="store_true",
        help="Build E-ACSL without --libc-replacements and --validate-format-strings; recorded in reduced_checks",
    )
    p.add_argument(
        "--selftest-json",
        type=Path,
        default=DEFAULT_SELFTEST_JSON,
        help="Cached selftest result; with --engine auto a failed selftest for this Frama-C version skips E-ACSL",
    )
    p.add_argument(
        "--no-cache",
        action="store_true",
        help="Do not read or write the run/shared cache",
    )
    p.add_argument(
        "--dag",
        type=Path,
        default=None,
        help=(
            "callgraph_dag.json used to repair link failures (undefined references -> defining source, "
            "bounded rounds; default: workspace/reports/callgraph_dag.json when it exists)"
        ),
    )
    _add_security_props_arg(p)


def _add_security_props_arg(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--security-props",
        default=None,
        metavar="PATH|none",
        help=(
            "security_props.json whose MetAcsl properties the E-ACSL build checks at run time, when its "
            "meta_engines holds eacsl (default: $FRAMAC_SECURITY_PROPS, else workspace/reports/security_props.json; "
            "'none': no property). The guardrail and the selftest never load them"
        ),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="E-ACSL + LibFuzzer campaigns, guardrails, builds and replays.")
    sub = parser.add_subparsers(dest="mode", required=True)

    p_camp = sub.add_parser("campaign")
    _add_build_args(p_camp, sources_required=False)
    p_camp.add_argument("--out-bin", type=Path, default=None)
    p_camp.add_argument(
        "--build-json", type=Path, default=None, help="Pre-built workspace/build/<mod>.build.json (P7f)"
    )
    p_camp.add_argument(
        "--smoke-report", type=Path, default=None, help="Optional workspace/reports/smoke/<mod>.json (P3)"
    )
    p_camp.add_argument(
        "--profile",
        choices=["quick", "standard", "deep"],
        default="standard",
        help="Pipeline profile (used under FRAMAC_FUZZ_EXPLORE_JUDGE for P2a budget share and P6a floor runs)",
    )
    p_camp.add_argument(
        "--no-floor-pass",
        action="store_true",
        help="Skip the P6a per-case floor pass even when FRAMAC_FUZZ_EXPLORE_JUDGE is enabled",
    )
    p_camp.add_argument("--corpus-dir", type=Path, required=True, help="Writable corpus directory (receives new units)")
    p_camp.add_argument("--extra-corpus", type=Path, nargs="*", default=[], help="Read-only seed corpus directories")
    p_camp.add_argument("--artifacts-dir", type=Path, required=True)
    p_camp.add_argument(
        "--max-time", type=int, default=None, help="Wall-clock seconds per job (default: from --fuzz-budget, else 60)"
    )
    p_camp.add_argument(
        "--fuzz-budget",
        type=int,
        default=None,
        help="CPU-second budget: wall time = max(30, budget / workers) unless --max-time is given",
    )
    p_camp.add_argument("--per-input-timeout", type=int, default=DEFAULT_PER_INPUT_TIMEOUT_S)
    p_camp.add_argument("--dict", type=Path, default=None)
    p_camp.add_argument(
        "--no-auto-dict",
        action="store_true",
        help=(
            "Without --dict, do not extract a dictionary from the target sources "
            "(default: write workspace/dicts/<module>.dict with scripts/fuzz_dictionary.py and fuzz with it)"
        ),
    )
    p_camp.add_argument("--jobs", type=int, default=None, help="LibFuzzer -jobs=<N> (default: the number of workers)")
    p_camp.add_argument(
        "--workers",
        default="auto",
        help="LibFuzzer -workers=<N>: 'auto' (from this job's CPUs and memory at -rss_limit_mb 2048) or N",
    )
    p_camp.add_argument(
        "--no-attribution-replay",
        action="store_true",
        help="Do not replay unattributed E-ACSL crashes on a sanitizer build",
    )
    p_camp.add_argument(
        "--stop-on-first-crash",
        action="store_true",
        help=(
            "End the campaign at the first crash (default: keep going: a dispatch harness reruns "
            f"with the crashed cases skipped via -D{DISPATCH_SKIP_MACRO}, any other in libFuzzer fork mode)"
        ),
    )
    p_camp.add_argument("--module", default="")
    p_camp.add_argument("--out-json", type=Path, required=True)

    p_judge = sub.add_parser("judge", help="Judge grown corpus, seeds, and explorer crashes on pre-built E-ACSL (P2d)")
    p_judge.add_argument("--module", required=True)
    p_judge.add_argument("--build-json", type=Path, required=True, help="Pre-built workspace/build/<mod>.build.json")
    p_judge.add_argument("--corpus-dir", type=Path, required=True, help="Grown corpus directory")
    p_judge.add_argument(
        "--extra-corpus", type=Path, nargs="*", default=[], help="Seeds and imported corpus directories"
    )
    p_judge.add_argument(
        "--explore-report", type=Path, default=None, help="Explorer fuzz report JSON for crashes and D1b linking"
    )
    p_judge.add_argument("--smoke-report", type=Path, default=None, help="Optional workspace/reports/smoke/<mod>.json")
    p_judge.add_argument("--profile", choices=["quick", "standard", "deep"], default="standard")
    p_judge.add_argument("--max-corpus-inputs", type=int, default=None, help="Override profile cap N (512/2048/4096)")
    p_judge.add_argument(
        "--max-time", type=int, default=JUDGE_DEFAULT_MAX_TIME_S, help="Safety wall-clock stop (seconds)"
    )
    p_judge.add_argument("--per-input-timeout", type=int, default=DEFAULT_PER_INPUT_TIMEOUT_S)
    p_judge.add_argument("--batch-size", type=int, default=JUDGE_BATCH_SIZE)
    p_judge.add_argument(
        "--merge-timeout",
        type=int,
        default=None,
        help="Override wall-clock seconds for -merge=1 frontier discovery (default: scaled with corpus size)",
    )
    p_judge.add_argument("--scratch-dir", type=Path, default=None)
    p_judge.add_argument(
        "--sources", nargs="*", default=None, help="Optional harness/module sources (defaults to build-json)"
    )
    p_judge.add_argument("--out-json", type=Path, required=True)

    p_efuzz = sub.add_parser("eacsl-fuzz", help="Run the deep-profile 1/5 E-ACSL fuzz share after judge (P2e)")
    p_efuzz.add_argument("--module", required=True)
    p_efuzz.add_argument("--build-json", type=Path, required=True, help="Pre-built workspace/build/<mod>.build.json")
    p_efuzz.add_argument("--corpus-dir", type=Path, required=True, help="Writable corpus directory")
    p_efuzz.add_argument("--extra-corpus", type=Path, nargs="*", default=[], help="Read-only seed corpus directories")
    p_efuzz.add_argument("--artifacts-dir", type=Path, required=True)
    p_efuzz.add_argument("--judge-report", type=Path, default=None, help="workspace/reports/judge/<mod>.json")
    p_efuzz.add_argument("--smoke-report", type=Path, default=None, help="workspace/reports/smoke/<mod>.json")
    p_efuzz.add_argument("--profile", choices=["quick", "standard", "deep"], default="deep")
    p_efuzz.add_argument("--fuzz-budget", type=int, default=None, help="Total module CPU-s budget (1/5 share used)")
    p_efuzz.add_argument("--max-time", type=int, default=None, help="Explicit wall-clock seconds override")
    p_efuzz.add_argument("--workers", default="auto")
    p_efuzz.add_argument("--jobs", type=int, default=None)
    p_efuzz.add_argument("--per-input-timeout", type=int, default=DEFAULT_PER_INPUT_TIMEOUT_S)
    p_efuzz.add_argument("--dict", type=Path, default=None)
    p_efuzz.add_argument("--no-auto-dict", action="store_true")
    p_efuzz.add_argument("--cppflags", default="-I.")
    p_efuzz.add_argument("--sources", nargs="*", default=None)
    p_efuzz.add_argument("--stop-on-first-crash", action="store_true")
    p_efuzz.add_argument("--no-cache", action="store_true")
    p_efuzz.add_argument("--out-json", type=Path, required=True)

    p_guard = sub.add_parser("guardrail")
    p_guard.add_argument("--sources", nargs="+", required=True)
    p_guard.add_argument("--out-bin", type=Path, required=True)
    p_guard.add_argument("--corpus-dir", type=Path, required=True)
    p_guard.add_argument(
        "--scratch-dir", type=Path, default=None, help="Agent scratch dir (default: next to --out-bin)"
    )
    p_guard.add_argument("--extra-runs", type=int, default=200)
    p_guard.add_argument(
        "--per-input-timeout",
        type=int,
        default=GUARDRAIL_PER_INPUT_TIMEOUT_S,
        help="LibFuzzer -timeout per input (fixed; never derived from the machine)",
    )
    p_guard.add_argument("--module", default="", help="Module name (part of the deterministic -seed)")
    p_guard.add_argument("--machdep", default="gcc_x86_64")
    p_guard.add_argument("--cppflags", default="-I.")
    p_guard.add_argument("--ldflags", default="", help="Extra linker flags")
    p_guard.add_argument(
        "--functions", nargs="*", default=None, help="Explicit target functions to instrument in E-ACSL"
    )
    p_guard.add_argument("--no-variadic-translation", action="store_true")
    p_guard.add_argument(
        "--warn-unsigned-downcast",
        action="store_true",
        help="Enable -warn-unsigned-downcast in Frama-C E-ACSL instrumentation",
    )
    p_guard.add_argument(
        "--no-rte-initialized",
        action="store_true",
        help="Do not check uninitialized reads (-rte-initialized); recorded in reduced_checks",
    )
    p_guard.add_argument(
        "--no-libc-checks",
        action="store_true",
        help="Build E-ACSL without --libc-replacements and --validate-format-strings; recorded in reduced_checks",
    )
    p_guard.add_argument(
        "--no-cache",
        action="store_true",
        help="Do not read or write the run/shared cache",
    )
    p_guard.add_argument(
        "--no-verdict-cache",
        action="store_true",
        help="Do not read or write the guardrail verdict cache",
    )
    p_guard.add_argument(
        "--max-corpus-inputs",
        type=int,
        default=64,
        help=(
            "Corpus inputs to replay (default: 64). Promoted seed-*/crash-* files are always replayed; the rest "
            "is a deterministic sample (report: corpus_total, corpus_replayed, corpus_sampled)"
        ),
    )
    p_guard.add_argument(
        "--reach-functions",
        nargs="*",
        default=None,
        help="Functions whose reach the report measures (default: --functions). Does not narrow instrumentation",
    )
    p_guard.add_argument("--out-json", type=Path, required=True)

    p_self = sub.add_parser("selftest", help="Verify the E-ACSL toolchain contract on the bundled canary")
    p_self.add_argument("--work-dir", type=Path, default=Path("workspace/eacsl_selftest"))
    p_self.add_argument("--machdep", default="gcc_x86_64")
    p_self.add_argument("--no-variadic-translation", action="store_true")
    p_self.add_argument("--out-json", type=Path, default=DEFAULT_SELFTEST_JSON)

    p_build = sub.add_parser("build", help="Compile a module's fuzz binary (cached); nothing is executed")
    _add_build_args(p_build)
    p_build.add_argument("--module", default="")
    p_build.add_argument("--out-bin", type=Path, required=True)
    p_build.add_argument("--out-json", type=Path, required=True)

    p_replay = sub.add_parser("replay", help="Replay inputs once each on a given or (cached) built binary")
    _add_build_args(p_replay, sources_required=False)
    p_replay.add_argument("--module", required=True)
    p_replay.add_argument("--inputs", type=Path, nargs="+", required=True, help="Input files or directories of inputs")
    p_replay.add_argument("--binary", type=Path, default=None, help="Replay on this binary instead of building one")
    p_replay.add_argument("--out-bin", type=Path, default=None)
    p_replay.add_argument("--per-input-timeout", type=int, default=DEFAULT_PER_INPUT_TIMEOUT_S)
    p_replay.add_argument(
        "--scratch-dir", type=Path, default=None, help="Sandbox scratch (default: next to --out-json)"
    )
    p_replay.add_argument(
        "--no-attribution-replay",
        action="store_true",
        help="Do not replay unattributed E-ACSL crashes on a sanitizer build",
    )
    p_replay.add_argument("--out-json", type=Path, required=True)

    p_cov = sub.add_parser("coverage", help="Measure which target functions a module's corpus executes")
    p_cov.add_argument("--module", required=True)
    p_cov.add_argument("--sources", nargs="+", required=True)
    p_cov.add_argument("--out-bin", type=Path, required=True)
    p_cov.add_argument("--corpus-dir", type=Path, required=True)
    p_cov.add_argument("--extra-corpus", type=Path, nargs="*", default=[], help="More corpus directories to replay")
    p_cov.add_argument("--scratch-dir", type=Path, default=None)
    p_cov.add_argument("--cppflags", default="-I.")
    p_cov.add_argument("--ldflags", default="", help="Extra linker flags")
    p_cov.add_argument("--per-input-timeout", type=int, default=DEFAULT_PER_INPUT_TIMEOUT_S)
    p_cov.add_argument(
        "--max-time",
        type=int,
        default=COVERAGE_MAX_TIME_S,
        help="Stop replaying after this many seconds; the report is then `partial`",
    )
    p_cov.add_argument(
        "--known-crashes-dir",
        type=Path,
        nargs="*",
        default=None,
        help="Crash artifacts whose inputs replay last (default: workspace/crashes/<module>; none when empty)",
    )
    p_cov.add_argument("--no-cache", action="store_true", help="Do not read or write the run/shared cache")
    p_cov.add_argument(
        "--dag",
        type=Path,
        default=None,
        help=(
            "callgraph_dag.json used to repair link failures as the fuzz build does "
            "(default: workspace/reports/callgraph_dag.json when it exists)"
        ),
    )
    p_cov.add_argument("--out-json", type=Path, required=True)

    p_cands = sub.add_parser("replay-candidates", help="Replay the reproducers of every unverified candidate")
    p_cands.add_argument("--candidates", type=Path, default=Path("candidates.json"))
    p_cands.add_argument("--harness-dir", type=Path, default=Path("workspace/harnesses"))
    p_cands.add_argument("--out-dir", type=Path, default=Path("workspace/reports/replay"))
    p_cands.add_argument(
        "--bin-dir",
        type=Path,
        default=None,
        help="Where module binaries are built (default: workspace/harnesses, as `make build`)",
    )
    p_cands.add_argument(
        "--engine",
        choices=["auto", "eacsl", "sanitizers"],
        default=None,
        help="Default: the engine of the campaign that found each candidate, else auto",
    )
    p_cands.add_argument("--selftest-json", type=Path, default=DEFAULT_SELFTEST_JSON)
    p_cands.add_argument("--machdep", default="gcc_x86_64")
    p_cands.add_argument("--per-input-timeout", type=int, default=DEFAULT_PER_INPUT_TIMEOUT_S)
    p_cands.add_argument("--no-attribution-replay", action="store_true")
    p_cands.add_argument(
        "--fingerprint",
        default=None,
        help="Replay --inputs on this one candidate's module binary instead (report: --out-json; no index)",
    )
    p_cands.add_argument("--inputs", type=Path, nargs="+", default=None, help="With --fingerprint: the input files")
    p_cands.add_argument("--out-json", type=Path, default=None, help="With --fingerprint: the replay report")
    p_cands.add_argument(
        "--cross-engine",
        action="store_true",
        help="Also replay each candidate's reproducers on the other engine's binary (index.json: cross_engine)",
    )
    _add_security_props_arg(p_cands)

    p_min = sub.add_parser("minimize", help="Minimize crash input(s) with cvise/creduce on a given or built binary")
    _add_build_args(p_min, sources_required=False)
    p_min.add_argument("--module", required=True)
    p_min.add_argument("--inputs", type=Path, nargs="+", required=True, help="Crash input files to minimize")
    p_min.add_argument("--binary", type=Path, default=None, help="Minimize on this binary instead of building one")
    p_min.add_argument("--out-bin", type=Path, default=None)
    p_min.add_argument("--fingerprint", default=None, help="Only accept variants crashing with this fingerprint")
    p_min.add_argument("--max-time", type=int, default=600, help="Wall-clock seconds per input (default: 600)")
    p_min.add_argument("--jobs", type=int, default=4, help="cvise/creduce parallel jobs (default: 4)")
    p_min.add_argument("--per-input-timeout", type=int, default=DEFAULT_PER_INPUT_TIMEOUT_S)
    p_min.add_argument("--scratch-dir", type=Path, default=None)
    p_min.add_argument("--out-json", type=Path, required=True)

    p_minc = sub.add_parser("minimize-candidates", help="Minimize the reproducers of every unverified candidate")
    p_minc.add_argument("--candidates", type=Path, default=Path("candidates.json"))
    p_minc.add_argument("--harness-dir", type=Path, default=Path("workspace/harnesses"))
    p_minc.add_argument("--out-dir", type=Path, default=Path("workspace/reports/minimize"))
    p_minc.add_argument("--bin-dir", type=Path, default=None)
    p_minc.add_argument("--engine", choices=["auto", "eacsl", "sanitizers"], default=None)
    p_minc.add_argument("--selftest-json", type=Path, default=DEFAULT_SELFTEST_JSON)
    p_minc.add_argument("--machdep", default="gcc_x86_64")
    p_minc.add_argument("--per-input-timeout", type=int, default=DEFAULT_PER_INPUT_TIMEOUT_S)
    p_minc.add_argument("--max-time", type=int, default=600, help="Wall-clock seconds per reproducer (default: 600)")
    p_minc.add_argument("--jobs", type=int, default=4)
    _add_security_props_arg(p_minc)

    p_int = sub.add_parser("minimize-interest", help="cvise interest test (called by the generated interest.sh)")
    p_int.add_argument("--binary", type=Path, required=True)
    p_int.add_argument("--fingerprint", default="")
    p_int.add_argument("--module", default="")
    p_int.add_argument("--per-input-timeout", type=int, default=DEFAULT_PER_INPUT_TIMEOUT_S)
    p_int.add_argument("--scratch-dir", type=Path, required=True)
    p_int.add_argument("variant", type=Path)

    raw_argv = normalize_flag_args(list(argv) if argv is not None else sys.argv[1:])
    args = parser.parse_args(raw_argv)
    if args.mode in ("campaign", "eacsl-fuzz") and str(args.workers).strip().lower() != "auto":
        try:
            if int(args.workers) < 1:
                raise ValueError
        except ValueError:
            parser.error(f"--workers must be 'auto' or a positive integer (got {args.workers!r})")
    if args.mode == "campaign" and not args.sources and args.build_json is None:
        parser.error("campaign needs --sources (or --build-json)")
    if args.mode == "campaign" and args.out_bin is None and args.build_json is None:
        parser.error("campaign needs --out-bin (or --build-json)")
    if args.mode == "replay" and args.binary is None and not (args.sources and args.out_bin):
        parser.error("replay needs --binary, or --sources with --out-bin")

    if args.mode == "campaign":
        gate_reasons = campaign_gate_reasons(Path("."), args.module)
        if gate_reasons:
            for reason in gate_reasons:
                print(f"phase0 gate: {reason}", file=sys.stderr)
            refused = {"mode": "campaign", "module": args.module, "status": "gate_failed", "reasons": gate_reasons}
            print(json.dumps(refused, indent=2))
            return 1

    if args.mode == "replay-candidates":
        if (args.fingerprint is None) != (args.inputs is None) or (args.fingerprint is None) != (args.out_json is None):
            raise SystemExit("replay-candidates: --fingerprint, --inputs and --out-json go together")
        summary = crash_replay.replay_candidates(
            args.candidates,
            args.harness_dir,
            args.out_dir,
            bin_dir=args.bin_dir,
            engine=args.engine,
            selftest_json=args.selftest_json,
            machdep=args.machdep,
            per_input_timeout=args.per_input_timeout,
            attribution=not args.no_attribution_replay,
            only=args.fingerprint,
            inputs=args.inputs,
            out_json=args.out_json,
            cross_engine=args.cross_engine,
            **_security_props_kwarg(args),
        )
        print(json.dumps(summary, indent=2))
        return 0 if summary["status"] == "ok" else 1

    if args.mode == "minimize-interest":
        # Exit 0 iff the variant is still interesting (crashes with the same fingerprint).
        if args.binary is None:  # required=True on this subcommand; argparse already refuses it
            raise SystemExit("minimize-interest: --binary is required")
        interesting = crash_replay.minimize_interest(
            args.binary,
            args.variant,
            args.scratch_dir,
            args.fingerprint or None,
            module=args.module,
            per_input_timeout=args.per_input_timeout,
        )
        return 0 if interesting else 1

    if args.mode == "minimize-candidates":
        summary = crash_replay.minimize_candidates(
            args.candidates,
            args.harness_dir,
            args.out_dir,
            bin_dir=args.bin_dir,
            engine=args.engine,
            selftest_json=args.selftest_json,
            machdep=args.machdep,
            per_input_timeout=args.per_input_timeout,
            max_time_s=args.max_time,
            jobs=args.jobs,
            **_security_props_kwarg(args),
        )
        print(json.dumps(summary, indent=2))
        return 0 if summary["status"] == "ok" else 1

    if args.mode == "minimize":
        if args.binary is None and not (args.sources and args.out_bin):
            parser.error("minimize needs --binary, or --sources with --out-bin")
        prepared = None
        if args.binary is None:
            assert args.out_bin is not None
            prepared = crash_replay.prepare_replay_binary(
                args.module,
                args.sources,
                args.out_bin,
                engine=args.engine,
                selftest_json=args.selftest_json,
                machdep=args.machdep,
                cppflags=args.cppflags,
                ldflags=args.ldflags,
                rte_initialized=not args.no_rte_initialized,
                libc_checks=not args.no_libc_checks,
                dag_path=fuzz_build.default_dag_path(args.dag),
                link_module=args.module,
                **_security_props_kwarg(args),
            )
            binary = prepared.get("binary")
        else:
            binary = args.binary
        scratch = args.scratch_dir or args.out_json.parent / f".scratch_minimize_{args.module}"
        runs = [
            crash_replay.minimize_input(
                Path(binary) if binary else Path(""),
                inp,
                scratch,
                module=args.module,
                fingerprint=args.fingerprint,
                max_time_s=args.max_time,
                jobs=args.jobs,
                per_input_timeout=args.per_input_timeout,
            )
            for inp in args.inputs
        ]
        res = {
            "mode": "minimize",
            "module": args.module,
            "binary": str(binary) if binary else None,
            "status": "ok" if any(r["status"] == "ok" for r in runs) else "error",
            "runs": runs,
        }
        note_security_props(res, (prepared or {}).get("security_props"))
        atomic_write_json(args.out_json, res)
        print(json.dumps(_summary(res), indent=2))
        return 0 if res["status"] == "ok" else 1

    digest_before = prover_candidates.digest_before_run(args.out_json) if args.mode == "guardrail" else None
    identity: dict = {}
    prior_report: dict | None = None
    if args.mode in ("campaign", "eacsl-fuzz"):
        # Taken before the build: the values the artifacts are found under. The report this run
        # replaces holds the values of the artifacts libFuzzer only re-reports (`pre_existing`).
        eff_sources = _sources_for_mode(args)
        identity = campaign_harness_identity(args.module, eff_sources)
        try:
            loaded = json.loads(args.out_json.read_text(encoding="utf-8"))
            prior_report = loaded if isinstance(loaded, dict) else None
        except OSError, ValueError:
            prior_report = None
    guard_build: dict | None = None
    try:
        if args.mode == "selftest":
            res = run_selftest(args.work_dir, args.machdep, variadic_translation=not args.no_variadic_translation)
        elif args.mode == "campaign":
            res = _run_campaign_mode(args)
        elif args.mode == "judge":
            res = _run_judge_mode(args)
        elif args.mode == "eacsl-fuzz":
            res = _run_eacsl_fuzz_mode(args)
        elif args.mode == "build":
            res = _run_build_mode(args)
        elif args.mode == "coverage":
            assert args.out_bin is not None
            res = fuzz_coverage.coverage_report(
                args.module,
                args.sources,
                args.out_bin,
                [args.corpus_dir, *args.extra_corpus],
                args.scratch_dir or args.out_json.parent / f".scratch_coverage_{args.module}",
                cppflags=args.cppflags,
                ldflags=args.ldflags,
                per_input_timeout=args.per_input_timeout,
                max_time=args.max_time,
                use_cache=not args.no_cache,
                known_crash_dirs=(
                    [Path("workspace/crashes") / args.module]
                    if args.known_crashes_dir is None
                    else args.known_crashes_dir
                ),
                dag_path=fuzz_build.default_dag_path(args.dag),
                link_module=args.module,
            )
        elif args.mode == "replay":
            prepared = None
            if args.binary is None:
                assert args.out_bin is not None
                prepared = crash_replay.prepare_replay_binary(
                    args.module,
                    args.sources,
                    args.out_bin,
                    attribution=not args.no_attribution_replay,
                    **_build_options(args),
                )
            scratch = args.scratch_dir or args.out_json.parent / f".scratch_replay_{args.module or 'module'}"
            res = crash_replay.replay_report(
                args.module,
                args.inputs,
                scratch,
                prepared=prepared,
                binary=args.binary,
                per_input_timeout=args.per_input_timeout,
            )
            # The record is in the report already (crash_replay.replay_report); here its warnings.
            note_security_props(res, res.get("security_props"))
        else:
            # The guardrail checks one function's contract on a prover's copy: its build never loads
            # the run's MetAcsl properties (WP proves them for that function), like the selftest canary.
            assert args.out_bin is not None
            use_cache = not getattr(args, "no_cache", False)
            comp = fuzz_build.compile_eacsl_binary(
                args.sources,
                args.out_bin,
                args.machdep,
                args.cppflags,
                "all",
                True,
                functions=args.functions,
                ldflags_extra=args.ldflags,
                variadic_translation=not args.no_variadic_translation,
                warn_unsigned_downcast=args.warn_unsigned_downcast,
                rte_initialized=not args.no_rte_initialized,
                libc_checks=not args.no_libc_checks,
                use_cache=use_cache,
            )
            guard_build = comp
            if comp["returncode"] != 0:
                res = {
                    "mode": "guardrail",
                    "status": "compile_error",
                    "reason": comp.get("reason"),
                    "compile": comp,
                    "crash_input": None,
                }
                res["diagnostic_hints"] = derive_eacsl_diagnostic_hints(res)
            else:
                scratch = args.scratch_dir or args.out_bin.parent / f"{args.out_bin.name}_guard_scratch"
                use_verdict_cache = use_cache and not getattr(args, "no_verdict_cache", False)
                guard = run_guardrail_check(
                    Path(comp["binary"]),
                    args.corpus_dir,
                    scratch,
                    args.extra_runs,
                    per_input_timeout=args.per_input_timeout,
                    module=args.module,
                    use_cache=use_cache,
                    use_verdict_cache=use_verdict_cache,
                    max_corpus_inputs=args.max_corpus_inputs,
                    functions=args.reach_functions if args.reach_functions else args.functions,
                    contract_functions=args.functions or [],
                    ignored_annotations=comp.get("ignored_annotations"),
                )
                res = {"mode": "guardrail", "compile": comp, **guard, "reduced_checks": comp.get("reduced_checks", [])}
                if "diagnostic_hints" not in res:
                    res["diagnostic_hints"] = derive_eacsl_diagnostic_hints(res)
    except SandboxUnavailable as exc:
        if args.mode == "judge":
            res = _judge_error_report(
                getattr(args, "module", "") or "unknown",
                profile=getattr(args, "profile", "standard") or "standard",
                reason=f"sandbox_unavailable: {exc}",
                corpus_cap=getattr(args, "max_corpus_inputs", None),
            )
        else:
            res = {"mode": args.mode, "status": "sandbox_unavailable", "reason": str(exc)}
            if args.mode == "guardrail":
                res["crash_input"] = None

    if args.mode == "guardrail":
        # What E-ACSL did not execute, on every status: run_guardrail_check set the same fields from the
        # same list; a build that failed and a replay that could not start get them here.
        built = guard_build or {}
        checked = [*(args.reach_functions or []), *(args.functions or [])]
        res.update(dynamic_oracle_fields(built.get("ignored_annotations"), checked))
        res["ignored_frame_clauses"] = built.get("ignored_frame_clauses")
        hints = list(res.get("diagnostic_hints") or [])
        hints += [h for h in unchecked_clause_hints(res) if h not in hints]
        if hints or "diagnostic_hints" in res:
            res["diagnostic_hints"] = hints

    if args.mode in ("campaign", "eacsl-fuzz"):
        import seed_harvest  # lazily: only campaigns read the seed writes' statuses

        res["seeds"] = seed_harvest.seeds_report_field(args.module, bool(args.extra_corpus))
        stamp_harness_identity(res, identity, prior_report)
    atomic_write_json(args.out_json, res)
    summary = _summary(res)
    if args.mode == "guardrail":
        prover_candidates.add_candidate_block(summary, args.out_json, "guardrail", res, digest_before)
    print(json.dumps(summary, indent=2))
    if args.mode == "selftest":
        return 0 if res.get("ok") else 1
    if args.mode == "build":
        return 0 if res.get("status") == "built" else 1
    if args.mode == "replay":
        if str(res.get("reason") or "").startswith("sandbox_unavailable"):
            return 3
        return 0 if res.get("status") in ("reproduced", "not_reproduced") else 1
    if args.mode == "judge":
        if str(res.get("reason") or "").startswith("sandbox_unavailable"):
            return 3
        return 0
    return 3 if res.get("status") == "sandbox_unavailable" else 0


if __name__ == "__main__":
    sys.exit(main())
