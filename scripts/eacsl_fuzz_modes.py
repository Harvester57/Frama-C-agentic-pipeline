"""CLI mode runners (build, judge, eacsl-fuzz, campaign, explore-campaign) and summary helpers."""

import sys
import time
from pathlib import Path
from typing import Any

import cache
import fuzz_build
import resources
from eacsl_fuzz_campaign import (
    classify_campaign,
    merge_engine_campaigns,
    run_campaign_rounds,
    run_floor_pass,
    run_fuzz_campaign,
)
from eacsl_fuzz_guardrail import (
    _security_props_kwarg,
    build_security_props,
    derive_eacsl_diagnostic_hints,
    harness_induced_failures,
    note_security_props,
)
from eacsl_fuzz_judge import run_judge
from eacsl_fuzz_telemetry import (
    BLINDING_REMEDIES,
    MIN_FUZZ_WALL_S,
    _collapse_duplicate_artifacts,
    _facade_attr,
    _load_json_dict_optional,
    artifact_dispatch_case,
    campaign_wall_time,
    dispatch_case_count,
    dispatch_selector,
    dispatch_skip_cppflags,
    dispatch_skippable_cases,
    eacsl_fuzz_budget_cpu_s,
    explore_budget_cpu_s,
    fuzz_required_memory_mb,
    harness_supports_only_case,
    harness_supports_runtime_skip_cases,
    load_smoke_skipped_cases,
    merge_telemetry,
    resolve_workers,
)
from fuzz_build import PrebuiltBinaryError
from fuzz_common import (
    DUAL_ENGINE,
)
from fuzz_dictionary import resolve_campaign_dictionary
from generate_harness import DISPATCH_RUNTIME_SKIP_MAX_CASES, DISPATCH_SELECTOR_MODULO
from resources import (
    FUZZ_RSS_LIMIT_MB,
    FUZZ_WORKER_OVERHEAD_MB,
    enforced_memory_mb,
)


def _build_options(args) -> dict:
    dag = fuzz_build.default_dag_path(getattr(args, "dag", None))
    return {
        # Only when given: the build call of a run without the option is today's.
        **_security_props_kwarg(args),
        "engine": args.engine,
        "selftest_json": args.selftest_json,
        "machdep": args.machdep,
        "cppflags": args.cppflags,
        "ldflags": args.ldflags,
        "rte": args.rte,
        "functions": args.functions,
        "variadic_translation": not args.no_variadic_translation,
        "warn_unsigned_downcast": args.warn_unsigned_downcast,
        "rte_initialized": not args.no_rte_initialized,
        "libc_checks": not args.no_libc_checks,
        "use_cache": not getattr(args, "no_cache", False),
        "dag_path": dag,
        "link_module": getattr(args, "module", "") or None,
    }


_SUMMARY_OMITTED = (
    "compile",
    "log_tail",
    "runtime_trace",
    "eacsl_compile_attempt",
    "functions",
    "failed_inputs",
    # A module-wide build lists every function's; `unchecked_clauses` (printed) has the checked functions'.
    "ignored_annotations",
)


def _summary(res: dict) -> dict:
    """What is printed: the report without logs and compiler output (the JSON file has everything)."""
    out = {k: v for k, v in res.items() if k not in _SUMMARY_OMITTED}
    if isinstance(out.get("artifacts"), list):
        out["artifacts"] = [
            {k: v for k, v in a.items() if k not in ("replay_log_tail", "attribution", "frames")}
            if isinstance(a, dict)
            else a
            for a in out["artifacts"]
        ]
    return out


def _sources_for_mode(args) -> list[str]:
    srcs = list(getattr(args, "sources", None) or [])
    if srcs:
        return srcs
    bdoc = _load_json_dict_optional(getattr(args, "build_json", None))
    if bdoc and isinstance(bdoc.get("sources"), list):
        return [str(s) for s in bdoc["sources"] if isinstance(s, str)]
    return []


def _run_build_mode(args) -> dict:
    # D8: `build` compiles what --engine asks for and does not apply the selftest; the campaign does.
    build = fuzz_build.build_module_binary(args.sources, args.out_bin, **_build_options(args), apply_selftest=False)
    comp = build["compile"]
    built = comp["returncode"] == 0
    res: dict = {
        "mode": "build",
        "module": args.module,
        "status": "built" if built else "compile_error",
        "engine_used": build["engine_used"],
        "binary": comp.get("binary") if built else None,
        "sources": list(args.sources),
        "cache": comp.get("cache"),
        "compile": comp,
    }
    if build.get("binaries") is not None:
        res["binaries"] = build["binaries"]
    if built and build["engine_used"] == "eacsl" and comp.get("reduced_checks"):
        res["reduced_checks"] = comp["reduced_checks"]
    if build["engine_fallback_reason"]:
        res["engine_fallback_reason"] = build["engine_fallback_reason"]
    if build["eacsl_compile_attempt"] is not None:
        res["eacsl_compile_attempt"] = build["eacsl_compile_attempt"]
    if build.get("link_repair"):
        res["link_repair"] = build["link_repair"]
    if build.get("attempts"):
        res["build_attempts"] = build["attempts"]
    note_security_props(res, build_security_props(build))
    if build.get("sanitizer_compile") is not None:
        res["sanitizer_compile"] = build["sanitizer_compile"]
    elif args.engine == "auto" and build["engine_used"] == "eacsl":
        # The campaign falls back to the sanitizers when the selftest fails: build them now, with the
        # campaign's arguments, so that it restores them from the cache.
        san = fuzz_build.build_module_binary(
            args.sources, args.out_bin, **{**_build_options(args), "engine": "sanitizers"}
        )
        res["sanitizer_compile"] = san["compile"]
    res["diagnostic_hints"] = derive_eacsl_diagnostic_hints(res)
    return res


def _run_judge_mode(args) -> dict:
    return run_judge(
        args.module,
        args.build_json,
        args.corpus_dir,
        extra_corpus=args.extra_corpus,
        explore_report=args.explore_report,
        smoke_report=args.smoke_report,
        profile=args.profile,
        max_corpus_inputs=args.max_corpus_inputs,
        max_time=args.max_time,
        per_input_timeout=args.per_input_timeout,
        batch_size=args.batch_size,
        scratch_dir=args.scratch_dir,
        sources=args.sources,
        merge_timeout_s=getattr(args, "merge_timeout", None),
    )


def _judge_skipped_cases(judge_report: dict[str, Any] | None, n_cases: int | None, selector: str) -> list[int]:
    """Dispatch case indices that crashed or blinded during `judge` (to pre-skip in `eacsl-fuzz`)."""
    if not isinstance(judge_report, dict):
        return []
    cases: set[int] = set()
    for entry in judge_report.get("blinded_cases") or []:
        if isinstance(entry, dict) and isinstance(entry.get("case"), int) and entry["case"] >= 0:
            cases.add(int(entry["case"]))
    for art in judge_report.get("artifacts") or []:
        if not isinstance(art, dict):
            continue
        c = art.get("case")
        if isinstance(c, int) and c >= 0:
            cases.add(c)
        elif n_cases and n_cases > 0:
            dc = artifact_dispatch_case(art, n_cases, selector)
            if dc is not None and dc >= 0:
                cases.add(dc)
    return sorted(cases)


def _run_eacsl_fuzz_mode(args) -> dict:
    """
    P2e `eacsl-fuzz` subcommand (deep profile only): runs the remaining 1/5 CPU budget on the
    pre-built `.e-acsl` binary, skipping cases that crashed or blinded in `judge` and cases
    quarantined by `smoke`.
    """
    prof = (args.profile or "deep").strip().lower()
    smoke_skipped = load_smoke_skipped_cases(args.smoke_report)
    judge_doc = _load_json_dict_optional(args.judge_report)
    eff_sources = _sources_for_mode(args)
    n_cases = dispatch_case_count(eff_sources) if eff_sources else None
    selector = (dispatch_selector(eff_sources) if eff_sources else None) or DISPATCH_SELECTOR_MODULO
    if n_cases is None and isinstance(judge_doc, dict) and isinstance(judge_doc.get("dispatch_case_count"), int):
        dc = int(judge_doc["dispatch_case_count"])
        if dc > 0:
            n_cases = dc
            selector = str(judge_doc.get("dispatch_selector") or selector)
    judge_skipped = _judge_skipped_cases(judge_doc, n_cases, selector)

    share_cpu_s = eacsl_fuzz_budget_cpu_s(args.fuzz_budget, prof) if args.fuzz_budget is not None else None
    if prof != "deep":
        return {
            "mode": "eacsl-fuzz",
            "module": args.module,
            "status": "skipped",
            "engine_used": "eacsl",
            "discovering_step": "eacsl_fuzz",
            "reason": f"eacsl-fuzz runs under 'deep' profile only (got {prof!r})",
            "smoke_skipped_cases": smoke_skipped,
            "judge_skipped_cases": judge_skipped,
            "blinded_cases": [],
            "partial_blinded": False,
            "unspent_budget_s": 0.0,
            "artifacts": [],
            "telemetry": merge_telemetry([], build_s=0.0),
        }

    try:
        eacsl_binary = fuzz_build.resolve_prebuilt_binary(args.build_json, "eacsl")
    except (PrebuiltBinaryError, ValueError, TypeError) as exc:
        return {
            "mode": "eacsl-fuzz",
            "module": args.module,
            "status": "skipped",
            "engine_used": None,
            "discovering_step": "eacsl_fuzz",
            "reason": str(exc),
            "smoke_skipped_cases": smoke_skipped,
            "judge_skipped_cases": judge_skipped,
            "blinded_cases": [],
            "partial_blinded": False,
            "unspent_budget_s": float(share_cpu_s or 0.0),
            "artifacts": [],
            "telemetry": merge_telemetry([], build_s=0.0),
        }

    pre_skipped = sorted(set(smoke_skipped) | set(judge_skipped))
    whole_blinded = (isinstance(judge_doc, dict) and judge_doc.get("status") == "blinded") or (
        n_cases is not None and n_cases > 0 and len(pre_skipped) >= n_cases
    )
    if whole_blinded:
        return {
            "mode": "eacsl-fuzz",
            "module": args.module,
            "status": "unspent_blinded",
            "engine_used": "eacsl",
            "discovering_step": "eacsl_fuzz",
            "reason": "module was fully blinded in judge; eacsl-fuzz 1/5 share recorded as unspent_blinded",
            "smoke_skipped_cases": smoke_skipped,
            "judge_skipped_cases": judge_skipped,
            "blinded_cases": list((judge_doc or {}).get("blinded_cases") or []),
            "partial_blinded": False,
            "blinded_remedies": list(BLINDING_REMEDIES),
            "unspent_budget_s": float(share_cpu_s if share_cpu_s is not None else (args.max_time or 0)),
            "artifacts": [],
            "telemetry": merge_telemetry([], build_s=0.0),
        }

    workers = _facade_attr("resolve_workers", resolve_workers)(args.workers)
    if str(args.workers).strip().lower() == "auto" and share_cpu_s is not None and share_cpu_s > 0:
        workers = max(1, min(workers, max(1, share_cpu_s // MIN_FUZZ_WALL_S)))
    jobs = args.jobs if args.jobs else workers
    max_time = campaign_wall_time(args.max_time, share_cpu_s, workers)
    sizing = {
        "workers": workers,
        "jobs": jobs,
        "max_time": max_time,
        "fuzz_budget_cpu_s": share_cpu_s,
        "rss_limit_mb": FUZZ_RSS_LIMIT_MB,
        "per_input_timeout": args.per_input_timeout,
    }
    dict_file, dict_info = resolve_campaign_dictionary(
        args.dict,
        eff_sources,
        args.module,
        args.corpus_dir,
        auto=not getattr(args, "no_auto_dict", False),
        cppflags=args.cppflags,
    )
    skippable = dispatch_skippable_cases(eff_sources, n_cases) if n_cases is not None else None
    runtime_skip = bool(
        n_cases is not None
        and n_cases <= DISPATCH_RUNTIME_SKIP_MAX_CASES
        and (harness_supports_runtime_skip_cases(eff_sources) if eff_sources else True)
    )
    single_process: dict[str, str] = {}

    def _campaign(binary: Path, seconds: int, fork: bool, *, extra_env: dict[str, str] | None = None) -> dict:
        run = _facade_attr("run_fuzz_campaign", run_fuzz_campaign)(
            binary,
            args.corpus_dir,
            args.artifacts_dir,
            seconds,
            dict_file,
            args.per_input_timeout,
            extra_corpus=args.extra_corpus,
            jobs=jobs,
            workers=workers,
            fork=fork,
            extra_env=extra_env,
            single_process_reason=single_process.get("reason"),
            profile=prof,
            dispatch_cases=n_cases,
            dispatch_selector=selector,
        )
        if run.get("single_process_reason") and "reason" not in single_process:
            single_process["reason"] = str(run["single_process_reason"])
        return run

    def _no_rebuild(mask: int) -> tuple[Path | None, dict]:
        return None, {"compile": {"returncode": 1, "log_tail": "P7f: no compilation inside eacsl-fuzz lease"}}

    fuzz = run_campaign_rounds(
        eacsl_binary,
        max_time,
        campaign=_campaign,
        rebuild=_no_rebuild,
        n_cases=n_cases,
        keep_going=not args.stop_on_first_crash,
        skippable=skippable,
        runtime_skip=runtime_skip,
        selector=selector,
        workers=workers,
        initial_skipped=pre_skipped,
        explore_judge=True,
        build_s=0.0,
        smoke_skipped_cases=smoke_skipped,
    )
    for art in fuzz.get("artifacts") or []:
        art["engine"] = "eacsl"
        art["discovering_step"] = "eacsl_fuzz"
    res: dict[str, Any] = {
        "mode": "eacsl-fuzz",
        "module": args.module,
        "sources": eff_sources,
        "engine_used": "eacsl",
        "discovering_step": "eacsl_fuzz",
        "binary": str(eacsl_binary),
        "smoke_skipped_cases": smoke_skipped,
        "judge_skipped_cases": judge_skipped,
        "dictionary": dict_info,
        "sizing": sizing,
        **fuzz,
    }
    res.setdefault("blinded_cases", [])
    res.setdefault("partial_blinded", False)
    return res


def _run_campaign_mode(args) -> dict:
    profile = str(getattr(args, "profile", "standard") or "standard").strip().lower()
    smoke_skipped = load_smoke_skipped_cases(getattr(args, "smoke_report", None))
    eff_sources = _sources_for_mode(args)
    build_json_path: Path | None = getattr(args, "build_json", None)

    workers = _facade_attr("resolve_workers", resolve_workers)(args.workers)
    effective_budget = explore_budget_cpu_s(args.fuzz_budget, profile) if args.fuzz_budget is not None else None
    if str(args.workers).strip().lower() == "auto" and effective_budget is not None and effective_budget > 0:
        workers = max(1, min(workers, max(1, effective_budget // MIN_FUZZ_WALL_S)))
    jobs = args.jobs if args.jobs else workers
    effective_max_time = args.max_time
    if effective_max_time is not None and args.fuzz_budget is None and profile == "deep":
        effective_max_time = max(1, (effective_max_time * 4) // 5)
    max_time = campaign_wall_time(effective_max_time, effective_budget, workers)
    sizing = {
        "workers": workers,
        "jobs": jobs,
        "max_time": max_time,
        "fuzz_budget_cpu_s": effective_budget,
        "rss_limit_mb": FUZZ_RSS_LIMIT_MB,
        "per_input_timeout": args.per_input_timeout,
    }
    req_mem = fuzz_required_memory_mb(workers)
    mem_limit = _facade_attr("enforced_memory_mb", enforced_memory_mb)()
    if mem_limit is not None and mem_limit < req_mem:
        note = (
            f"this job may use {mem_limit} MiB, but LibFuzzer needs at least {req_mem} MiB "
            f"({FUZZ_WORKER_OVERHEAD_MB} MiB overhead plus {workers} worker(s) at "
            f"{int(FUZZ_RSS_LIMIT_MB * 1.25)} MiB each for the fixed {FUZZ_RSS_LIMIT_MB} MiB -rss_limit_mb)"
        )
        return {
            "mode": "campaign",
            "module": args.module,
            "sources": eff_sources,
            "status": "insufficient_memory",
            "reason": "insufficient_memory",
            "error_summary": [note],
            "memory_limit_mb": mem_limit,
            "min_memory_mb": req_mem,
            "returncode": None,
            "timed_out": False,
            "artifacts": [],
            "new_A2_artifacts": [],
            "log_tail": note,
            "sizing": {**sizing, "memory_limit_mb": mem_limit},
        }
    use_cache = not getattr(args, "no_cache", False)

    # P2a Explore mode under --engine auto (or --engine sanitizers):
    # executes ASan+UBSan using the pre-built .san binary (or compiled sanitizer binary when
    # --build-json is omitted), setting discovering_step = "explore", with 100% budget (quick/standard)
    # or 4/5 budget (deep). E-ACSL judging runs in the standalone `judge` subcommand.
    if args.engine in ("auto", "sanitizers"):
        return _run_explore_campaign_mode(
            args,
            eff_sources=eff_sources,
            build_json_path=build_json_path,
            smoke_skipped=smoke_skipped,
            profile=profile,
            workers=workers,
            jobs=jobs,
            max_time=max_time,
            effective_budget=effective_budget,
            sizing=sizing,
            use_cache=use_cache,
        )

    build_t0 = time.monotonic()
    build = fuzz_build.build_module_binary(eff_sources, args.out_bin, **_build_options(args))
    build_s = max(0.0, time.monotonic() - build_t0)
    comp = build["compile"]
    engine_used = build["engine_used"]
    res: dict = {"mode": "campaign", "module": args.module}
    if comp["returncode"] != 0:
        res.update({"status": "compile_error", "engine_used": engine_used, "compile": comp})
    else:
        attribution_builder = None
        if engine_used == "eacsl" and not args.no_attribution_replay:
            attribution_builder = fuzz_build._sanitizer_attribution_builder(
                build.get("sources") or eff_sources, args.out_bin, args.cppflags, args.ldflags, use_cache=use_cache
            )

        warm_started = cache.warm_start_corpus(args.module, args.corpus_dir) if (args.module and use_cache) else 0
        dict_file, dict_info = resolve_campaign_dictionary(
            args.dict,
            eff_sources,
            args.module,
            args.corpus_dir,
            auto=not getattr(args, "no_auto_dict", False),
            cppflags=args.cppflags,
        )

        n_cases = dispatch_case_count(eff_sources)
        selector = dispatch_selector(eff_sources) or DISPATCH_SELECTOR_MODULO
        skippable = dispatch_skippable_cases(eff_sources, n_cases) if n_cases is not None else None
        harness_runtime_skip = bool(
            n_cases is not None
            and n_cases <= DISPATCH_RUNTIME_SKIP_MAX_CASES
            and harness_supports_runtime_skip_cases(eff_sources)
        )

        def _engine_campaign(engine: str, binary: Path, seconds: int, eng_build_s: float = 0.0) -> dict:
            attribution = attribution_builder if engine == "eacsl" else None
            # The harness reads the skip set with getenv(); in an E-ACSL build the runtime's
            # argv/environ setup leaves `environ` empty unless the `environ_keep` shim is linked
            # (-Wl,--wrap=__e_acsl_memory_init). Without it, skip with rebuilds as for an older harness.
            shim = (comp.get("environ_keep") or {}).get("status") if engine == "eacsl" else None
            runtime_skip = harness_runtime_skip and (engine != "eacsl" or shim == "built")

            # Once a round ran in one process (run_fuzz_campaign), every later round of this engine does too.
            single_process: dict[str, str] = {}

            def _campaign(binary: Path, seconds: int, fork: bool, *, extra_env: dict[str, str] | None = None) -> dict:
                run = _facade_attr("run_fuzz_campaign", run_fuzz_campaign)(
                    binary,
                    args.corpus_dir,
                    args.artifacts_dir,
                    seconds,
                    dict_file,
                    args.per_input_timeout,
                    extra_corpus=args.extra_corpus,
                    attribution_builder=attribution,
                    jobs=jobs,
                    workers=workers,
                    fork=fork,
                    extra_env=extra_env,
                    single_process_reason=single_process.get("reason"),
                    profile=profile,
                    dispatch_cases=n_cases,
                    dispatch_selector=selector,
                )
                if run.get("single_process_reason") and "reason" not in single_process:
                    single_process["reason"] = str(run["single_process_reason"])
                return run

            def _rebuild(mask: int) -> tuple[Path | None, dict]:
                opts = _build_options(args)
                # Same engine as the round before, so every round checks the same properties.
                opts["engine"] = engine
                opts["use_cache"] = False
                opts["cppflags"] = f"{opts['cppflags'] or ''} {dispatch_skip_cppflags(mask)}".strip()
                skip_bin = (
                    args.out_json.parent
                    / f".skip_{args.out_bin.name}"
                    / f"{args.out_bin.stem}_skip{args.out_bin.suffix}"
                )
                rebuilt = fuzz_build.build_module_binary(eff_sources, skip_bin, **opts)
                ok = rebuilt["compile"]["returncode"] == 0 and rebuilt["engine_used"] == engine
                return (Path(rebuilt["compile"]["binary"]) if ok else None), rebuilt

            out = run_campaign_rounds(
                binary,
                seconds,
                campaign=_campaign,
                rebuild=_rebuild,
                n_cases=n_cases,
                keep_going=not args.stop_on_first_crash,
                skippable=skippable,
                runtime_skip=runtime_skip,
                selector=selector,
                workers=workers,
                initial_skipped=smoke_skipped or None,
                explore_judge=True,
                build_s=eng_build_s,
                smoke_skipped_cases=smoke_skipped or None,
            )
            if harness_runtime_skip and not runtime_skip and isinstance(out.get("keep_going"), dict):
                out["keep_going"]["runtime_skip_unavailable"] = (
                    f"E-ACSL environ shim {shim or 'not built'}: getenv() would not see FRAMAC_FUZZ_SKIP_CASES, "
                    "so skipped cases are rebuilt out with -DFRAMAC_FUZZ_SKIP_CASES"
                )
            for art in out.get("artifacts") or []:
                art["engine"] = engine
            return out

        # `auto` with a working E-ACSL build fuzzes with both engines, half the time each: ASan+UBSan
        # first (faster, and it catches what E-ACSL does not check, such as heap-use-after-free on a reused block), then
        # E-ACSL on the grown corpus, which replays every corpus input under its contract checks.
        second = None
        san_build_s = 0.0
        if args.engine == "auto" and engine_used == "eacsl":
            st0 = time.monotonic()
            san = fuzz_build.build_module_binary(
                eff_sources, args.out_bin, **{**_build_options(args), "engine": "sanitizers"}
            )
            san_build_s = max(0.0, time.monotonic() - st0)
            if san["compile"]["returncode"] == 0 and san["engine_used"] == "sanitizers":
                second = san
            else:
                res["dual_engine_skipped"] = "sanitizer build failed"
        if second is None:
            fuzz = _engine_campaign(engine_used, Path(comp["binary"]), max_time, eng_build_s=build_s)
            res.update({"sources": eff_sources, "engine_used": engine_used, "compile": comp, **fuzz})
        else:
            share = max(MIN_FUZZ_WALL_S, max_time // 2)
            runs = {
                "sanitizers": _engine_campaign(
                    "sanitizers", Path(second["compile"]["binary"]), share, eng_build_s=san_build_s
                ),
                "eacsl": _engine_campaign("eacsl", Path(comp["binary"]), share, eng_build_s=build_s),
            }
            fuzz = merge_engine_campaigns(runs)
            res.update({"sources": eff_sources, "engine_used": DUAL_ENGINE, "compile": comp, **fuzz})
            res["sanitizer_compile"] = second["compile"]
        published = (
            cache.publish_corpus(args.module, args.corpus_dir)
            if args.module and use_cache and fuzz.get("status") != "insufficient_memory"
            else 0
        )
        res["dictionary"] = dict_info
        if warm_started or published:
            res["corpus_cache"] = {"warm_started": warm_started, "published": published}
        if engine_used == "eacsl" and comp.get("reduced_checks"):
            res["reduced_checks"] = comp["reduced_checks"]
        if smoke_skipped:
            res["smoke_skipped_cases"] = smoke_skipped
    res["sizing"] = sizing
    if build["engine_fallback_reason"]:
        res["engine_fallback_reason"] = build["engine_fallback_reason"]
    if build["eacsl_compile_attempt"] is not None:
        res["eacsl_compile_attempt"] = build["eacsl_compile_attempt"]
    if build.get("link_repair"):
        res["link_repair"] = build["link_repair"]
    if build.get("attempts"):
        res["build_attempts"] = build["attempts"]
    note_security_props(res, build_security_props(build))
    induced = harness_induced_failures(res.get("artifacts"))
    if induced:
        res["security_props_harness_induced"] = induced
        for item in induced:
            print(
                f"security props [{args.module or 'module'}]: harness-induced: {item['property']} failed in "
                f"{item['function']}, called by harness function {item['caller']} ({item['artifact']}): "
                "not a candidate against the target",
                file=sys.stderr,
            )
    res["diagnostic_hints"] = derive_eacsl_diagnostic_hints(res)
    return res


def _run_explore_campaign_mode(
    args,
    *,
    eff_sources: list[str],
    build_json_path: Path | None,
    smoke_skipped: list[int],
    profile: str,
    workers: int,
    jobs: int,
    max_time: int,
    effective_budget: int | None,
    sizing: dict[str, Any],
    use_cache: bool,
) -> dict[str, Any]:
    """
    P2a Explore mode under `FRAMAC_FUZZ_EXPLORE_JUDGE`:
    Resolves the pre-built `.san` binary via `fuzz_build.resolve_prebuilt_binary(build_json, "sanitizers")`
    (falling back to `.e-acsl` if sanitizers failed, or compiling sanitizers when `--build-json` is absent),
    runs optional P6a floor pass + P6b shared pass with per-case blinding and smoke-quarantined skips,
    and stamps `discovering_step = "explore"`.
    """
    build_s = 0.0
    build_doc: dict[str, Any] | None = None
    compile_rec: dict[str, Any] | None = None
    engine_used = "sanitizers"
    binary_path: Path | None = None
    dual_skipped_note: str | None = None

    if build_json_path is not None:
        build_doc = _load_json_dict_optional(build_json_path)
        try:
            binary_path = fuzz_build.resolve_prebuilt_binary(build_json_path, "sanitizers")
            engine_used = "sanitizers"
        except PrebuiltBinaryError as san_exc:
            if args.engine == "auto":
                try:
                    binary_path = fuzz_build.resolve_prebuilt_binary(build_json_path, "eacsl")
                    engine_used = "eacsl"
                    dual_skipped_note = f"sanitizer prebuilt binary unavailable ({san_exc})"
                except PrebuiltBinaryError as eacsl_exc:
                    return {
                        "mode": "campaign",
                        "module": args.module,
                        "sources": eff_sources,
                        "status": "compile_error",
                        "engine_used": "sanitizers",
                        "discovering_step": "explore",
                        "reason": str(eacsl_exc),
                        "smoke_skipped_cases": smoke_skipped,
                        "blinded_cases": [],
                        "partial_blinded": False,
                        "artifacts": [],
                        "sizing": sizing,
                        "telemetry": merge_telemetry([], build_s=0.0),
                    }
            else:
                return {
                    "mode": "campaign",
                    "module": args.module,
                    "sources": eff_sources,
                    "status": "compile_error",
                    "engine_used": "sanitizers",
                    "discovering_step": "explore",
                    "reason": str(san_exc),
                    "smoke_skipped_cases": smoke_skipped,
                    "blinded_cases": [],
                    "partial_blinded": False,
                    "artifacts": [],
                    "sizing": sizing,
                    "telemetry": merge_telemetry([], build_s=0.0),
                }
        if isinstance(build_doc, dict):
            compile_rec = (
                build_doc.get("sanitizer_compile")
                if engine_used == "sanitizers" and isinstance(build_doc.get("sanitizer_compile"), dict)
                else build_doc.get("compile")
            )
    else:
        build_t0 = time.monotonic()
        opts = {**_build_options(args), "engine": "sanitizers"}
        build = fuzz_build.build_module_binary(eff_sources, args.out_bin, **opts)
        build_s = max(0.0, time.monotonic() - build_t0)
        compile_rec = build["compile"]
        assert compile_rec is not None
        engine_used = build["engine_used"]
        if compile_rec["returncode"] != 0 and args.engine == "auto":
            et0 = time.monotonic()
            eb = fuzz_build.build_module_binary(
                eff_sources, args.out_bin, **{**_build_options(args), "engine": "eacsl"}
            )
            build_s += max(0.0, time.monotonic() - et0)
            if eb["compile"]["returncode"] == 0:
                compile_rec = eb["compile"]
                assert compile_rec is not None
                engine_used = "eacsl"
                dual_skipped_note = "sanitizer build failed"
        if compile_rec["returncode"] != 0:
            return {
                "mode": "campaign",
                "module": args.module,
                "sources": eff_sources,
                "status": "compile_error",
                "engine_used": engine_used,
                "discovering_step": "explore",
                "compile": compile_rec,
                "smoke_skipped_cases": smoke_skipped,
                "blinded_cases": [],
                "partial_blinded": False,
                "artifacts": [],
                "sizing": sizing,
                "telemetry": merge_telemetry([], build_s=build_s),
            }
        binary_path = Path(str(compile_rec["binary"]))

    assert binary_path is not None
    warm_started = cache.warm_start_corpus(args.module, args.corpus_dir) if (args.module and use_cache) else 0
    dict_file, dict_info = resolve_campaign_dictionary(
        args.dict,
        eff_sources,
        args.module,
        args.corpus_dir,
        auto=not getattr(args, "no_auto_dict", False),
        cppflags=args.cppflags,
    )

    n_cases = dispatch_case_count(eff_sources) if eff_sources else None
    selector = (dispatch_selector(eff_sources) if eff_sources else None) or DISPATCH_SELECTOR_MODULO
    skippable = dispatch_skippable_cases(eff_sources, n_cases) if (eff_sources and n_cases is not None) else n_cases
    runtime_skip = bool(
        n_cases is not None
        and n_cases <= DISPATCH_RUNTIME_SKIP_MAX_CASES
        and (harness_supports_runtime_skip_cases(eff_sources) if eff_sources else True)
    )
    supports_only = harness_supports_only_case(eff_sources) if eff_sources else True

    floor_result: dict[str, Any] | None = None
    floor_artifacts: list[dict[str, Any]] = []
    pre_blinded: list[dict[str, Any]] = []
    shared_initial_skipped: list[int] = list(smoke_skipped)
    eff_workers = workers
    eff_jobs = jobs
    eff_max_time = max_time

    single_process: dict[str, str] = {}
    attribution_builder = None
    if engine_used == "eacsl" and not args.no_attribution_replay:
        attribution_builder = fuzz_build._sanitizer_attribution_builder(
            eff_sources, args.out_bin, args.cppflags, args.ldflags, use_cache=use_cache
        )

    if (
        n_cases is not None
        and n_cases > 0
        and not args.stop_on_first_crash
        and not getattr(args, "no_floor_pass", False)
    ):
        floor_result = run_floor_pass(
            binary_path,
            args.corpus_dir,
            args.artifacts_dir,
            n_cases=n_cases,
            selector=selector,
            supports_only_case=supports_only,
            profile=profile,
            extra_corpus=args.extra_corpus,
            smoke_skipped=smoke_skipped,
            dict_file=dict_file,
            per_input_timeout=args.per_input_timeout,
            module=args.module,
            single_process=single_process,
        )
        floor_artifacts = list(floor_result.get("artifacts") or [])
        pre_blinded = list(floor_result.get("blinded_cases") or [])
        shared_initial_skipped = sorted(set(shared_initial_skipped) | set(floor_result.get("skip_for_shared") or []))
        peak_mb = floor_result.get("peak_per_worker_mb")
        if peak_mb is not None and str(args.workers).strip().lower() == "auto":
            sized_workers = resources.fuzz_workers_from_rss(peak_rss_mb=float(peak_mb))
            if effective_budget is not None and effective_budget > 0:
                sized_workers = max(1, min(sized_workers, max(1, effective_budget // MIN_FUZZ_WALL_S)))
            eff_workers = sized_workers
            eff_jobs = args.jobs if args.jobs else eff_workers
            eff_max_time = campaign_wall_time(
                args.max_time if (args.max_time is None or profile != "deep") else max(1, (args.max_time * 4) // 5),
                effective_budget,
                eff_workers,
            )
            sizing["workers"] = eff_workers
            sizing["jobs"] = eff_jobs
            sizing["max_time"] = eff_max_time
            sizing["peak_per_worker_mb"] = peak_mb

    def _campaign(binary: Path, seconds: int, fork: bool, *, extra_env: dict[str, str] | None = None) -> dict:
        run = _facade_attr("run_fuzz_campaign", run_fuzz_campaign)(
            binary,
            args.corpus_dir,
            args.artifacts_dir,
            seconds,
            dict_file,
            args.per_input_timeout,
            extra_corpus=args.extra_corpus,
            attribution_builder=attribution_builder,
            jobs=eff_jobs,
            workers=eff_workers,
            fork=fork,
            extra_env=extra_env,
            single_process_reason=single_process.get("reason"),
            profile=profile,
            dispatch_cases=n_cases,
            dispatch_selector=selector,
        )
        if run.get("single_process_reason") and "reason" not in single_process:
            single_process["reason"] = str(run["single_process_reason"])
        return run

    def _rebuild(mask: int) -> tuple[Path | None, dict]:
        if build_json_path is not None:
            return None, {"compile": {"returncode": 1, "log_tail": "P7f: no compilation inside explore fuzz lease"}}
        opts = {**_build_options(args), "engine": engine_used, "use_cache": False}
        opts["cppflags"] = f"{opts['cppflags'] or ''} {dispatch_skip_cppflags(mask)}".strip()
        skip_bin = (
            args.out_json.parent / f".skip_{args.out_bin.name}" / f"{args.out_bin.stem}_skip{args.out_bin.suffix}"
        )
        rebuilt = fuzz_build.build_module_binary(eff_sources, skip_bin, **opts)
        ok = rebuilt["compile"]["returncode"] == 0 and rebuilt["engine_used"] == engine_used
        return (Path(rebuilt["compile"]["binary"]) if ok else None), rebuilt

    shared_t0 = time.monotonic()
    fuzz = run_campaign_rounds(
        binary_path,
        eff_max_time,
        campaign=_campaign,
        rebuild=_rebuild,
        n_cases=n_cases,
        keep_going=not args.stop_on_first_crash,
        skippable=skippable,
        runtime_skip=runtime_skip,
        selector=selector,
        workers=eff_workers,
        initial_skipped=shared_initial_skipped,
        explore_judge=True,
        build_s=build_s,
        pre_blinded_cases=pre_blinded,
        smoke_skipped_cases=smoke_skipped,
    )
    shared_s = max(0.0, time.monotonic() - shared_t0)

    # Merge floor pass artifacts + shared pass artifacts cleanly.
    all_arts: list[dict[str, Any]] = []
    seen_art_keys: set[str] = set()
    for a in [*floor_artifacts, *(fuzz.get("artifacts") or [])]:
        key = str(a.get("sha256") or a.get("artifact") or "")
        if key not in seen_art_keys:
            seen_art_keys.add(key)
            all_arts.append(a)
    merged_arts, extra_dups = _collapse_duplicate_artifacts(all_arts)
    for art in merged_arts:
        art["engine"] = engine_used
        art["discovering_step"] = "explore"
    fuzz["artifacts"] = merged_arts
    if extra_dups:
        omitted = dict(fuzz.get("artifacts_omitted") or {})
        omitted["duplicates"] = omitted.get("duplicates", 0) + extra_dups
        fuzz["artifacts_omitted"] = omitted
    if floor_artifacts and fuzz.get("status") == "clean":
        fuzz["status"] = classify_campaign(0, False, merged_arts)

    tels = [floor_result.get("telemetry") if floor_result else None, fuzz.get("telemetry")]
    fuzz["telemetry"] = merge_telemetry(
        tels,
        build_s=build_s,
        floor_s=floor_result.get("floor_s") if floor_result else None,
        shared_s=shared_s,
    )

    published = (
        cache.publish_corpus(args.module, args.corpus_dir)
        if args.module and use_cache and fuzz.get("status") != "insufficient_memory"
        else 0
    )
    res: dict[str, Any] = {
        "mode": "campaign",
        "module": args.module,
        "sources": eff_sources,
        "engine_used": engine_used,
        "discovering_step": "explore",
        "binary": str(binary_path),
        "smoke_skipped_cases": smoke_skipped,
        "dictionary": dict_info,
        "sizing": sizing,
        **fuzz,
    }
    res.setdefault("blinded_cases", [])
    res.setdefault("partial_blinded", False)
    if compile_rec is not None:
        res["compile"] = compile_rec
        if engine_used == "eacsl" and compile_rec.get("reduced_checks"):
            res["reduced_checks"] = compile_rec["reduced_checks"]
    if dual_skipped_note is not None:
        res["dual_engine_skipped"] = dual_skipped_note
    if floor_result is not None:
        res["floor_pass"] = {
            "cases": floor_result["cases"],
            "peak_per_worker_mb": floor_result["peak_per_worker_mb"],
            "floor_s": floor_result["floor_s"],
        }
    if warm_started or published:
        res["corpus_cache"] = {"warm_started": warm_started, "published": published}
    res["diagnostic_hints"] = derive_eacsl_diagnostic_hints(res)
    return res
