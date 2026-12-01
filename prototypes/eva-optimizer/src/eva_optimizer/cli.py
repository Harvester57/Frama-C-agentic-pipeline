"""Thin CLI entry point for the standalone Frama-C Eva per-function precision optimizer."""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from eva_optimizer.hotspots import build_hotspot_profile, fold_flamegraph_stream, parse_show_perf
from eva_optimizer.pareto import (
    generate_ladder_configs,
    generate_ruleh_configs,
    generate_single_global_knob_configs,
)


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _write_json(path: Path | None, payload: Any) -> None:
    rendered = json.dumps(payload, indent=2, sort_keys=False) + "\n"
    if path is None:
        sys.stdout.write(rendered)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(rendered)


def _lazy_import(module_name: str, feature_label: str) -> Any | None:
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError as exc:
        if exc.name == module_name or (exc.name and module_name.startswith(exc.name + ".")):
            sys.stderr.write(
                f"error: {feature_label} is not available yet (module {module_name!r} is not installed/merged).\n"
            )
            return None
        raise


def _cmd_baseline(args: argparse.Namespace) -> int:
    mod = _lazy_import("eva_optimizer.collect_step0", "Step 0 baseline collection")
    if mod is None:
        return 2
    entry = getattr(mod, "main", None)
    if not callable(entry):
        sys.stderr.write("error: eva_optimizer.collect_step0 does not expose main(argv).\n")
        return 2
    return int(entry(list(args.extra_args)))


def _cmd_profile(args: argparse.Namespace) -> int:
    p1_trial = _read_json(args.p1_trial)
    p_hi_trial = _read_json(args.p_hi_trial) if args.p_hi_trial else p1_trial

    if args.ast_functions:
        ast_data = _read_json(args.ast_functions)
        ast_defined_functions = (
            list(ast_data) if isinstance(ast_data, list) else list(ast_data.get("ast_defined_functions", []))
        )
    else:
        metrics = p1_trial.get("metrics") or {}
        reached = metrics.get("reached_stmts_by_fn") or {}
        ast_defined_functions = sorted(reached.keys())

    self_shares: dict[str, float] = {}
    incl_shares: dict[str, float] = {}
    if args.flamegraph is not None:
        with args.flamegraph.open("r", encoding="utf-8", errors="replace") as handle:
            self_shares, incl_shares = fold_flamegraph_stream(
                handle, ast_defined_functions=ast_defined_functions or None
            )
    elif args.show_perf is not None:
        perf_text = args.show_perf.read_text(encoding="utf-8", errors="replace")
        self_shares, incl_shares = parse_show_perf(perf_text, ast_defined_functions=ast_defined_functions or None)

    dive_json = _read_json(args.dive_json) if args.dive_json is not None else None
    call_graph = _read_json(args.call_graph) if args.call_graph is not None else None

    profile = build_hotspot_profile(
        target=args.target,
        p1_trial=p1_trial,
        p_hi_trial=p_hi_trial,
        p_hi_precision=args.p_hi_precision,
        ast_defined_functions=ast_defined_functions,
        entry_fn=args.entry_fn,
        self_time_share_by_fn=self_shares,
        inclusive_time_share_by_fn=incl_shares,
        dive_json=dive_json,
        dive_status=args.dive_status,
        call_graph=call_graph,
    )
    _write_json(args.out, profile)
    return 0


def _cmd_ruleh(args: argparse.Namespace) -> int:
    hotspot_profile = _read_json(args.profile)
    call_graph = _read_json(args.call_graph) if args.call_graph is not None else None
    p_hi_precision = (
        args.p_hi_precision if args.p_hi_precision is not None else int(hotspot_profile.get("p_hi_precision", 4))
    )

    configs: dict[str, dict[str, Any]] = generate_ruleh_configs(
        hotspot_profile,
        p_hi_precision=p_hi_precision,
        p2_cpu_time_s=args.p2_cpu_time_s,
        call_graph=call_graph,
    )
    if args.include_single_knob:
        configs.update(generate_single_global_knob_configs())
    if args.include_ladder:
        configs.update(generate_ladder_configs(hotspot_profile, top_k_perfn=args.top_k_perfn))

    _write_json(args.out, configs)
    return 0


def _cmd_optimize(args: argparse.Namespace) -> int:
    module_name = "eva_optimizer.search_optuna" if args.backend == "optuna" else "eva_optimizer.search_bandit"
    mod = _lazy_import(module_name, f"Wave 1 optimization backend ({args.backend})")
    if mod is None:
        return 2
    entry = getattr(mod, "main", None)
    if not callable(entry):
        sys.stderr.write(f"error: {module_name} does not expose main(argv).\n")
        return 2
    return int(entry(list(args.extra_args)))


def _cmd_ablate(args: argparse.Namespace) -> int:
    mod = _lazy_import("eva_optimizer.ablate", "Wave 2 fixpoint 1-minimal ablation")
    if mod is None:
        return 2
    entry = getattr(mod, "main", None)
    if not callable(entry):
        sys.stderr.write("error: eva_optimizer.ablate does not expose main(argv).\n")
        return 2
    return int(entry(list(args.extra_args)))


def _cmd_replay(args: argparse.Namespace) -> int:
    mod = _lazy_import("eva_optimizer.ablate", "Wave 2 cold-vs-cold replay verification")
    if mod is None:
        return 2
    entry = getattr(mod, "replay_main", None) or getattr(mod, "main", None)
    if not callable(entry):
        sys.stderr.write("error: eva_optimizer.ablate does not expose replay_main(argv) or main(argv).\n")
        return 2
    return int(entry(list(args.extra_args)))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="eva-optimizer",
        description="Per-function Frama-C Eva precision optimizer prototype CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_base = sub.add_parser("baseline", help="Run Step 0 baseline sweep via collect_step0.")
    p_base.add_argument("extra_args", nargs=argparse.REMAINDER, help="Arguments forwarded to collect_step0.")
    p_base.set_defaults(handler=_cmd_baseline)

    p_prof = sub.add_parser("profile", help="Build Contract C hotspot_profile.json from Stage 1 artifacts.")
    p_prof.add_argument("--target", required=True, help="Target slug.")
    p_prof.add_argument("--entry-fn", required=True, help="Analysis entry function.")
    p_prof.add_argument("--p1-trial", type=Path, required=True, help="Path to P1 Contract B trial JSON.")
    p_prof.add_argument("--p-hi-trial", type=Path, default=None, help="Path to P_hi Contract B trial JSON.")
    p_prof.add_argument("--p-hi-precision", type=int, default=4, help="Global precision level of P_hi trial.")
    p_prof.add_argument("--ast-functions", type=Path, default=None, help="Path to JSON list of AST-defined functions.")
    p_prof.add_argument("--show-perf", type=Path, default=None, help="Path to `-eva-show-perf` log text.")
    p_prof.add_argument("--flamegraph", type=Path, default=None, help="Path to raw `-eva-flamegraph` text file.")
    p_prof.add_argument("--dive-json", type=Path, default=None, help="Path to `-dive-output-json` file.")
    p_prof.add_argument("--dive-status", default="ok", help="Dive run status (default: ok).")
    p_prof.add_argument(
        "--call-graph", type=Path, default=None, help="Path to call-graph JSON mapping caller -> callees."
    )
    p_prof.add_argument("--out", type=Path, default=None, help="Output JSON path (stdout if omitted).")
    p_prof.set_defaults(handler=_cmd_profile)

    p_ruleh = sub.add_parser("ruleh", help="Generate zero-search RuleH (and optional ladder) Contract A configs.")
    p_ruleh.add_argument("--profile", type=Path, required=True, help="Path to Contract C hotspot_profile.json.")
    p_ruleh.add_argument("--p-hi-precision", type=int, default=None, help="Override P_hi precision for RuleH-Throttle.")
    p_ruleh.add_argument("--p2-cpu-time-s", type=float, default=0.0, help="Measured P2 CPU time in seconds.")
    p_ruleh.add_argument(
        "--call-graph", type=Path, default=None, help="Optional call-graph JSON for split-return callees."
    )
    p_ruleh.add_argument("--include-single-knob", action="store_true", help="Also emit P2 single-global-knob configs.")
    p_ruleh.add_argument("--include-ladder", action="store_true", help="Also emit eva_tuning-style ladder configs.")
    p_ruleh.add_argument("--top-k-perfn", type=int, default=8, help="Function count for ladder_perfn.")
    p_ruleh.add_argument("--out", type=Path, default=None, help="Output JSON path (stdout if omitted).")
    p_ruleh.set_defaults(handler=_cmd_ruleh)

    p_opt = sub.add_parser("optimize", help="Run Wave 1 multi-objective search backend (bandit or optuna).")
    p_opt.add_argument("--backend", choices=("bandit", "optuna"), default="bandit", help="Search backend to invoke.")
    p_opt.add_argument("extra_args", nargs=argparse.REMAINDER, help="Arguments forwarded to the backend.")
    p_opt.set_defaults(handler=_cmd_optimize)

    p_abl = sub.add_parser("ablate", help="Run Wave 2 fixpoint 1-minimal flag ablation.")
    p_abl.add_argument("extra_args", nargs=argparse.REMAINDER, help="Arguments forwarded to ablate.")
    p_abl.set_defaults(handler=_cmd_ablate)

    p_rep = sub.add_parser("replay", help="Run Wave 2 cold-vs-cold replay verification.")
    p_rep.add_argument("extra_args", nargs=argparse.REMAINDER, help="Arguments forwarded to replay.")
    p_rep.set_defaults(handler=_cmd_replay)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    handler = args.handler
    return int(handler(args))


if __name__ == "__main__":
    sys.exit(main())
