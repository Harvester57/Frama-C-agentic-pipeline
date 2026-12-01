"""Stage 1 profiling, streaming flamegraph folding, Dive origin ranking, and candidate selection."""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict, deque
from collections.abc import Iterable
from typing import Any

SCHEMA_VERSION = 1
MAX_BOOST_CANDIDATES = 6
MAX_THROTTLE_CANDIDATES = 3
MIN_THROTTLE_SELF_SHARE = 0.10
MIN_THROTTLE_INCLUSIVE_SHARE = 0.15

_NEVER_THROTTLE_NAMES: frozenset[str] = frozenset({"main", "eva_main"})
_LIBC_BUILTIN_PREFIXES: tuple[str, ...] = ("Frama_C_", "__fc_", "__builtin_")
_C_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

# Frama-C 34 `-eva-show-perf` patterns:
#   * main: executed: 1x total: 0.003s
#     | mid 1x 0.002s (65.3%) | self: 0.001s (34.7%)
_SHOW_PERF_FN_RE = re.compile(
    r"^\s*\*\s+([A-Za-z_][A-Za-z0-9_]*):\s+executed:\s+\d+x\s+total:\s+([0-9]+(?:\.[0-9]+)?(?:ms|s|m[0-9]+(?:\.[0-9]+)?s)?)\s*$"
)
_SHOW_PERF_SELF_RE = re.compile(
    r"\bself:\s+([0-9]+(?:\.[0-9]+)?(?:ms|s|m[0-9]+(?:\.[0-9]+)?s)?)(?:\s*\(([0-9]+(?:\.[0-9]+)?)%\))?"
)
_SHOW_PERF_CALLEE_RE = re.compile(
    r"\|\s+([A-Za-z_][A-Za-z0-9_]*)\s+\d+x\s+([0-9]+(?:\.[0-9]+)?(?:ms|s|m[0-9]+(?:\.[0-9]+)?s)?)\s*\("
)
_MIN_SEC_RE = re.compile(r"^([0-9]+)m([0-9]+(?:\.[0-9]+)?)s$")

_WIDE_RANGE_VALUES: frozenset[str] = frozenset({"wide", "garbled", "imprecise", "top", "huge", "large", "unknown"})
_TAINTED_VALUES: frozenset[str] = frozenset({"direct", "indirect", "tainted", "true"})


def _is_libc_or_builtin(fn: str) -> bool:
    return fn.startswith(_LIBC_BUILTIN_PREFIXES)


def _parse_duration_s(token: str) -> float:
    raw = token.strip()
    if raw.endswith("ms"):
        return float(raw[:-2]) / 1000.0
    m = _MIN_SEC_RE.match(raw)
    if m:
        return int(m.group(1)) * 60.0 + float(m.group(2))
    if raw.endswith("s"):
        return float(raw[:-1])
    return float(raw)


def _clamp_share(value: float) -> float:
    if not math.isfinite(value) or value <= 0.0:
        return 0.0
    return round(min(1.0, value), 6)


def _obligation_key_function(key: str) -> str | None:
    """Extract function name from Contract B key `path#line#function#kind#property`."""
    parts = key.split("#", 4)
    if len(parts) < 3:
        return None
    fn = parts[2].strip()
    return fn if fn else None


def _alarm_counts_from_trial(trial: dict[str, Any], ast_set: set[str] | None = None) -> dict[str, int]:
    obligations = trial.get("obligations") or {}
    counts: Counter[str] = Counter()
    unknown_keys = obligations.get("unknown_keys")
    if isinstance(unknown_keys, list) and unknown_keys:
        for key in unknown_keys:
            if not isinstance(key, str):
                continue
            fn = _obligation_key_function(key)
            if not fn or _is_libc_or_builtin(fn):
                continue
            if ast_set is not None and fn not in ast_set:
                continue
            counts[fn] += 1
    elif isinstance(obligations.get("unknown_counts_by_fn"), dict):
        for fn, cnt in obligations["unknown_counts_by_fn"].items():
            if not isinstance(fn, str) or _is_libc_or_builtin(fn):
                continue
            if ast_set is not None and fn not in ast_set:
                continue
            val = int(cnt)
            if val > 0:
                counts[fn] += val
    ordered = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return dict(ordered)


def fold_flamegraph_stream(
    lines: Iterable[str],
    ast_defined_functions: Iterable[str] | None = None,
) -> tuple[dict[str, float], dict[str, float]]:
    """Streaming-fold raw `-eva-flamegraph` lines into normalized self and inclusive shares.

    Each input line has the form `f1;f2;f3 <weight>`. Recursive frames within a single
    stack sample are deduplicated so inclusive time share never exceeds `1.0`.
    """
    own: defaultdict[str, float] = defaultdict(float)
    inclusive: defaultdict[str, float] = defaultdict(float)
    total = 0.0

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        stack_part, sep, weight_part = line.rpartition(" ")
        if not sep or not stack_part:
            continue
        try:
            weight = float(weight_part)
        except ValueError:
            continue
        if not math.isfinite(weight) or weight <= 0.0:
            continue
        frames = [frame.strip() for frame in stack_part.split(";") if frame.strip()]
        if not frames:
            continue
        total += weight
        own[frames[-1]] += weight
        for fn in set(frames):
            inclusive[fn] += weight

    if total <= 0.0:
        return {}, {}

    ast_set = set(ast_defined_functions) if ast_defined_functions is not None else None

    self_shares: dict[str, float] = {}
    for fn, w in sorted(own.items(), key=lambda kv: (-kv[1], kv[0])):
        if ast_set is not None and fn not in ast_set:
            continue
        share = _clamp_share(w / total)
        if share > 0.0:
            self_shares[fn] = share

    incl_shares: dict[str, float] = {}
    for fn, w in sorted(inclusive.items(), key=lambda kv: (-kv[1], kv[0])):
        if ast_set is not None and fn not in ast_set:
            continue
        share = _clamp_share(w / total)
        if share > 0.0:
            incl_shares[fn] = share

    return self_shares, incl_shares


def parse_show_perf(
    text: str,
    ast_defined_functions: Iterable[str] | None = None,
) -> tuple[dict[str, float], dict[str, float]]:
    """Parse Frama-C `-eva-show-perf` output into normalized self and inclusive shares."""
    if not text:
        return {}, {}

    lines = text.splitlines()
    start_idx = 0
    for idx, line in enumerate(lines):
        if "Long running functions:" in line:
            start_idx = idx + 1
            break

    own: dict[str, float] = {}
    inclusive: dict[str, float] = {}
    callee_sums: defaultdict[str, float] = defaultdict(float)
    has_explicit_self: set[str] = set()
    current_fn: str | None = None

    for line in lines[start_idx:]:
        if "Execution time per callstack:" in line:
            break
        if "====== ANALYSIS SUMMARY" in line:
            break
        fn_match = _SHOW_PERF_FN_RE.match(line)
        if fn_match:
            current_fn = fn_match.group(1)
            inclusive[current_fn] = _parse_duration_s(fn_match.group(2))
            own.setdefault(current_fn, 0.0)
            continue
        if current_fn is None:
            continue
        if "|" in line:
            for callee_match in _SHOW_PERF_CALLEE_RE.finditer(line):
                callee_sums[current_fn] += _parse_duration_s(callee_match.group(2))
            self_match = _SHOW_PERF_SELF_RE.search(line)
            if self_match:
                own[current_fn] = _parse_duration_s(self_match.group(1))
                has_explicit_self.add(current_fn)

    for fn, total_t in inclusive.items():
        if fn not in has_explicit_self:
            inferred = max(0.0, total_t - callee_sums.get(fn, 0.0))
            own[fn] = inferred

    denom = max(sum(own.values()), max(inclusive.values(), default=0.0))
    if denom <= 0.0:
        return {}, {}

    ast_set = set(ast_defined_functions) if ast_defined_functions is not None else None

    self_shares: dict[str, float] = {}
    for fn, t in sorted(own.items(), key=lambda kv: (-kv[1], kv[0])):
        if ast_set is not None and fn not in ast_set:
            continue
        share = _clamp_share(t / denom)
        if share > 0.0:
            self_shares[fn] = share

    incl_shares: dict[str, float] = {}
    for fn, t in sorted(inclusive.items(), key=lambda kv: (-kv[1], kv[0])):
        if ast_set is not None and fn not in ast_set:
            continue
        share = _clamp_share(t / denom)
        if share > 0.0:
            incl_shares[fn] = share

    return self_shares, incl_shares


def _extract_node_function(node: dict[str, Any]) -> str | None:
    for key in ("function", "fun", "kf"):
        val = node.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()

    locality = node.get("locality")
    if isinstance(locality, dict):
        for key in ("function", "fun", "kf"):
            val = locality.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        callstack = locality.get("callstack")
        if isinstance(callstack, list) and callstack:
            top = callstack[0]
            if isinstance(top, dict):
                for key in ("fun", "function", "kf"):
                    val = top.get(key)
                    if isinstance(val, str) and val.strip():
                        return val.strip()
            elif isinstance(top, str) and top.strip():
                return top.strip()
    elif isinstance(locality, str):
        candidate = locality.strip()
        if _C_IDENT_RE.fullmatch(candidate):
            return candidate
    return None


def _node_kind(node: dict[str, Any]) -> str:
    return str(node.get("nkind") or node.get("kind") or "").strip().lower()


def _is_alarm_node(node: dict[str, Any]) -> bool:
    return _node_kind(node) == "alarm" or bool(node.get("is_root"))


def _is_wide_node(node: dict[str, Any], *, has_any_range_field: bool) -> bool:
    if _is_alarm_node(node):
        return False
    rng = str(node.get("range") or "").strip().lower()
    taint = str(node.get("taint") or "").strip().lower()
    if rng in _WIDE_RANGE_VALUES:
        return True
    if taint in _TAINTED_VALUES:
        return True
    if not has_any_range_field:
        return _node_kind(node) not in {"const", "constant", "alarm"}
    return False


def parse_dive_json(
    dive_data: dict[str, Any],
    alarm_fns: Iterable[str],
    ast_defined_functions: Iterable[str] | None = None,
    *,
    entry_fn: str | None = None,
) -> list[dict[str, Any]]:
    """Trace backward from alarm sites in Frama-C 34 `-dive-output-json` to rank root functions.

    Supports both native Frama-C 34 Dive schema (`nkind`, `locality.callstack`, `deps` with
    `src`/`dst`) and simplified graph schemas (`kind`, `function`/`locality`, `edges`).
    Returns ranked entries `{"function", "hop_distance", "alarm_sources", "wide_lvals"}`.
    """
    if not isinstance(dive_data, dict):
        return []
    raw_nodes = dive_data.get("nodes")
    if not isinstance(raw_nodes, list) or not raw_nodes:
        return []

    nodes_by_id: dict[Any, dict[str, Any]] = {}
    node_fn: dict[Any, str | None] = {}
    for node in raw_nodes:
        if not isinstance(node, dict) or "id" not in node:
            continue
        nid = node["id"]
        nodes_by_id[nid] = node
        node_fn[nid] = _extract_node_function(node)

    if not nodes_by_id:
        return []

    raw_edges = dive_data.get("deps")
    if not isinstance(raw_edges, list):
        raw_edges = dive_data.get("edges")
    if not isinstance(raw_edges, list):
        raw_edges = []

    rev_adj: defaultdict[Any, list[Any]] = defaultdict(list)
    for edge in raw_edges:
        if not isinstance(edge, dict):
            continue
        src = edge.get("src", edge.get("from", edge.get("source")))
        dst = edge.get("dst", edge.get("to", edge.get("target")))
        if src in nodes_by_id and dst in nodes_by_id:
            rev_adj[dst].append(src)

    has_any_range_field = any(
        (not _is_alarm_node(n)) and (bool(n.get("range")) or bool(n.get("taint"))) for n in nodes_by_id.values()
    )

    alarm_fn_set = set(alarm_fns)
    all_alarm_ids = [nid for nid, node in nodes_by_id.items() if _is_alarm_node(node)]
    if alarm_fn_set:
        matched_alarms = [nid for nid in all_alarm_ids if node_fn[nid] in alarm_fn_set]
        seed_ids = matched_alarms if matched_alarms else all_alarm_ids
    else:
        seed_ids = all_alarm_ids

    if not seed_ids and alarm_fn_set:
        seed_ids = [nid for nid in nodes_by_id if node_fn[nid] in alarm_fn_set]

    if not seed_ids:
        return []

    min_hops_by_fn: dict[str, int] = {}
    alarm_sources_by_fn: defaultdict[str, set[str]] = defaultdict(set)
    wide_nodes_by_fn: defaultdict[str, set[Any]] = defaultdict(set)

    for seed_id in seed_ids:
        seed_fn = node_fn[seed_id]
        # 0-1 BFS counting function transitions backward along `dst -> src`.
        best_dist: dict[tuple[Any, str | None], int] = {(seed_id, seed_fn): 0}
        queue: deque[tuple[Any, str | None, int]] = deque([(seed_id, seed_fn, 0)])

        while queue:
            cur_id, cur_fn, dist = queue.popleft()
            if dist > best_dist.get((cur_id, cur_fn), dist):
                continue

            cur_node_fn = node_fn[cur_id]
            if dist >= 1 and cur_node_fn is not None and cur_node_fn != seed_fn:
                prev_min = min_hops_by_fn.get(cur_node_fn)
                if prev_min is None or dist < prev_min:
                    min_hops_by_fn[cur_node_fn] = dist
                if seed_fn:
                    alarm_sources_by_fn[cur_node_fn].add(seed_fn)
                if _is_wide_node(nodes_by_id[cur_id], has_any_range_field=has_any_range_field):
                    wide_nodes_by_fn[cur_node_fn].add(cur_id)

            for prev_id in rev_adj.get(cur_id, ()):
                prev_node_fn = node_fn[prev_id]
                if prev_node_fn is None:
                    next_fn = cur_fn
                    step_cost = 0
                elif cur_fn is None:
                    next_fn = prev_node_fn
                    step_cost = 1
                elif prev_node_fn == cur_fn:
                    next_fn = cur_fn
                    step_cost = 0
                else:
                    next_fn = prev_node_fn
                    step_cost = 1

                ndist = dist + step_cost
                state = (prev_id, next_fn)
                if ndist < best_dist.get(state, 10**9):
                    best_dist[state] = ndist
                    if step_cost == 0:
                        queue.appendleft((prev_id, next_fn, ndist))
                    else:
                        queue.append((prev_id, next_fn, ndist))

    ast_set = set(ast_defined_functions) if ast_defined_functions is not None else None
    results: list[dict[str, Any]] = []
    for fn, hops in min_hops_by_fn.items():
        if entry_fn and fn == entry_fn:
            continue
        if _is_libc_or_builtin(fn):
            continue
        if ast_set is not None and fn not in ast_set:
            continue
        wide_count = len(wide_nodes_by_fn[fn])
        if wide_count <= 0:
            continue
        results.append(
            {
                "function": fn,
                "hop_distance": hops,
                "alarm_sources": sorted(alarm_sources_by_fn[fn]),
                "wide_lvals": wide_count,
            }
        )

    results.sort(
        key=lambda item: (-item["wide_lvals"], -len(item["alarm_sources"]), -item["hop_distance"], item["function"])
    )
    return results


def _call_graph_neighbors(
    alarm_fns: list[str],
    call_graph: dict[str, list[str]],
    ast_set: set[str],
    excluded: set[str],
) -> list[str]:
    """Rank AST-defined callers and callees of top alarm functions for Dive fallback."""
    top_alarms = alarm_fns[:3]
    if not top_alarms:
        return []
    top_set = set(top_alarms)
    scores: Counter[str] = Counter()

    for caller, callees in call_graph.items():
        if caller in top_set:
            for callee in callees:
                if callee in ast_set and callee not in excluded and not _is_libc_or_builtin(callee):
                    scores[callee] += 1
        for callee in callees:
            if callee in top_set:
                if caller in ast_set and caller not in excluded and not _is_libc_or_builtin(caller):
                    scores[caller] += 1

    return [fn for fn, _ in sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))]


def build_hotspot_profile(
    *,
    target: str,
    p1_trial: dict[str, Any],
    p_hi_trial: dict[str, Any],
    p_hi_precision: int,
    ast_defined_functions: list[str],
    entry_fn: str,
    self_time_share_by_fn: dict[str, float],
    inclusive_time_share_by_fn: dict[str, float],
    dive_json: dict[str, Any] | None = None,
    dive_status: str = "ok",
    call_graph: dict[str, list[str]] | None = None,
) -> dict[str, Any]:
    """Build Contract C `hotspot_profile.json` from Stage 1 profiling artifacts."""
    ast_set = {fn for fn in ast_defined_functions if not _is_libc_or_builtin(fn)}
    p1_alarm_counts = _alarm_counts_from_trial(p1_trial, ast_set=ast_set)
    p_hi_alarm_counts = _alarm_counts_from_trial(p_hi_trial, ast_set=ast_set)
    any_alarm_fns = set(p1_alarm_counts) | set(p_hi_alarm_counts)

    alarm_fns_ranked = list(p1_alarm_counts.keys())

    dive_roots: list[dict[str, Any]] = []
    if dive_status == "ok" and dive_json is not None:
        dive_roots = parse_dive_json(
            dive_json,
            alarm_fns_ranked,
            ast_defined_functions=ast_set,
            entry_fn=entry_fn,
        )

    # Boost candidates (<= 6): union of top alarm hotspots and top Dive roots, excluding entry_fn.
    alarm_boost_pool = [fn for fn in alarm_fns_ranked if fn != entry_fn and fn in ast_set]
    dive_boost_pool = [r["function"] for r in dive_roots if r["function"] != entry_fn and r["function"] in ast_set]

    boost_candidates: list[str] = []
    seen_boost: set[str] = set()

    def _add_boost(fn: str) -> None:
        if len(boost_candidates) >= MAX_BOOST_CANDIDATES:
            return
        if fn in seen_boost or fn == entry_fn or fn not in ast_set or _is_libc_or_builtin(fn):
            return
        seen_boost.add(fn)
        boost_candidates.append(fn)

    # Reserve room so Dive roots are not crowded out by a long tail of minor alarm sites.
    distinct_dive = [fn for fn in dive_boost_pool if fn not in alarm_boost_pool[:3]]
    alarm_primary_slots = MAX_BOOST_CANDIDATES - min(2, len(distinct_dive))
    for fn in alarm_boost_pool[:alarm_primary_slots]:
        _add_boost(fn)
    for fn in dive_boost_pool:
        _add_boost(fn)
    for fn in alarm_boost_pool[alarm_primary_slots:]:
        _add_boost(fn)

    # Fallback to call_graph callers/callees ONLY if dive_status != "ok" or dive_json yields no roots.
    if (dive_status != "ok" or not dive_roots) and call_graph:
        excluded_for_cg = {entry_fn} | _NEVER_THROTTLE_NAMES | seen_boost
        cg_neighbors = _call_graph_neighbors(alarm_fns_ranked, call_graph, ast_set, excluded_for_cg)
        if cg_neighbors and len(boost_candidates) >= MAX_BOOST_CANDIDATES:
            # Make up to 2 slots for call-graph origin neighbors when Dive is unavailable.
            keep_alarms = max(0, MAX_BOOST_CANDIDATES - min(2, len(cg_neighbors)))
            boost_candidates = boost_candidates[:keep_alarms]
            seen_boost = set(boost_candidates)
        for fn in cg_neighbors:
            _add_boost(fn)

    # Normalize profiling time maps to AST-defined functions while preserving shares.
    self_clean = {
        fn: _clamp_share(float(v))
        for fn, v in sorted(self_time_share_by_fn.items(), key=lambda kv: (-float(kv[1]), kv[0]))
        if fn in ast_set and _clamp_share(float(v)) > 0.0
    }
    incl_clean = {
        fn: _clamp_share(float(v))
        for fn, v in sorted(inclusive_time_share_by_fn.items(), key=lambda kv: (-float(kv[1]), kv[0]))
        if fn in ast_set and _clamp_share(float(v)) > 0.0
    }

    # Throttle candidates (<= 3): zero Unknown alarms, not in boost/dive_roots, never entry/main/eva_main.
    dive_root_fn_set = {r["function"] for r in dive_roots}
    never_throttle = _NEVER_THROTTLE_NAMES | {entry_fn} | set(boost_candidates) | dive_root_fn_set | any_alarm_fns

    throttle_scored: list[tuple[float, float, float, str]] = []
    for fn in sorted(ast_set):
        if fn in never_throttle:
            continue
        s_share = self_clean.get(fn, 0.0)
        i_share = incl_clean.get(fn, 0.0)
        if s_share >= MIN_THROTTLE_SELF_SHARE or i_share >= MIN_THROTTLE_INCLUSIVE_SHARE:
            throttle_scored.append((max(s_share, i_share), s_share, i_share, fn))

    throttle_scored.sort(key=lambda item: (-item[0], -item[1], -item[2], item[3]))
    throttle_candidates = [item[3] for item in throttle_scored[:MAX_THROTTLE_CANDIDATES]]

    # Concentration metrics.
    p1_metrics = p1_trial.get("metrics") or {}
    p_hi_metrics = p_hi_trial.get("metrics") or {}
    reached_map = p1_metrics.get("reached_stmts_by_fn") or p_hi_metrics.get("reached_stmts_by_fn") or {}
    if isinstance(reached_map, dict) and reached_map:
        n_reached = sum(1 for v in reached_map.values() if int(v) > 0)
    else:
        n_reached = int(p1_metrics.get("functions_analyzed") or p_hi_metrics.get("functions_analyzed") or len(ast_set))
    n_reached = max(n_reached, len(p1_alarm_counts), len(self_clean), 1)
    k_20pct = max(1, math.ceil(0.20 * n_reached))

    total_alarms = sum(p1_alarm_counts.values())
    sorted_alarm_vals = sorted(p1_alarm_counts.values(), reverse=True)
    top5_alarm_share = _clamp_share(sum(sorted_alarm_vals[:5]) / total_alarms) if total_alarms > 0 else 0.0
    top20pct_alarm_share = _clamp_share(sum(sorted_alarm_vals[:k_20pct]) / total_alarms) if total_alarms > 0 else 0.0

    # Zero-alarm self time share over all profiled self-time entries.
    zero_alarm_self_sum = sum(
        float(v)
        for fn, v in self_time_share_by_fn.items()
        if fn not in any_alarm_fns and math.isfinite(float(v)) and float(v) > 0.0
    )
    zero_alarm_self_time_share = _clamp_share(zero_alarm_self_sum)

    sorted_self_vals = sorted(
        (float(v) for v in self_time_share_by_fn.values() if math.isfinite(float(v)) and float(v) > 0.0),
        reverse=True,
    )
    top20pct_time_share = _clamp_share(sum(sorted_self_vals[:k_20pct]))

    dive_multihop_root_count = sum(1 for r in dive_roots if int(r.get("hop_distance", 0)) >= 2)

    return {
        "schema_version": SCHEMA_VERSION,
        "target": target,
        "p1_trial_id": str(p1_trial.get("trial_id", "")),
        "p_hi_precision": int(p_hi_precision),
        "p_hi_trial_id": str(p_hi_trial.get("trial_id", "")),
        "ast_defined_functions": list(ast_defined_functions),
        "alarm_counts_by_fn": p1_alarm_counts,
        "self_time_share_by_fn": self_clean,
        "inclusive_time_share_by_fn": incl_clean,
        "dive_status": dive_status,
        "dive_roots": dive_roots,
        "boost_candidates": boost_candidates,
        "throttle_candidates": throttle_candidates,
        "concentration": {
            "top5_alarm_share": top5_alarm_share,
            "top20pct_alarm_share": top20pct_alarm_share,
            "zero_alarm_self_time_share": zero_alarm_self_time_share,
            "top20pct_time_share": top20pct_time_share,
            "dive_multihop_root_count": dive_multihop_root_count,
        },
    }
