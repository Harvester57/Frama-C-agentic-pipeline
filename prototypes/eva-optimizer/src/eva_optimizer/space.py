"""Contract A search space, validator, and Frama-C 34 CLI serializer (stdlib only).

Enforces the strict non-experimental ``add_precision_dep`` tuning boundary for
Frama-C ``34.0~beta (Selenium)``:

- Always pins ``-eva-remove-redundant-alarms`` to remove the P0 vs. P1..11
  deduplication confound.
- Never emits ``-eva-domains`` alongside ``-eva-precision`` (uses
  ``-eva-domains-function`` instead so global precision domains are preserved).
- Uses ``-eva-split-return-function f:`` (empty tail) to disable split-return
  and explicitly rejects ``f:none``.
- Rejects experimental ``multidim`` unless ``allow_experimental=True``.
- Rejects all correctness/alarm-suppression flags and deprecated Frama-C < 34
  ``-eva-partition-history*`` / ``-eva-interprocedural-history`` flags.
- Enforces Contract A knob couplings before CLI emission.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Iterable, Mapping
from typing import Any

SCHEMA_VERSION = 1
MAX_INT_OPTION = 1_000_000
SPLIT_RETURN_SLEVEL_FLOOR = 20

_C_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_DOMAIN_FUNC_RE = re.compile(r"^([a-z][a-z0-9-]*):([A-Za-z_][A-Za-z0-9_]*)([+-]?)$")

NON_EXPERIMENTAL_DOMAINS: frozenset[str] = frozenset(
    {
        "cvalue",
        "symbolic-locations",
        "equality",
        "gauges",
        "octagon",
        "bitwise",
    }
)
EXPERIMENTAL_DOMAINS: frozenset[str] = frozenset({"multidim"})
_DROPPABLE_DOMAINS: frozenset[str] = (NON_EXPERIMENTAL_DOMAINS | EXPERIMENTAL_DOMAINS) - {"cvalue"}

ALLOWED_DOMAIN_BUNDLES: dict[str, tuple[str, ...]] = {
    "none": (),
    "eq_sym_subtree": ("equality:{fn}+", "symbolic-locations:{fn}+"),
    "eq_gauges_subtree": ("equality:{fn}+", "gauges:{fn}+"),
    "octagon_local": ("octagon:{fn}",),
    "octagon_subtree": ("octagon:{fn}+",),
    "bitwise_local": ("bitwise:{fn}",),
    "all_rel_subtree": (
        "equality:{fn}+",
        "symbolic-locations:{fn}+",
        "gauges:{fn}+",
        "octagon:{fn}+",
    ),
}

_EXPERIMENTAL_DOMAIN_BUNDLES: dict[str, tuple[str, ...]] = {
    "multidim_local": ("multidim:{fn}",),
    "multidim_subtree": ("multidim:{fn}+",),
}

ALLOWED_THROTTLE_MODES: tuple[str, ...] = (
    "none",
    "merge_loop",
    "slevel_0",
    "drop_rel_subtree",
    "full_throttle",
)

ALLOWED_VALUE_TIERS: dict[str, list[str]] = {
    "inherit": [],
    "low": [
        "-eva-ilevel",
        "16",
        "-eva-plevel",
        "40",
        "-eva-widening-delay",
        "2",
        "-eva-subdivide-non-linear",
        "20",
    ],
    "med": [
        "-eva-ilevel",
        "64",
        "-eva-plevel",
        "150",
        "-eva-widening-delay",
        "3",
        "-eva-subdivide-non-linear",
        "60",
    ],
    "high": [
        "-eva-ilevel",
        "128",
        "-eva-plevel",
        "300",
        "-eva-widening-delay",
        "4",
        "-eva-subdivide-non-linear",
        "120",
    ],
}

FORBIDDEN_FLAGS: frozenset[str] = frozenset(
    {
        # Correctness, initial-state, stub, and alarm-suppression Eva flags
        "-eva-context-depth",
        "-eva-context-width",
        "-eva-context-valid-pointers",
        "-eva-no-context-valid-pointers",
        "-eva-alloc-returns-null",
        "-eva-no-alloc-returns-null",
        "-eva-alloc-builtin",
        "-eva-alloc-functions",
        "-eva-use-spec",
        "-eva-builtin",
        "-eva-builtins-auto",
        "-eva-no-builtins-auto",
        "-eva-initialized-locals",
        "-eva-no-initialized-locals",
        "-eva-reduce-on-logic-alarms",
        "-eva-no-reduce-on-logic-alarms",
        "-eva-warn-pointer-subtraction",
        "-eva-no-warn-pointer-subtraction",
        "-eva-warn-undefined-pointer-comparison",
        "-eva-warn-copy-indeterminate",
        "-eva-warn-signed-overflow",
        "-eva-warn-unsigned-overflow",
        "-eva-warn-signed-downcast",
        "-eva-warn-unsigned-downcast",
        "-eva-warn-pointer-downcast",
        "-eva-warn-invalid-bool",
        "-eva-warn-invalid-pointer",
        "-eva-warn-left-shift-negative",
        "-eva-warn-right-shift-negative",
        "-eva-warn-special-float",
        "-eva-stop-at-nth-alarm",
        # Kernel alarm-suppression / semantics flags
        "-no-warn-signed-overflow",
        "-no-warn-unsigned-overflow",
        "-no-warn-signed-downcast",
        "-no-warn-unsigned-downcast",
        "-no-warn-pointer-downcast",
        "-no-warn-invalid-bool",
        "-no-warn-invalid-pointer",
        "-no-warn-left-shift-negative",
        "-no-warn-right-shift-negative",
        "-warn-signed-overflow",
        "-warn-unsigned-overflow",
        # Deprecated Frama-C < 34 option names
        "-eva-partition-history",
        "-eva-partition-history-function",
        "-eva-interprocedural-history",
        "-eva-no-interprocedural-history",
        # Redundant-alarm removal must remain enabled
        "-eva-no-remove-redundant-alarms",
    }
)

_ALLOWED_TOP_KEYS = frozenset({"schema_version", "allow_experimental", "global", "boost", "throttle"})
_ALLOWED_GLOBAL_KEYS = frozenset(
    {
        "precision",
        "auto_loop_unroll",
        "min_loop_unroll",
        "value_tier",
        "octagon_through_calls",
        "equality_through_calls",
        "slevel",
        "partition_path",
        "auto_partition_path",
        "split_return",
        "extra_domains",
        "ilevel",
        "plevel",
        "widening_delay",
        "subdivide_non_linear",
    }
)
_ALLOWED_BOOST_KEYS = frozenset(
    {
        "slevel",
        "auto_partition_path",
        "partition_path",
        "split_return",
        "domain_bundle",
        "equality_through_calls",
    }
)
_EQUALITY_MODES = frozenset({"none", "formals", "all"})

_BOOL_CLI_FLAGS = frozenset(
    {
        "-eva-remove-redundant-alarms",
        "-eva-octagon-through-calls",
        "-eva-interprocedural-partition-path",
        "-eva-interprocedural-splits",
        "-eva-hierarchical-convergence",
    }
)
_INT_CLI_FLAGS: dict[str, tuple[int, int]] = {
    "-eva-precision": (0, 11),
    "-eva-auto-loop-unroll": (0, MAX_INT_OPTION),
    "-eva-min-loop-unroll": (0, MAX_INT_OPTION),
    "-eva-slevel": (0, MAX_INT_OPTION),
    "-eva-partition-path": (0, MAX_INT_OPTION),
    "-eva-auto-partition-path": (0, MAX_INT_OPTION),
    "-eva-ilevel": (2, MAX_INT_OPTION),
    "-eva-plevel": (0, MAX_INT_OPTION),
    "-eva-widening-delay": (1, MAX_INT_OPTION),
    "-eva-widening-period": (1, MAX_INT_OPTION),
    "-eva-subdivide-non-linear": (0, MAX_INT_OPTION),
    "-eva-unroll-recursive-calls": (0, MAX_INT_OPTION),
    "-eva-partition-value": (0, MAX_INT_OPTION),
    "-eva-default-loop-unroll": (0, MAX_INT_OPTION),
}
_FUNC_INT_CLI_FLAGS = frozenset(
    {
        "-eva-slevel-function",
        "-eva-partition-path-function",
        "-eva-auto-partition-path-function",
    }
)


def precision_global_domains(precision: int) -> set[str]:
    """Return the exact set of global Eva domains enabled by ``-eva-precision N``."""
    if isinstance(precision, bool) or not isinstance(precision, int) or not 0 <= precision <= 11:
        raise ValueError(f"precision must be an integer in 0..11 (got {precision!r})")
    domains = {"cvalue"}
    if precision >= 1:
        domains.add("symbolic-locations")
    if precision >= 2:
        domains.add("equality")
    if precision >= 3:
        domains.add("gauges")
    if precision >= 5:
        domains.add("octagon")
    return domains


def _require_c_ident(name: Any, context: str) -> str:
    if not isinstance(name, str) or not _C_IDENT_RE.fullmatch(name):
        raise ValueError(f"{context} must be a valid C identifier (got {name!r})")
    return name


def _require_int_in_range(value: Any, name: str, minimum: int = 0, maximum: int = MAX_INT_OPTION) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer (got {value!r})")
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be in {minimum}..{maximum} (got {value!r})")
    return value


def _validate_split_return_value(value: Any, context: str) -> str | int | None:
    if value is None or value == "inherit":
        return None if value is None else "inherit"
    if value == "none":
        raise ValueError(
            f"{context} cannot be 'none' (Frama-C rejects f:none; use 'inherit' to omit or throttle slevel_0 for f:)"
        )
    if isinstance(value, bool):
        raise ValueError(f"{context} must be 'inherit', 'auto', 'full', or an integer (got {value!r})")
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value in ("auto", "full"):
        return value
    raise ValueError(f"{context} must be 'inherit', 'auto', 'full', or an integer (got {value!r})")


def _validate_domain_name(domain: Any, *, allow_experimental: bool, context: str) -> str:
    if not isinstance(domain, str) or not domain:
        raise ValueError(f"{context} domain must be a non-empty string (got {domain!r})")
    if domain in EXPERIMENTAL_DOMAINS:
        if not allow_experimental:
            raise ValueError(f"{context} domain {domain!r} is experimental and rejected unless allow_experimental=True")
        return domain
    if domain not in NON_EXPERIMENTAL_DOMAINS:
        raise ValueError(f"{context} unknown domain {domain!r}")
    return domain


def _bundle_specs(bundle_name: str, *, allow_experimental: bool) -> tuple[str, ...]:
    if bundle_name in ALLOWED_DOMAIN_BUNDLES:
        return ALLOWED_DOMAIN_BUNDLES[bundle_name]
    if bundle_name in _EXPERIMENTAL_DOMAIN_BUNDLES:
        if not allow_experimental:
            raise ValueError(
                f"domain_bundle {bundle_name!r} uses experimental 'multidim' (set allow_experimental=True)"
            )
        return _EXPERIMENTAL_DOMAIN_BUNDLES[bundle_name]
    if "multidim" in bundle_name:
        raise ValueError(f"domain_bundle {bundle_name!r} uses experimental 'multidim' (not allowed)")
    raise ValueError(f"unknown domain_bundle {bundle_name!r} (allowed: {', '.join(sorted(ALLOWED_DOMAIN_BUNDLES))})")


def validate_config(
    config: dict[str, Any],
    ast_defined_functions: Iterable[str] | None = None,
    *,
    call_graph: dict[str, list[str]] | None = None,
) -> dict[str, Any]:
    """Validate and normalize a Contract A configuration dictionary.

    Rejects unknown keys, correctness/deprecated fields, ``f:none`` split-return
    values, experimental ``multidim`` unless ``allow_experimental=True``,
    overlapping boost/throttle roles, and functions missing from
    ``ast_defined_functions`` when provided.
    """
    if not isinstance(config, Mapping):
        raise ValueError("config must be a mapping")

    unknown_top = sorted(set(config.keys()) - _ALLOWED_TOP_KEYS)
    if unknown_top:
        raise ValueError(f"unknown top-level config keys: {', '.join(unknown_top)}")

    schema_version = config.get("schema_version", SCHEMA_VERSION)
    if isinstance(schema_version, bool) or schema_version != SCHEMA_VERSION:
        raise ValueError(f"schema_version must be {SCHEMA_VERSION} (got {schema_version!r})")

    allow_experimental = config.get("allow_experimental", False)
    if not isinstance(allow_experimental, bool):
        raise ValueError(f"allow_experimental must be a bool (got {allow_experimental!r})")

    ast_set: set[str] | None = None
    if ast_defined_functions is not None:
        ast_set = {str(fn) for fn in ast_defined_functions}

    if call_graph is not None and not isinstance(call_graph, Mapping):
        raise ValueError("call_graph must be a mapping of caller -> list[callee]")

    # --- global section ---
    raw_global = config.get("global", {})
    if raw_global is None:
        raw_global = {}
    if not isinstance(raw_global, Mapping):
        raise ValueError("config['global'] must be a mapping")

    unknown_global = sorted(set(raw_global.keys()) - _ALLOWED_GLOBAL_KEYS)
    if unknown_global:
        raise ValueError(f"forbidden or unknown global config keys: {', '.join(unknown_global)}")

    norm_global: dict[str, Any] = {}
    if "precision" in raw_global and raw_global["precision"] is not None:
        norm_global["precision"] = _require_int_in_range(raw_global["precision"], "global.precision", 0, 11)
    else:
        norm_global["precision"] = None

    if "auto_loop_unroll" in raw_global and raw_global["auto_loop_unroll"] is not None:
        norm_global["auto_loop_unroll"] = _require_int_in_range(
            raw_global["auto_loop_unroll"], "global.auto_loop_unroll"
        )
    else:
        norm_global["auto_loop_unroll"] = None

    value_tier = raw_global.get("value_tier", "inherit")
    if value_tier is None:
        value_tier = "inherit"
    if not isinstance(value_tier, str) or value_tier not in ALLOWED_VALUE_TIERS:
        raise ValueError(
            f"global.value_tier must be one of {', '.join(sorted(ALLOWED_VALUE_TIERS))} (got {value_tier!r})"
        )
    norm_global["value_tier"] = value_tier

    oct_calls = raw_global.get("octagon_through_calls", False)
    if not isinstance(oct_calls, bool):
        raise ValueError(f"global.octagon_through_calls must be a bool (got {oct_calls!r})")
    norm_global["octagon_through_calls"] = oct_calls

    for opt_int_key, min_val in (
        ("min_loop_unroll", 0),
        ("slevel", 0),
        ("partition_path", 0),
        ("auto_partition_path", 0),
        ("ilevel", 2),
        ("plevel", 0),
        ("widening_delay", 1),
        ("subdivide_non_linear", 0),
    ):
        if opt_int_key in raw_global and raw_global[opt_int_key] is not None:
            norm_global[opt_int_key] = _require_int_in_range(
                raw_global[opt_int_key], f"global.{opt_int_key}", min_val, MAX_INT_OPTION
            )

    if "split_return" in raw_global and raw_global["split_return"] is not None:
        sr_val = _validate_split_return_value(raw_global["split_return"], "global.split_return")
        if sr_val is not None and sr_val != "inherit":
            norm_global["split_return"] = sr_val

    if "equality_through_calls" in raw_global and raw_global["equality_through_calls"] is not None:
        eq_val = raw_global["equality_through_calls"]
        if not isinstance(eq_val, str) or eq_val not in _EQUALITY_MODES:
            raise ValueError(f"global.equality_through_calls must be one of none, formals, all (got {eq_val!r})")
        norm_global["equality_through_calls"] = eq_val

    if "extra_domains" in raw_global and raw_global["extra_domains"] is not None:
        raw_extra = raw_global["extra_domains"]
        if not isinstance(raw_extra, list):
            raise ValueError(f"global.extra_domains must be a list of domain names (got {raw_extra!r})")
        extra_seen: list[str] = []
        for dom in raw_extra:
            valid_dom = _validate_domain_name(
                dom, allow_experimental=allow_experimental, context="global.extra_domains"
            )
            if valid_dom not in extra_seen:
                extra_seen.append(valid_dom)
        norm_global["extra_domains"] = extra_seen

    # --- boost section ---
    raw_boost = config.get("boost", {})
    if raw_boost is None:
        raw_boost = {}
    if not isinstance(raw_boost, Mapping):
        raise ValueError("config['boost'] must be a mapping")

    norm_boost: dict[str, dict[str, Any]] = {}
    for fn, raw_spec in raw_boost.items():
        fn_name = _require_c_ident(fn, "boost function name")
        if ast_set is not None and fn_name not in ast_set:
            raise ValueError(f"boost function {fn_name!r} is not in ast_defined_functions")
        if not isinstance(raw_spec, Mapping):
            raise ValueError(f"boost[{fn_name!r}] must be a mapping")
        unknown_b = sorted(set(raw_spec.keys()) - _ALLOWED_BOOST_KEYS)
        if unknown_b:
            raise ValueError(f"forbidden or unknown keys in boost[{fn_name!r}]: {', '.join(unknown_b)}")

        norm_spec: dict[str, Any] = {}
        slevel_val = raw_spec.get("slevel", "inherit")
        if slevel_val is None or slevel_val == "inherit":
            norm_spec["slevel"] = "inherit"
        else:
            norm_spec["slevel"] = _require_int_in_range(slevel_val, f"boost[{fn_name!r}].slevel")

        app_val = raw_spec.get("auto_partition_path", "inherit")
        if app_val is None or app_val == "inherit":
            norm_spec["auto_partition_path"] = "inherit"
        else:
            norm_spec["auto_partition_path"] = _require_int_in_range(app_val, f"boost[{fn_name!r}].auto_partition_path")

        if "partition_path" in raw_spec and raw_spec["partition_path"] not in (None, "inherit"):
            norm_spec["partition_path"] = _require_int_in_range(
                raw_spec["partition_path"], f"boost[{fn_name!r}].partition_path"
            )

        sr_b = raw_spec.get("split_return", "inherit")
        validated_sr = _validate_split_return_value(sr_b, f"boost[{fn_name!r}].split_return")
        norm_spec["split_return"] = "inherit" if validated_sr is None else validated_sr

        bundle_val = raw_spec.get("domain_bundle", "none")
        if bundle_val is None:
            bundle_val = "none"
        if not isinstance(bundle_val, str):
            raise ValueError(f"boost[{fn_name!r}].domain_bundle must be a string (got {bundle_val!r})")
        _bundle_specs(bundle_val, allow_experimental=allow_experimental)
        norm_spec["domain_bundle"] = bundle_val

        eq_b = raw_spec.get("equality_through_calls", "none")
        if eq_b is None or eq_b == "inherit":
            eq_b = "none"
        if not isinstance(eq_b, str) or eq_b not in _EQUALITY_MODES:
            raise ValueError(
                f"boost[{fn_name!r}].equality_through_calls must be one of none, formals, all (got {eq_b!r})"
            )
        norm_spec["equality_through_calls"] = eq_b

        norm_boost[fn_name] = norm_spec

    # --- throttle section ---
    raw_throttle = config.get("throttle", {})
    if raw_throttle is None:
        raw_throttle = {}
    if not isinstance(raw_throttle, Mapping):
        raise ValueError("config['throttle'] must be a mapping")

    norm_throttle: dict[str, str] = {}
    for fn, mode in raw_throttle.items():
        fn_name = _require_c_ident(fn, "throttle function name")
        if ast_set is not None and fn_name not in ast_set:
            raise ValueError(f"throttle function {fn_name!r} is not in ast_defined_functions")
        if not isinstance(mode, str) or mode not in ALLOWED_THROTTLE_MODES:
            raise ValueError(f"throttle[{fn_name!r}] must be one of {', '.join(ALLOWED_THROTTLE_MODES)} (got {mode!r})")
        if mode != "none" and fn_name in norm_boost:
            raise ValueError(f"function {fn_name!r} cannot be both boosted and throttled (mode={mode!r})")
        norm_throttle[fn_name] = mode

    return {
        "schema_version": SCHEMA_VERSION,
        "allow_experimental": allow_experimental,
        "global": norm_global,
        "boost": norm_boost,
        "throttle": norm_throttle,
    }


def _build_reverse_call_graph(call_graph: Mapping[str, list[str]] | None) -> dict[str, set[str]]:
    """Map each callee -> set of direct callers."""
    rev: dict[str, set[str]] = {}
    if not call_graph:
        return rev
    for caller, callees in call_graph.items():
        for callee in callees:
            rev.setdefault(callee, set()).add(caller)
    return rev


def _ancestors_of(fn: str, rev_cg: Mapping[str, set[str]]) -> set[str]:
    """Return all strict ancestor callers of ``fn`` in ``rev_cg``."""
    visited: set[str] = set()
    queue: deque[str] = deque(rev_cg.get(fn, ()))
    while queue:
        curr = queue.popleft()
        if curr == fn or curr in visited:
            continue
        visited.add(curr)
        for parent in rev_cg.get(curr, ()):
            if parent not in visited and parent != fn:
                queue.append(parent)
    return visited


def serialize_config(
    config: dict[str, Any],
    ast_defined_functions: Iterable[str] | None = None,
    *,
    call_graph: dict[str, list[str]] | None = None,
    entry_fn: str | None = None,
) -> list[str]:
    """Serialize a Contract A config into a validated Frama-C 34 CLI flag list."""
    norm = validate_config(config, ast_defined_functions, call_graph=call_graph)
    allow_experimental: bool = norm["allow_experimental"]
    glob: dict[str, Any] = norm["global"]
    boost: dict[str, dict[str, Any]] = norm["boost"]
    throttle: dict[str, str] = norm["throttle"]

    flags: list[str] = []

    precision: int | None = glob.get("precision")
    if precision is not None:
        flags.extend(["-eva-precision", str(precision)])
        global_domains = precision_global_domains(precision)
    else:
        global_domains = {"cvalue"}

    # Always pin redundant-alarm removal (P0 vs P1..11 parity).
    flags.append("-eva-remove-redundant-alarms")

    # Global extra_domains: NEVER emit -eva-domains alongside -eva-precision.
    extra_domains: list[str] = list(glob.get("extra_domains") or [])
    missing_extra = [d for d in sorted(extra_domains) if d not in global_domains]
    if missing_extra:
        if precision is not None:
            if not entry_fn or not _C_IDENT_RE.fullmatch(entry_fn):
                raise ValueError(
                    "global.extra_domains with global.precision requires a valid entry_fn "
                    "(cannot emit -eva-domains alongside -eva-precision)"
                )
            for dom in missing_extra:
                flags.extend(["-eva-domains-function", f"{dom}:{entry_fn}+"])
        elif entry_fn and _C_IDENT_RE.fullmatch(entry_fn):
            for dom in missing_extra:
                flags.extend(["-eva-domains-function", f"{dom}:{entry_fn}+"])
        else:
            for dom in missing_extra:
                flags.extend(["-eva-domains", f"+{dom}"])
        global_domains = set(global_domains) | set(missing_extra)

    if glob.get("auto_loop_unroll") is not None:
        flags.extend(["-eva-auto-loop-unroll", str(glob["auto_loop_unroll"])])
    if glob.get("min_loop_unroll") is not None:
        flags.extend(["-eva-min-loop-unroll", str(glob["min_loop_unroll"])])
    if glob.get("slevel") is not None:
        flags.extend(["-eva-slevel", str(glob["slevel"])])
    if glob.get("partition_path") is not None:
        flags.extend(["-eva-partition-path", str(glob["partition_path"])])
    if glob.get("auto_partition_path") is not None:
        flags.extend(["-eva-auto-partition-path", str(glob["auto_partition_path"])])
    if glob.get("split_return") is not None:
        flags.extend(["-eva-split-return", str(glob["split_return"])])

    value_tier: str = glob.get("value_tier", "inherit")
    if value_tier != "inherit":
        flags.extend(ALLOWED_VALUE_TIERS[value_tier])

    for key, cli_name in (
        ("ilevel", "-eva-ilevel"),
        ("plevel", "-eva-plevel"),
        ("widening_delay", "-eva-widening-delay"),
        ("subdivide_non_linear", "-eva-subdivide-non-linear"),
    ):
        if glob.get(key) is not None:
            flags.extend([cli_name, str(glob[key])])

    if glob.get("equality_through_calls") in ("formals", "all") and "equality" in global_domains:
        flags.extend(["-eva-equality-through-calls", str(glob["equality_through_calls"])])

    # Pre-compute domain activation across boost functions and call graph.
    local_domains_by_fn: dict[str, set[str]] = {}
    subtree_domains_by_fn: dict[str, set[str]] = {}
    boost_domain_entries: list[tuple[str, str]] = []
    for fn in sorted(boost):
        spec = boost[fn]
        local_set: set[str] = set()
        subtree_set: set[str] = set()
        for tmpl in _bundle_specs(spec["domain_bundle"], allow_experimental=allow_experimental):
            entry = tmpl.format(fn=fn)
            dom = entry.split(":", 1)[0]
            local_set.add(dom)
            if entry.endswith("+"):
                subtree_set.add(dom)
            boost_domain_entries.append((fn, entry))
        local_domains_by_fn[fn] = local_set
        subtree_domains_by_fn[fn] = subtree_set

    # Coupling: -eva-octagon-through-calls only when octagon is active globally or on any boost fn.
    octagon_active = "octagon" in global_domains or any("octagon" in ds for ds in local_domains_by_fn.values())
    if glob.get("octagon_through_calls") is True and octagon_active:
        flags.append("-eva-octagon-through-calls")

    rev_cg = _build_reverse_call_graph(call_graph)

    # Coupling: split_return auto/full floors slevel >= 20 on callee and active boost direct callers.
    effective_slevel: dict[str, int | None] = {}
    for fn, spec in boost.items():
        sl = spec["slevel"]
        effective_slevel[fn] = None if sl == "inherit" else int(sl)

    for fn, spec in boost.items():
        if spec["split_return"] in ("auto", "full"):
            cur = effective_slevel.get(fn)
            if cur is None or cur < SPLIT_RETURN_SLEVEL_FLOOR:
                effective_slevel[fn] = SPLIT_RETURN_SLEVEL_FLOOR
            for caller in sorted(rev_cg.get(fn, ())):
                if caller in boost:
                    caller_cur = effective_slevel.get(caller)
                    if caller_cur is None or caller_cur < SPLIT_RETURN_SLEVEL_FLOOR:
                        effective_slevel[caller] = SPLIT_RETURN_SLEVEL_FLOOR

    # Emit boost flags in deterministic order.
    for fn in sorted(boost):
        spec = boost[fn]
        eff_sl = effective_slevel[fn]
        if eff_sl is not None:
            flags.extend(["-eva-slevel-function", f"{fn}:{eff_sl}"])

        app = spec["auto_partition_path"]
        if app != "inherit" and (app > 0 or (glob.get("auto_partition_path") or 0) > 0):
            flags.extend(["-eva-auto-partition-path-function", f"{fn}:{app}"])

        if "partition_path" in spec:
            flags.extend(["-eva-partition-path-function", f"{fn}:{spec['partition_path']}"])

        sr = spec["split_return"]
        if sr != "inherit":
            flags.extend(["-eva-split-return-function", f"{fn}:{sr}"])

    for _fn, dom_entry in boost_domain_entries:
        flags.extend(["-eva-domains-function", dom_entry])

    # Coupling: -eva-equality-through-calls-function only when equality is active on f.
    for fn in sorted(boost):
        eq_mode = boost[fn]["equality_through_calls"]
        if eq_mode in ("formals", "all"):
            ancestors = _ancestors_of(fn, rev_cg)
            ancestor_has_eq = any("equality" in subtree_domains_by_fn.get(anc, set()) for anc in ancestors)
            eq_active = "equality" in global_domains or "equality" in local_domains_by_fn[fn] or ancestor_has_eq
            if eq_active:
                flags.extend(["-eva-equality-through-calls-function", f"{fn}:{eq_mode}"])

    # Emit throttle flags in deterministic order.
    for fn in sorted(throttle):
        mode = throttle[fn]
        if mode == "none":
            continue
        if mode in ("merge_loop", "full_throttle"):
            flags.extend(["-eva-slevel-merge-after-loop", fn])
        if mode in ("slevel_0", "full_throttle"):
            flags.extend(["-eva-slevel-function", f"{fn}:0"])
            # Frama-C 34 disable syntax is empty tail `f:`, NEVER `f:none`.
            flags.extend(["-eva-split-return-function", f"{fn}:"])
        if mode in ("drop_rel_subtree", "full_throttle"):
            ancestors = _ancestors_of(fn, rev_cg)
            ancestor_domains: set[str] = set()
            for anc in ancestors:
                ancestor_domains.update(subtree_domains_by_fn.get(anc, set()))
            active_droppable = sorted((global_domains | ancestor_domains) & _DROPPABLE_DOMAINS)
            for dom in active_droppable:
                flags.extend(["-eva-domains-function", f"{dom}:{fn}-"])

    return validate_cli_flags(flags, allow_experimental=allow_experimental)


def _validate_func_int_arg(flag: str, value: str) -> None:
    if not value:
        raise ValueError(f"{flag} requires a non-empty 'func:int' argument")
    for entry in value.split(","):
        fn, sep, raw_n = entry.partition(":")
        if not sep or not _C_IDENT_RE.fullmatch(fn):
            raise ValueError(f"{flag} entry must be 'func:int' (got {entry!r})")
        try:
            n = int(raw_n)
        except ValueError:
            raise ValueError(f"{flag} entry must have an integer value (got {entry!r})") from None
        if not 0 <= n <= MAX_INT_OPTION:
            raise ValueError(f"{flag} value out of range 0..{MAX_INT_OPTION} (got {entry!r})")


def _validate_split_return_func_arg(value: str) -> None:
    if not value:
        raise ValueError("-eva-split-return-function requires a non-empty 'func:strategy' argument")
    for entry in value.split(","):
        fn, sep, tail = entry.partition(":")
        if not sep or not _C_IDENT_RE.fullmatch(fn):
            raise ValueError(f"-eva-split-return-function entry must be 'func:<auto|full|int|>' (got {entry!r})")
        if tail == "none":
            raise ValueError(
                f"-eva-split-return-function rejects 'f:none' (got {entry!r}; use empty tail '{fn}:' to disable)"
            )
        if tail in ("", "auto", "full"):
            continue
        try:
            int(tail)
        except ValueError:
            raise ValueError(
                f"-eva-split-return-function invalid strategy in {entry!r} (expected auto, full, int, or empty tail)"
            ) from None


def _validate_equality_func_arg(value: str) -> None:
    if not value:
        raise ValueError("-eva-equality-through-calls-function requires a non-empty argument")
    for entry in value.split(","):
        fn, sep, mode = entry.partition(":")
        if not sep or not _C_IDENT_RE.fullmatch(fn) or mode not in _EQUALITY_MODES:
            raise ValueError(
                f"-eva-equality-through-calls-function entry must be 'func:<none|formals|all>' (got {entry!r})"
            )


def _validate_domains_func_arg(value: str, *, allow_experimental: bool) -> None:
    if not value:
        raise ValueError("-eva-domains-function requires a non-empty argument")
    for entry in value.split(","):
        m = _DOMAIN_FUNC_RE.fullmatch(entry)
        if not m:
            raise ValueError(f"-eva-domains-function entry must be 'domain:func[+-]?' (got {entry!r})")
        _validate_domain_name(m.group(1), allow_experimental=allow_experimental, context="-eva-domains-function")


def _validate_domains_arg(value: str, *, allow_experimental: bool) -> None:
    if not value:
        raise ValueError("-eva-domains requires a non-empty domain list")
    for raw_item in value.split(","):
        dom = raw_item.lstrip("+-")
        _validate_domain_name(dom, allow_experimental=allow_experimental, context="-eva-domains")


def validate_cli_flags(
    flags: Iterable[str],
    *,
    allow_experimental: bool = False,
) -> list[str]:
    """Strictly validate a sequence of Frama-C 34 Eva tuning CLI tokens."""
    tokens = list(flags)
    if not all(isinstance(tok, str) for tok in tokens):
        raise ValueError("cli_flags must contain only strings")

    has_precision = False
    has_global_domains = False
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if (
            tok in FORBIDDEN_FLAGS
            or tok.startswith("-eva-partition-history")
            or tok.startswith("-eva-interprocedural-history")
        ):
            raise ValueError(f"forbidden or deprecated flag rejected: {tok!r}")

        if tok in _BOOL_CLI_FLAGS:
            i += 1
            continue

        # All remaining allowed flags take exactly one argument token.
        if i + 1 >= len(tokens):
            raise ValueError(f"flag {tok!r} is missing its argument (or is not in the tuning allowlist)")
        arg = tokens[i + 1]

        if tok in _INT_CLI_FLAGS:
            lo, hi = _INT_CLI_FLAGS[tok]
            try:
                val = int(arg)
            except ValueError:
                raise ValueError(f"{tok} requires an integer argument (got {arg!r})") from None
            if not lo <= val <= hi:
                raise ValueError(f"{tok} argument must be in {lo}..{hi} (got {arg!r})")
            if tok == "-eva-precision":
                has_precision = True
        elif tok == "-eva-split-return":
            if arg == "none":
                raise ValueError("-eva-split-return rejects 'none' (use empty string '' to disable)")
            if arg not in ("", "auto", "full"):
                try:
                    int(arg)
                except ValueError:
                    raise ValueError(f"-eva-split-return invalid value {arg!r}") from None
        elif tok == "-eva-equality-through-calls":
            if arg not in _EQUALITY_MODES:
                raise ValueError(f"-eva-equality-through-calls must be none, formals, or all (got {arg!r})")
        elif tok == "-eva-slevel-merge-after-loop":
            parts = [p for p in arg.split(",") if p]
            if not parts or not all(_C_IDENT_RE.fullmatch(p) for p in parts):
                raise ValueError(f"-eva-slevel-merge-after-loop requires C function names (got {arg!r})")
        elif tok in _FUNC_INT_CLI_FLAGS:
            _validate_func_int_arg(tok, arg)
        elif tok == "-eva-split-return-function":
            _validate_split_return_func_arg(arg)
        elif tok == "-eva-equality-through-calls-function":
            _validate_equality_func_arg(arg)
        elif tok == "-eva-domains-function":
            _validate_domains_func_arg(arg, allow_experimental=allow_experimental)
        elif tok == "-eva-domains":
            _validate_domains_arg(arg, allow_experimental=allow_experimental)
            has_global_domains = True
        else:
            raise ValueError(f"flag {tok!r} is not in the strict Frama-C 34 tuning allowlist")

        i += 2

    if has_precision and has_global_domains:
        raise ValueError("cannot emit -eva-domains alongside -eva-precision (use -eva-domains-function instead)")

    return tokens
