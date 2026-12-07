"""Data models, report schema, and allowlist helpers for Prototype 3 differential fuzzing."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

GeneratorName = Literal["gen_a", "gen_b", "gen_c", "gen_d", "gen_e", "gen_f"]
OracleName = Literal["native", "print", "constfold", "eva", "wp", "eacsl"]
VerdictStatus = Literal["ok", "disagreement", "skipped", "timeout", "error"]
EvaConfigName = Literal[
    "default",
    "octagon",
    "gauges",
    "equality",
    "multidim",
    "bitwise",
    "symbolic-locations",
    "taint",
    "memexec-off",
    "subdivide",
    "unroll",
    "slevel",
    "builtins",
    "combined",
    "then-roundtrip",
]

ALL_GENERATORS: tuple[GeneratorName, ...] = ("gen_a", "gen_b", "gen_c", "gen_d", "gen_e", "gen_f")
ALL_ORACLES: tuple[OracleName, ...] = ("native", "print", "constfold", "eva", "wp", "eacsl")
ALL_EVA_CONFIGS: tuple[EvaConfigName, ...] = (
    "default",
    "octagon",
    "gauges",
    "equality",
    "multidim",
    "bitwise",
    "symbolic-locations",
    "taint",
    "memexec-off",
    "subdivide",
    "unroll",
    "slevel",
    "builtins",
    "combined",
    "then-roundtrip",
)

EVA_CONFIG_FLAGS: dict[EvaConfigName, tuple[str, ...]] = {
    "default": (),
    "octagon": ("-eva-domains", "octagon"),
    "gauges": ("-eva-domains", "gauges"),
    "equality": ("-eva-domains", "equality"),
    "multidim": ("-eva-domains", "multidim"),
    "bitwise": ("-eva-domains", "bitwise"),
    "symbolic-locations": ("-eva-domains", "symbolic-locations"),
    "taint": ("-eva-domains", "taint"),
    "memexec-off": ("-eva-no-memexec",),
    "subdivide": ("-eva-subdivide-non-linear", "8"),
    "unroll": ("-eva-unroll-recursive-calls", "2"),
    "slevel": ("-eva-slevel", "20"),
    "builtins": ("-eva-builtins-auto",),
    "combined": (
        "-eva-domains",
        "octagon,gauges,equality,multidim,bitwise,symbolic-locations,taint",
        "-eva-subdivide-non-linear",
        "8",
        "-eva-slevel",
        "20",
    ),
    "then-roundtrip": (),
}

EVA_CONFIG_PRESETS: dict[str, tuple[EvaConfigName, ...]] = {
    "pr-matrix": (
        "default",
        "octagon",
        "equality",
        "multidim",
        "bitwise",
        "symbolic-locations",
        "subdivide",
    ),
    "full-matrix": ALL_EVA_CONFIGS,
}


def resolve_eva_configs(raw: str) -> tuple[EvaConfigName, ...]:
    """Expand preset names (`pr-matrix`, `full-matrix`, `all`) and comma-separated Eva config names."""
    cleaned = raw.strip().lower()
    if not cleaned:
        raise ValueError("No Eva configs selected")
    if cleaned == "all":
        return ALL_EVA_CONFIGS
    if cleaned in EVA_CONFIG_PRESETS:
        return EVA_CONFIG_PRESETS[cleaned]

    requested: set[str] = set()
    unknown: list[str] = []
    for token in (item.strip() for item in cleaned.split(",") if item.strip()):
        if token == "all":
            requested.update(ALL_EVA_CONFIGS)
        elif token in EVA_CONFIG_PRESETS:
            requested.update(EVA_CONFIG_PRESETS[token])
        elif token in ALL_EVA_CONFIGS:
            requested.add(token)
        else:
            unknown.append(token)

    if unknown:
        valid_names = ", ".join((*EVA_CONFIG_PRESETS.keys(), *ALL_EVA_CONFIGS))
        raise ValueError(f"Unknown Eva configs: {', '.join(unknown)} (valid: {valid_names})")
    if not requested:
        raise ValueError("No Eva configs selected")
    return tuple(cfg for cfg in ALL_EVA_CONFIGS if cfg in requested)


@dataclass(frozen=True)
class GeneratedCase:
    """Single UB-free C11 + ACSL micro-program produced by a differential generator."""

    case_id: str
    generator: GeneratorName
    family: str
    source: str
    expected_truth: bool | None
    c_truth_encoded: bool = True
    target_prop: str | None = "diff_prop"
    reach_prop: str | None = "reach_end"
    oracle_hints: tuple[str, ...] = ()
    extra_c_flags: tuple[str, ...] = ()
    extra_fc_flags: tuple[str, ...] = ()
    wave: int = 0
    seed: int = 42

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "generator": self.generator,
            "family": self.family,
            "expected_truth": self.expected_truth,
            "c_truth_encoded": self.c_truth_encoded,
            "target_prop": self.target_prop,
            "reach_prop": self.reach_prop,
            "oracle_hints": list(self.oracle_hints),
            "extra_c_flags": list(self.extra_c_flags),
            "extra_fc_flags": list(self.extra_fc_flags),
            "wave": self.wave,
            "seed": self.seed,
        }


@dataclass(frozen=True)
class OracleVerdict:
    """Outcome of checking one GeneratedCase under one oracle/submode."""

    oracle: str
    submode: str
    status: VerdictStatus
    kind: str | None
    detail: str
    elapsed_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "oracle": self.oracle,
            "submode": self.submode,
            "status": self.status,
            "kind": self.kind,
            "detail": self.detail,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


@dataclass(frozen=True)
class DiffFinding:
    """Cross-oracle disagreement or internal tool failure on a generated case."""

    case_id: str
    generator: str
    family: str
    oracle: str
    submode: str
    kind: str
    detail: str
    wave: int
    seed: int
    allowlisted: bool = False
    reproducer_path: str | None = None
    minimized: bool = False
    original_bytes: int = 0
    minimized_bytes: int = 0

    @property
    def key(self) -> str:
        return f"{self.oracle}:{self.kind}:{self.family}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "generator": self.generator,
            "family": self.family,
            "oracle": self.oracle,
            "submode": self.submode,
            "kind": self.kind,
            "detail": self.detail,
            "wave": self.wave,
            "seed": self.seed,
            "allowlisted": self.allowlisted,
            "reproducer_path": self.reproducer_path,
            "minimized": self.minimized,
            "original_bytes": self.original_bytes,
            "minimized_bytes": self.minimized_bytes,
            "key": self.key,
        }


@dataclass
class GeneratorStats:
    """Aggregate statistics per micro-program generator."""

    generated: int = 0
    checked: int = 0
    skipped_ub: int = 0
    skipped_compiler_disagreement: int = 0
    disagreements: int = 0
    allowlisted: int = 0
    errors: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "generated": self.generated,
            "checked": self.checked,
            "skipped_ub": self.skipped_ub,
            "skipped_compiler_disagreement": self.skipped_compiler_disagreement,
            "disagreements": self.disagreements,
            "allowlisted": self.allowlisted,
            "errors": self.errors,
        }


@dataclass
class OracleStats:
    """Aggregate statistics per oracle."""

    checked: int = 0
    ok: int = 0
    disagreement: int = 0
    allowlisted: int = 0
    skipped: int = 0
    timeout: int = 0
    error: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "checked": self.checked,
            "ok": self.ok,
            "disagreement": self.disagreement,
            "allowlisted": self.allowlisted,
            "skipped": self.skipped,
            "timeout": self.timeout,
            "error": self.error,
        }


@dataclass
class DiffFuzzReport:
    """Top-level structured report written to report.json by Prototype 3."""

    schema_version: int = 1
    tool: str = "diff_fuzz"
    frama_c_version: str = ""
    gcc_version: str = ""
    clang_version: str = ""
    profile: str = "quick"
    seed: int = 42
    generators_requested: str = "all"
    oracles_requested: str = "all"
    eva_configs_requested: str = "default"
    machdeps_requested: str = "gcc_x86_64"
    native_asan: bool = True
    native_opt_check: bool = False
    budget_seconds: float = 0.0
    fuzz_only: bool = False
    wave_size: int = 12
    waves_completed: int = 0
    wave_seeds: list[int] = field(default_factory=list)
    stopped_by_budget: bool = False
    wall_s: float = 0.0
    cases_generated: int = 0
    cases_checked: int = 0
    cases_skipped_ub: int = 0
    cases_skipped_compiler_disagreement: int = 0
    unexpected_disagreements: int = 0
    allowlisted_disagreements: int = 0
    oracle_errors: int = 0
    stale_allowlist: list[str] = field(default_factory=list)
    by_generator: dict[str, GeneratorStats] = field(default_factory=dict)
    by_oracle: dict[str, OracleStats] = field(default_factory=dict)
    findings: list[DiffFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tool": self.tool,
            "frama_c_version": self.frama_c_version,
            "gcc_version": self.gcc_version,
            "clang_version": self.clang_version,
            "profile": self.profile,
            "seed": self.seed,
            "generators_requested": self.generators_requested,
            "oracles_requested": self.oracles_requested,
            "eva_configs_requested": self.eva_configs_requested,
            "machdeps_requested": self.machdeps_requested,
            "native_asan": self.native_asan,
            "native_opt_check": self.native_opt_check,
            "budget_seconds": round(self.budget_seconds, 3),
            "fuzz_only": self.fuzz_only,
            "wave_size": self.wave_size,
            "waves_completed": self.waves_completed,
            "wave_seeds": self.wave_seeds,
            "stopped_by_budget": self.stopped_by_budget,
            "wall_s": round(self.wall_s, 3),
            "cases_generated": self.cases_generated,
            "cases_checked": self.cases_checked,
            "cases_skipped_ub": self.cases_skipped_ub,
            "cases_skipped_compiler_disagreement": self.cases_skipped_compiler_disagreement,
            "unexpected_disagreements": self.unexpected_disagreements,
            "allowlisted_disagreements": self.allowlisted_disagreements,
            "oracle_errors": self.oracle_errors,
            "stale_allowlist": list(self.stale_allowlist),
            "by_generator": {k: v.to_dict() for k, v in sorted(self.by_generator.items())},
            "by_oracle": {k: v.to_dict() for k, v in sorted(self.by_oracle.items())},
            "findings": [f.to_dict() for f in self.findings],
        }


def load_diff_allowlist(path: Path | None) -> set[str]:
    """Load allowlisted finding keys (`oracle:kind:family`, `oracle:kind:*`, etc.)."""
    if path is None:
        return set()
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        return {str(k) for k in data.get("allowlisted", [])}
    if isinstance(data, list):
        return {str(k) for k in data}
    raise ValueError(f"Invalid diff allowlist JSON in {path}")


def match_diff_allowlist_entries(finding: DiffFinding, allowlist: set[str]) -> set[str]:
    """Return the subset of allowlist entries matching `finding`."""
    candidates = (
        finding.key,
        f"{finding.oracle}:{finding.kind}:{finding.submode}:{finding.family}",
        f"{finding.oracle}:{finding.kind}:*",
        finding.case_id,
    )
    return {entry for entry in candidates if entry in allowlist}


def is_diff_allowlisted(finding: DiffFinding, allowlist: set[str]) -> bool:
    """Return True when a DiffFinding matches an explicit allowlist entry."""
    return bool(match_diff_allowlist_entries(finding, allowlist))
