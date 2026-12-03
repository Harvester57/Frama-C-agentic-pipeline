"""Data models and JSONL parsers for the Frama-C transfer-function soundness probe."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

FloatPrec = Literal["single", "double"]
TruthLiteral = Literal["true", "false", "unknown"]
VerdictStatus = Literal["sound", "unsound", "unknown", "timeout", "error"]


@dataclass(frozen=True)
class BottomValue:
    kind: Literal["bottom"] = "bottom"


@dataclass(frozen=True)
class IntSetValue:
    values: tuple[int, ...]
    kind: Literal["int_set"] = "int_set"


@dataclass(frozen=True)
class IntIntervalValue:
    min_val: int | None
    max_val: int | None
    rem: int
    modu: int
    kind: Literal["int_interval"] = "int_interval"


@dataclass(frozen=True)
class FvalValue:
    prec: FloatPrec
    min_hex: str | None
    max_hex: str | None
    nan: bool
    bounds_exact: bool = True
    min_hex64: str | None = None
    max_hex64: str | None = None
    kind: Literal["fval"] = "fval"


@dataclass(frozen=True)
class TruthValue:
    value: TruthLiteral
    kind: Literal["truth"] = "truth"


@dataclass(frozen=True)
class NoReductionValue:
    kind: Literal["no_reduction"] = "no_reduction"


@dataclass(frozen=True)
class PairValue:
    left: AbstractValue
    right: AbstractValue
    kind: Literal["pair"] = "pair"


@dataclass(frozen=True)
class CrashValue:
    message: str
    kind: Literal["crash"] = "crash"


AbstractValue = (
    BottomValue | IntSetValue | IntIntervalValue | FvalValue | TruthValue | NoReductionValue | PairValue | CrashValue
)


@dataclass(frozen=True)
class ProbeRecord:
    schema_version: int
    record_id: str
    domain: str
    op: str
    params: dict[str, Any]
    inputs: dict[str, AbstractValue]
    output: AbstractValue
    pretty: str
    wave: int = 0
    seed: int | None = None


@dataclass(frozen=True)
class EncodedQuery:
    record_id: str
    domain: str
    op: str
    logic: str
    trivial_sound: bool
    precheck_failure: str | None
    witness_vars: tuple[str, ...]
    declarations: tuple[str, ...]
    assertions: tuple[str, ...]

    def to_standalone_smt2(self) -> str:
        lines = [
            f"; Soundness negation check for {self.record_id} ({self.domain}/{self.op})",
            f"(set-logic {self.logic})",
            "(set-option :produce-models true)",
            *self.declarations,
            *self.assertions,
            "(check-sat)",
        ]
        if self.witness_vars:
            vars_s = " ".join(self.witness_vars)
            lines.append(f"(get-value ({vars_s}))")
        lines.append("(exit)")
        return "\n".join(lines) + "\n"


@dataclass(frozen=True)
class CheckResult:
    record_id: str
    domain: str
    op: str
    status: VerdictStatus
    pretty: str
    elapsed_ms: float
    logic: str
    witness: str | None = None
    detail: str | None = None
    cross_check: str | None = None
    smt2_path: str | None = None
    allowlisted: bool = False
    wave: int = 0
    seed: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.record_id,
            "domain": self.domain,
            "op": self.op,
            "status": self.status,
            "pretty": self.pretty,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "logic": self.logic,
            "witness": self.witness,
            "detail": self.detail,
            "cross_check": self.cross_check,
            "smt2_path": self.smt2_path,
            "allowlisted": self.allowlisted,
            "wave": self.wave,
            "seed": self.seed,
        }


@dataclass
class DomainStats:
    total: int = 0
    sound: int = 0
    trivial_sound: int = 0
    unsound: int = 0
    unsound_allowlisted: int = 0
    unknown: int = 0
    timeout: int = 0
    error: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "total": self.total,
            "sound": self.sound,
            "trivial_sound": self.trivial_sound,
            "unsound": self.unsound,
            "unsound_allowlisted": self.unsound_allowlisted,
            "unknown": self.unknown,
            "timeout": self.timeout,
            "error": self.error,
        }


@dataclass
class RunReport:
    schema_version: int = 1
    frama_c_version: str = ""
    solver: str = "z3"
    cross_check_solver: str | None = None
    profile: str = "quick"
    seed: int = 42
    domains_requested: str = "all"
    budget_seconds: float = 0.0
    fuzz_only: bool = False
    wave_size: int = 10
    waves_completed: int = 0
    wave_seeds: list[int] = field(default_factory=list)
    stopped_by_budget: bool = False
    wall_s: float = 0.0
    probe_wall_s: float = 0.0
    verify_wall_s: float = 0.0
    totals: DomainStats = field(default_factory=DomainStats)
    by_domain: dict[str, DomainStats] = field(default_factory=dict)
    by_op: dict[str, DomainStats] = field(default_factory=dict)
    counterexamples: list[CheckResult] = field(default_factory=list)
    non_sound_other: list[CheckResult] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "frama_c_version": self.frama_c_version,
            "solver": self.solver,
            "cross_check_solver": self.cross_check_solver,
            "profile": self.profile,
            "seed": self.seed,
            "domains_requested": self.domains_requested,
            "budget_seconds": self.budget_seconds,
            "fuzz_only": self.fuzz_only,
            "wave_size": self.wave_size,
            "waves_completed": self.waves_completed,
            "wave_seeds": self.wave_seeds,
            "stopped_by_budget": self.stopped_by_budget,
            "wall_s": round(self.wall_s, 3),
            "probe_wall_s": round(self.probe_wall_s, 3),
            "verify_wall_s": round(self.verify_wall_s, 3),
            "totals": self.totals.to_dict(),
            "by_domain": {k: v.to_dict() for k, v in sorted(self.by_domain.items())},
            "by_op": {k: v.to_dict() for k, v in sorted(self.by_op.items())},
            "counterexamples": [c.to_dict() for c in self.counterexamples],
            "non_sound_other": [c.to_dict() for c in self.non_sound_other],
        }


def parse_abstract_value(raw: dict[str, Any]) -> AbstractValue:
    kind = raw.get("kind")
    if kind == "bottom":
        return BottomValue()
    if kind == "int_set":
        vals = tuple(int(v) for v in raw["values"])
        return IntSetValue(values=vals)
    if kind == "int_interval":
        lo = None if raw["min"] is None else int(raw["min"])
        hi = None if raw["max"] is None else int(raw["max"])
        rem = int(raw["rem"])
        modu = int(raw["modu"])
        if modu <= 0:
            raise ValueError(f"Invalid int_interval modulus: {modu}")
        return IntIntervalValue(min_val=lo, max_val=hi, rem=rem, modu=modu)
    if kind == "fval":
        prec = raw["prec"]
        if prec not in ("single", "double"):
            raise ValueError(f"Unsupported float precision: {prec!r}")
        return FvalValue(
            prec=prec,
            min_hex=raw.get("min_hex"),
            max_hex=raw.get("max_hex"),
            nan=bool(raw["nan"]),
            bounds_exact=bool(raw.get("bounds_exact", True)),
            min_hex64=raw.get("min_hex64"),
            max_hex64=raw.get("max_hex64"),
        )
    if kind == "truth":
        val = raw["value"]
        if val not in ("true", "false", "unknown"):
            raise ValueError(f"Invalid truth literal: {val!r}")
        return TruthValue(value=val)
    if kind == "no_reduction":
        return NoReductionValue()
    if kind == "pair":
        return PairValue(
            left=parse_abstract_value(raw["left"]),
            right=parse_abstract_value(raw["right"]),
        )
    if kind == "crash":
        return CrashValue(message=str(raw.get("message", "unknown crash")))
    raise ValueError(f"Unknown abstract value kind: {kind!r}")


def parse_probe_record(raw: dict[str, Any]) -> ProbeRecord:
    raw_seed = raw.get("seed")
    return ProbeRecord(
        schema_version=int(raw["schema_version"]),
        record_id=str(raw["id"]),
        domain=str(raw["domain"]),
        op=str(raw["op"]),
        params=dict(raw.get("params", {})),
        inputs={str(k): parse_abstract_value(v) for k, v in raw["inputs"].items()},
        output=parse_abstract_value(raw["output"]),
        pretty=str(raw.get("pretty", "")),
        wave=int(raw.get("wave", 0)),
        seed=None if raw_seed is None else int(raw_seed),
    )
