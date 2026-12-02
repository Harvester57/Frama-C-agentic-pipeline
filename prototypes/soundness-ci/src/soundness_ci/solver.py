"""Persistent incremental SMT solver runner (Z3 / CVC5) with watchdog & cross-checking."""

from __future__ import annotations

import os
import selectors
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Literal

from soundness_ci.schema import CheckResult, EncodedQuery, ProbeRecord, VerdictStatus

SolverName = Literal["z3", "cvc5"]

_END_CHECK = "__SOUNDNESS_END_CHECK__"
_END_AUX = "__SOUNDNESS_END_AUX__"
_END_POP = "__SOUNDNESS_END_POP__"


def _solver_cmd(solver: SolverName, timeout_ms: int, incremental: bool) -> list[str]:
    if solver == "z3":
        if incremental:
            return ["z3", "-in", "-smt2"]
        return ["z3", f"-T:{max(1, (timeout_ms + 999) // 1000)}", "-smt2", "-in"]
    if solver == "cvc5":
        base = [
            "cvc5",
            "--lang=smt2",
            "--produce-models",
            f"--tlimit-per={timeout_ms}",
        ]
        if incremental:
            base.append("--incremental")
        return base
    raise ValueError(f"Unsupported solver: {solver!r}")


def _logic_for_solver(solver: SolverName, logic: str) -> str:
    # Both Z3 4.13.3 and CVC5 1.1.2 accept QF_LIA, QF_NIA, QF_BV, QF_FP, and QF_BVFP.
    del solver
    return logic


@dataclass
class _SolverReply:
    status: VerdictStatus
    witness: str | None = None
    detail: str | None = None
    elapsed_ms: float = 0.0


class IncrementalSolverSession:
    """One persistent SMT solver process pinned to a single SMT-LIB2 logic."""

    def __init__(self, solver: SolverName, logic: str, timeout_ms: int) -> None:
        self.solver = solver
        self.logic = logic
        self.timeout_ms = timeout_ms
        self._proc: subprocess.Popen[bytes] | None = None
        self._hard_timeout_s = max(5.0, (timeout_ms / 1000.0) * 3.0 + 3.0)

    def _start(self) -> None:
        self.close()
        cmd = _solver_cmd(self.solver, self.timeout_ms, incremental=True)
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        eff_logic = _logic_for_solver(self.solver, self.logic)
        header = [
            f"(set-logic {eff_logic})",
            "(set-option :produce-models true)",
        ]
        if self.solver == "z3":
            header.append(f"(set-option :timeout {self.timeout_ms})")
        self._send("\n".join(header) + "\n")

    def close(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.stdin is not None:
                try:
                    proc.stdin.write(b"(exit)\n")
                    proc.stdin.flush()
                except OSError:
                    pass
                proc.stdin.close()
        finally:
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()

    def _send(self, text: str) -> None:
        assert self._proc is not None and self._proc.stdin is not None
        self._proc.stdin.write(text.encode("utf-8"))
        self._proc.stdin.flush()

    def _read_until_sentinel(self, sentinel: str, deadline: float) -> list[str] | None:
        """Read stdout lines until sentinel appears; return None on timeout or EOF."""
        assert self._proc is not None and self._proc.stdout is not None
        stdout = self._proc.stdout
        lines: list[str] = []
        buf = bytearray()
        # Use select() on POSIX; on Windows fallback to blocking readline (CI runs in Linux container).
        use_selector = os.name != "nt"
        sel: selectors.BaseSelector | None = selectors.DefaultSelector() if use_selector else None
        if sel is not None:
            sel.register(stdout, selectors.EVENT_READ)
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                if sel is not None:
                    events = sel.select(timeout=remaining)
                    if not events:
                        return None
                    chunk = os.read(stdout.fileno(), 4096)
                    if not chunk:
                        return None
                    buf.extend(chunk)
                    while b"\n" in buf:
                        nl = buf.index(b"\n")
                        raw_line = bytes(buf[:nl]).decode("utf-8", errors="replace").rstrip("\r")
                        del buf[: nl + 1]
                        if raw_line.strip().strip('"') == sentinel:
                            return lines
                        lines.append(raw_line)
                else:
                    raw = stdout.readline()
                    if not raw:
                        return None
                    text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                    if text.strip().strip('"') == sentinel:
                        return lines
                    lines.append(text)
        finally:
            if sel is not None:
                sel.close()

    def check(self, query: EncodedQuery) -> _SolverReply:
        t0 = time.monotonic()
        if self._proc is None or self._proc.poll() is not None:
            self._start()

        script_lines = [
            "(push 1)",
            *query.declarations,
            *query.assertions,
            "(check-sat)",
            f'(echo "{_END_CHECK}")',
        ]
        deadline = t0 + self._hard_timeout_s
        try:
            self._send("\n".join(script_lines) + "\n")
            reply_lines = self._read_until_sentinel(_END_CHECK, deadline)
        except OSError as exc:
            self.close()
            return _SolverReply(
                status="error",
                detail=f"solver I/O error: {exc}",
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
            )

        if reply_lines is None:
            self.close()
            return _SolverReply(
                status="timeout",
                detail=f"hard timeout ({self._hard_timeout_s:.1f}s) or unexpected EOF",
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
            )

        non_empty = [ln.strip() for ln in reply_lines if ln.strip()]
        verdict_token = non_empty[-1] if non_empty else ""
        has_error = any(ln.startswith("(error") for ln in non_empty)

        if has_error or verdict_token not in ("sat", "unsat", "unknown"):
            self.close()
            return _SolverReply(
                status="error",
                detail="; ".join(non_empty) or "empty solver reply",
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
            )

        witness: str | None = None
        detail: str | None = None
        status: VerdictStatus

        if verdict_token == "unsat":
            status = "sound"
        elif verdict_token == "sat":
            status = "unsound"
            if query.witness_vars:
                vars_s = " ".join(query.witness_vars)
                try:
                    self._send(f'(get-value ({vars_s}))\n(echo "{_END_AUX}")\n')
                    model_lines = self._read_until_sentinel(_END_AUX, time.monotonic() + 3.0)
                    if model_lines is not None:
                        witness = " ".join(ln.strip() for ln in model_lines if ln.strip())
                except OSError:
                    self.close()
                    return _SolverReply(
                        status="unsound",
                        witness=None,
                        detail="sat returned, failed reading model",
                        elapsed_ms=(time.monotonic() - t0) * 1000.0,
                    )
        else:
            # Distinguish timeout vs solver incomplete ("unknown")
            status = "unknown"
            try:
                self._send(f'(get-info :reason-unknown)\n(echo "{_END_AUX}")\n')
                info_lines = self._read_until_sentinel(_END_AUX, time.monotonic() + 2.0)
                if info_lines:
                    detail = " ".join(ln.strip() for ln in info_lines if ln.strip())
                    low = detail.lower()
                    if "timeout" in low or "canceled" in low or "resourceout" in low:
                        status = "timeout"
            except OSError:
                self.close()
                return _SolverReply(
                    status=status,
                    detail=detail,
                    elapsed_ms=(time.monotonic() - t0) * 1000.0,
                )

        # Clean pop; if solver errored or timed out, restart to stay clean
        if status in ("timeout", "error"):
            self.close()
        else:
            try:
                self._send(f'(pop 1)\n(echo "{_END_POP}")\n')
                popped = self._read_until_sentinel(_END_POP, time.monotonic() + 2.0)
                if popped is None:
                    self.close()
            except OSError:
                self.close()

        return _SolverReply(
            status=status,
            witness=witness,
            detail=detail,
            elapsed_ms=(time.monotonic() - t0) * 1000.0,
        )


def run_standalone_smt2(solver: SolverName, query: EncodedQuery, timeout_ms: int) -> _SolverReply:
    """Run one query in a fresh solver subprocess (used for independent cross-checking)."""
    t0 = time.monotonic()
    eff_logic = _logic_for_solver(solver, query.logic)
    smt2 = query.to_standalone_smt2().replace(f"(set-logic {query.logic})", f"(set-logic {eff_logic})", 1)
    cmd = _solver_cmd(solver, timeout_ms, incremental=False)
    hard_s = max(4.0, (timeout_ms / 1000.0) * 2.0 + 2.0)
    try:
        proc = subprocess.run(
            cmd,
            input=smt2.encode("utf-8"),
            capture_output=True,
            timeout=hard_s,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return _SolverReply(
            status="timeout",
            detail=f"standalone {solver} timeout ({hard_s:.1f}s)",
            elapsed_ms=(time.monotonic() - t0) * 1000.0,
        )
    except OSError as exc:
        return _SolverReply(
            status="error",
            detail=f"standalone {solver} failed: {exc}",
            elapsed_ms=(time.monotonic() - t0) * 1000.0,
        )

    out_lines = [ln.strip() for ln in proc.stdout.decode("utf-8", errors="replace").splitlines() if ln.strip()]
    err_text = proc.stderr.decode("utf-8", errors="replace").strip()
    elapsed = (time.monotonic() - t0) * 1000.0
    if not out_lines:
        return _SolverReply(status="error", detail=err_text or f"rc={proc.returncode}", elapsed_ms=elapsed)
    first = out_lines[0]
    if first == "unsat":
        return _SolverReply(status="sound", elapsed_ms=elapsed)
    if first == "sat":
        witness = " ".join(out_lines[1:]) if len(out_lines) > 1 else None
        return _SolverReply(status="unsound", witness=witness, elapsed_ms=elapsed)
    if first == "unknown":
        return _SolverReply(status="unknown", detail=" ".join(out_lines[1:]) or err_text or None, elapsed_ms=elapsed)
    return _SolverReply(
        status="error", detail=" ".join(out_lines) + (f" | {err_text}" if err_text else ""), elapsed_ms=elapsed
    )


def solver_available(solver: SolverName) -> bool:
    return shutil.which(solver) is not None


def _run_chunk(
    solver: SolverName,
    logic: str,
    chunk: list[tuple[ProbeRecord, EncodedQuery]],
    timeout_ms: int,
    cross_check_solver: SolverName | None,
    deadline: float | None = None,
) -> list[tuple[CheckResult, EncodedQuery]]:
    results: list[tuple[CheckResult, EncodedQuery]] = []
    session = IncrementalSolverSession(solver=solver, logic=logic, timeout_ms=timeout_ms)
    try:
        for rec, query in chunk:
            if deadline is not None and time.monotonic() >= deadline:
                break
            reply = session.check(query)
            cross_note: str | None = None
            if (
                reply.status in ("timeout", "unknown")
                and cross_check_solver is not None
                and (deadline is None or time.monotonic() < deadline)
            ):
                fb = run_standalone_smt2(cross_check_solver, query, timeout_ms=timeout_ms)
                if fb.status in ("sound", "unsound"):
                    reply = _SolverReply(
                        status=fb.status,
                        witness=fb.witness,
                        detail=f"resolved_by:{cross_check_solver}",
                        elapsed_ms=reply.elapsed_ms + fb.elapsed_ms,
                    )
                    cross_note = f"{cross_check_solver}:{fb.status}"
            elif reply.status == "unsound" and cross_check_solver is not None:
                cc = run_standalone_smt2(cross_check_solver, query, timeout_ms=max(timeout_ms, 5000))
                cross_note = f"{cross_check_solver}:{cc.status}"
                if cc.witness and not reply.witness:
                    reply = _SolverReply(
                        status=reply.status,
                        witness=cc.witness,
                        detail=reply.detail,
                        elapsed_ms=reply.elapsed_ms,
                    )
            results.append(
                (
                    CheckResult(
                        record_id=rec.record_id,
                        domain=rec.domain,
                        op=rec.op,
                        status=reply.status,
                        pretty=rec.pretty,
                        elapsed_ms=reply.elapsed_ms,
                        logic=query.logic,
                        witness=reply.witness,
                        detail=reply.detail,
                        cross_check=cross_note,
                        wave=rec.wave,
                        seed=rec.seed,
                    ),
                    query,
                )
            )
    finally:
        session.close()
    return results


def verify_queries(
    items: list[tuple[ProbeRecord, EncodedQuery]],
    *,
    solver: SolverName = "z3",
    cross_check_solver: SolverName | None = "cvc5",
    timeout_ms: int = 2000,
    workers: int = 4,
    deadline: float | None = None,
) -> list[tuple[CheckResult, EncodedQuery]]:
    """Verify encoded queries in parallel using persistent per-logic solver sessions."""
    immediate: list[tuple[CheckResult, EncodedQuery]] = []
    by_logic: dict[str, list[tuple[ProbeRecord, EncodedQuery]]] = {}

    for rec, query in items:
        if query.precheck_failure is not None:
            immediate.append(
                (
                    CheckResult(
                        record_id=rec.record_id,
                        domain=rec.domain,
                        op=rec.op,
                        status="unsound",
                        pretty=rec.pretty,
                        elapsed_ms=0.0,
                        logic=query.logic,
                        detail=query.precheck_failure,
                        wave=rec.wave,
                        seed=rec.seed,
                    ),
                    query,
                )
            )
        elif query.trivial_sound:
            immediate.append(
                (
                    CheckResult(
                        record_id=rec.record_id,
                        domain=rec.domain,
                        op=rec.op,
                        status="sound",
                        pretty=rec.pretty,
                        elapsed_ms=0.0,
                        logic=query.logic,
                        detail="trivial",
                        wave=rec.wave,
                        seed=rec.seed,
                    ),
                    query,
                )
            )
        else:
            by_logic.setdefault(query.logic, []).append((rec, query))

    if not by_logic:
        return immediate

    eff_cross: SolverName | None = (
        cross_check_solver if (cross_check_solver is not None and solver_available(cross_check_solver)) else None
    )

    # Split each logic bucket into balanced chunks and interleave across logics
    # so deadline-stopped runs still sample every theory evenly.
    per_logic_chunks: list[list[tuple[str, list[tuple[ProbeRecord, EncodedQuery]]]]] = []
    max_workers = max(1, workers)
    for logic, bucket in sorted(by_logic.items()):
        # Strided round-robin sharding spreads heavy Double mul/div/sqrt evenly across workers.
        shard_count = min(max_workers * 2, max(1, len(bucket) // 50))
        logic_shards: list[tuple[str, list[tuple[ProbeRecord, EncodedQuery]]]] = []
        if shard_count <= 1:
            logic_shards.append((logic, bucket))
        else:
            for i in range(shard_count):
                shard = bucket[i::shard_count]
                if shard:
                    logic_shards.append((logic, shard))
        per_logic_chunks.append(logic_shards)

    chunks: list[tuple[str, list[tuple[ProbeRecord, EncodedQuery]]]] = []
    max_len = max((len(s) for s in per_logic_chunks), default=0)
    for idx in range(max_len):
        for logic_shards in per_logic_chunks:
            if idx < len(logic_shards):
                chunks.append(logic_shards[idx])

    collected = list(immediate)
    if max_workers == 1 or len(chunks) == 1:
        for logic, chunk in chunks:
            if deadline is not None and time.monotonic() >= deadline:
                break
            collected.extend(_run_chunk(solver, logic, chunk, timeout_ms, eff_cross, deadline))
    else:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futs = [
                pool.submit(_run_chunk, solver, logic, chunk, timeout_ms, eff_cross, deadline)
                for logic, chunk in chunks
            ]
            for fut in as_completed(futs):
                collected.extend(fut.result())

    # Deterministic order matching record IDs
    collected.sort(key=lambda pair: pair[0].record_id)
    return collected
