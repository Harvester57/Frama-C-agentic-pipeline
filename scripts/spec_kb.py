#!/usr/bin/env python3
"""
Specification knowledge base (KBSpec-style, arXiv:2606.21339v2) for ACSL.

Two sources, merged at query time:
  - seed: section-level items sliced out of the greppable reference manuals
    (docs/references/INDEX.md lines `<path>:<first>-<last>  <title>  (p. N)`),
    built once per run into `<overlay>/reports/kb/seed.json`;
  - evolved: (error -> fix) repair items mined from finished prover tasks
    (agents/<id>/scratch/candidates WP reports + artifacts/*.patch), with
    KBSpec's helpfulness triplet <helpful, harmful, neutral> and top-L pruning,
    stored in `<overlay>/reports/kb/evolved.json`.

Retrieval is deterministic keyword overlap (no embedding model in the container):
ACSL built-ins (`\\valid`, `\\separated`, ...) plus identifiers, scored against a
query built from the function's features, frame skeleton and loop classes.

Used in two places: the prover brief gets a "Retrieved ACSL Knowledge" section at
dispatch (workspace_overlay.prepare_agent, `<!-- spec-kb -->` sentinel), and
run_wp_function.derive_wp_diagnostic_hints turns failed goals into repair-pattern
hints from the evolved KB.

A third store records dead ends (`<overlay>/reports/kb/obstructions.json`, filled by
`mine_run`): clauses the E-ACSL guardrail refuted on a corpus input, and strengthening
requests a callee prover tried and could not prove. They have no helpfulness triplet, so
they are never pruned by the evolved KB's top-L ranking. Prover and breaker briefs get a
"Known Dead Ends (Do Not Repeat)" section from them (`obstructions_section_for`).

Both mined stores are filled during the run: wp_scheduler.py `complete` calls
`mine_after_complete` after every accepted result, and `mine_run` scores each agent once.
"""

import argparse
import hashlib
import os
import re
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from framac_common import atomic_write_json, load_json_optional, run_lock, utc_now  # noqa: E402

KB_SENTINEL = "<!-- spec-kb -->"
KB_SCHEMA = 1
MAX_ITEM_CHARS = 1200
TOP_G = 3
MAX_CURATED_ITEMS = 2
MAX_CURATED_CHARS = 900
TOP_L_EVOLVED = 50
MAX_REPAIR_HINTS = 3
STRICT_ENV = "FRAMAC_SPEC_KB_STRICT"


def strict_retrieval_enabled() -> bool:
    """True when FRAMAC_SPEC_KB_STRICT is enabled (default on; set =off for A/B rollback)."""
    return os.environ.get(STRICT_ENV, "on").strip().lower() not in ("0", "false", "off", "no")


def _loop_subkind(text: str) -> str | None:
    low = text.lower()
    if "established" in low:
        return "established"
    if "preserved" in low:
        return "preserved"
    return None


def _evolved_item_kind(item: dict[str, Any]) -> str:
    err = str(item.get("error") or "")
    return err.split(":", 1)[0] if ":" in err else ""


OBSTRUCTIONS_FILE = "obstructions.json"
OBSTRUCTION_SCHEMA = 1
MAX_OBSTRUCTIONS_RENDERED = 10
MAX_OBSTRUCTIONS_STORED = 500
MAX_NOTE_CHARS = 160
# wp_scheduler._emit_negotiations: a request the scheduler never sent to a callee prover (callee not found,
# self-request, caps, callee not provable). It says nothing about the clause itself.
STRUCTURAL_REJECTION_PREFIX = "not dispatched:"
# A parent WP re-check refused for memory (run_wp_function.py): WP never ran, so it says nothing about the clause either.
MEMORY_REFUSAL_NOTE = "insufficient_memory"

_STOPWORDS = frozenset(
    """the a an and or not if else for while do return int char void long short unsigned signed const
    static struct union enum typedef sizeof this that with then is in of to from by on at as it its
    be been are was were can may must should will would has have had do does did void true false null
    integer boolean logic predicate axiom lemma ghost assigns requires ensures invariant variant
    decreases terminates exits behavior complete disjoint behaviors""".split()
)

_ACSL_BUILTIN_RE = re.compile(r"\\[a-z_][a-z_0-9]*")
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_INDEX_LINE_RE = re.compile(r"^(\S+?\.md):(\d+)-(\d+)\s+(.+?)\s*\(p\. \d+\)\s*$")
_ACSL_LINE_RE = re.compile(
    r"\\(?:valid|valid_read|valid_string|valid_read_string|valid_read_nstring|separated|forall|exists|at|result|old|nothing|initialized|freeable|fresh|allocable|base_addr|block_length|offset|strlen|is_NaN|is_finite|integer|true|false)"
    r"|\b(?:loop\s+invariant|loop\s+assigns|loop\s+variant|assigns|requires|ensures|assert|decreases|terminates|exits|behavior|lemma|predicate|calls)\b"
)


def _keywords(text: str) -> set[str]:
    kws = {m.group(0) for m in _ACSL_BUILTIN_RE.finditer(text or "")}
    for w in _IDENT_RE.findall(text or ""):
        lw = w.lower()
        if len(lw) > 2 and lw not in _STOPWORDS:
            kws.add(lw)
    return kws


# ---------------------------------------------------------------------------
# Seed KB from the reference manuals
# ---------------------------------------------------------------------------


def build_seed_kb(references_dir: Path) -> dict:
    """One item per INDEX.md section line, sliced out of the manual it points at."""
    items: list[dict] = []
    index = Path(references_dir) / "INDEX.md"
    if not index.is_file():
        return {"schema": KB_SCHEMA, "kind": "seed", "items": []}
    for line in index.read_text(encoding="utf-8", errors="replace").splitlines():
        m = _INDEX_LINE_RE.match(line.strip())
        if not m:
            continue
        rel, first, last, title = m.group(1), int(m.group(2)), int(m.group(3)), m.group(4).strip()
        manual = Path(references_dir) / rel
        if not manual.is_file():
            continue
        lines = manual.read_text(encoding="utf-8", errors="replace").splitlines()
        content = "\n".join(lines[max(0, first - 1) : last]).strip()
        if not content:
            continue
        if len(content) > MAX_ITEM_CHARS:
            content = content[:MAX_ITEM_CHARS] + "\n..."
        items.append(
            {
                "id": f"{rel}#{first}-{last}",
                "source": f"{rel}:{first}-{last}",
                "title": title,
                "content": content,
                "keywords": sorted(_keywords(title + "\n" + content[:3000])),
            }
        )
    return {"schema": KB_SCHEMA, "kind": "seed", "items": items, "built_at": utc_now()}


def query_kb(kb: dict, query: str, top_g: int = TOP_G) -> list[dict]:
    """Top-G items by keyword overlap with `query`; empty when nothing overlaps."""
    qk = _keywords(query)
    if not qk:
        return []
    scored = []
    for item in kb.get("items") or []:
        score = len(set(item.get("keywords") or []) & qk)
        if score:
            scored.append((score, item))
    scored.sort(key=lambda t: (-t[0], t[1].get("id", "")))
    return [item for _, item in scored[:top_g]]


# ---------------------------------------------------------------------------
# Query from a function's facts
# ---------------------------------------------------------------------------

_FEATURE_QUERY = {
    "loops": "loop invariant loop assigns loop variant decreases termination",
    "loop_reads_earlier_writes": "loop invariant forall earlier loop finished range",
    "in_place_loop": "loop invariant in-place processed unprocessed \\at LoopEntry",
    "strided_writes": "loop invariant strided linear range",
    "read_only_loop": "loop assigns loop invariant read-only loop",
    "macro_loops": "macro loop annotation preprocessor",
    "pointer_walk": "pointer walk loop invariant \\at base_addr offset pointer difference",
    "strings": "valid_read_string valid_read_nstring valid_string strlen nul terminated string",
    "floats": "\\is_NaN \\is_finite floating point",
    "unions": "union equality \\with struct",
    "structs": "struct field equality \\initialized padding",
    "arrays": "array \\valid_read range quantifier \\forall integer index",
    "division": "division modulo partial term guard",
    "bitwise": "bitwise shift",
    "nonlinear": "nonlinear arithmetic",
    "switch": "switch statement",
    "goto": "goto label",
    "indirect_calls": "calls function pointer \\valid_function indirect",
    "recursion": "decreases recursion lemma ghost inductive",
    "alloc": "allocates frees \\freeable \\fresh malloc dynamic allocation",
    "pointer_params": "\\valid \\separated pointer parameter",
    "pointer_len_params": "\\valid_read (0 .. n - 1) len > 0 zero-length buffer",
    "assert_literal": "assert unreachable \\false string literal",
}


def function_query(record: dict) -> str:
    """The retrieval query for one function: feature keywords + skeleton + loop classes."""
    feats = record.get("features") or {}
    parts = [_FEATURE_QUERY[name] for name, on in sorted(feats.items()) if on and name in _FEATURE_QUERY]
    q = " ".join(parts)
    skel = record.get("frame_skeleton") or {}
    for s in skel.get("separated") or []:
        q += " \\separated " + str(s.get("clause") or "")
    for a in skel.get("assigns") or []:
        q += " assigns \\from " + str(a.get("clause") or "")
    for loop in record.get("loops") or []:
        vc = loop.get("var_classes") or {}
        if vc.get("inductive"):
            q += " inductive loop invariant accumulator"
        if loop.get("guard"):
            q += " loop guard " + str(loop["guard"])
    for _ in record.get("may_alias") or []:
        q += " \\separated aliasing overlap"
    return q


# ---------------------------------------------------------------------------
# Curated specification patterns (feature-matched, separate from seed/evolved)
# ---------------------------------------------------------------------------
#
# Curated ACSL specification patterns adapted from evdenis/acsl-skills@4f913e2
# (MIT License, Copyright (c) 2026 Denis Efremov). Rewritten in this pipeline's
# own words and constrained to the WP + E-ACSL intersection (pure-ACSL, no C
# edits, no unguarded \old dereferences, no loop-entry labels, no nullable-or-
# valid_read disjunctions, no <==>).

CURATED_PATTERNS: tuple[dict[str, Any], ...] = (
    {
        "id": "curated:parser_progress",
        "source": "curated:acsl-skills@4f913e2/parsers.md",
        "title": "Parser progress bounds, errors without behaviors, and offset exports",
        "priority": 30,
        "content": r"""/*@ requires window: len > 0 ==> \valid_read(buf + (0 .. len - 1));
    requires out:    \valid(out) && \valid(eaten);
    requires sep:    \separated(out, eaten, buf + (0 .. len - 1));
    terminates \true;
    exits \false;
    assigns *out, *eaten;
    ensures sign:     \result == 0 || \result == -1;
    ensures progress: \result == 0 ==> 1 <= *eaten <= len;
*/
Both halves of `progress` matter: `*eaten <= len` proves the caller's `remain -= eaten` safe, and `1 <= *eaten` decreases `loop variant remain;`.
Use guarded `ensures` (`\result == 0 ==> ...`), not named `behavior` blocks; for an in-out `*off`, guard `\old` derefs (`\old(off == \null ? (size_t)0 : *off) < *off <= len`).
For cursor returns, export `\base_addr(\result) == \base_addr(\old(buf))` and `0 <= \result - \old(buf) <= \old(len)`. Keep `assigns \nothing;` on pure parsers; never edit C code.""",
    },
    {
        "id": "curated:quantified_base_restate",
        "source": "curated:acsl-skills@4f913e2/loops.md",
        "title": "Restate quantified loop invariants over the entry/base pointer",
        "priority": 20,
        "content": r"""/*@ ghost const unsigned char *base = buf; */
buf += 2;
/*@ loop invariant bound: 0 <= i <= 4;
    loop invariant cur:   \forall integer k; 0 <= k < i     ==> '0' <= buf[k] <= '9';
    loop invariant entry: \forall integer k; 2 <= k < i + 2 ==> '0' <= base[k] <= '9';
    loop assigns i;
    loop variant 4 - i;
*/
SMT solvers match `\forall` triggers syntactically: an invariant stated only over an advanced pointer `buf[k]` can stall or return `Unknown` on a later precondition or `ensures` written over the entry pointer (`base[10]` or `\old(buf)[10]`).
Capture an unmodified base pointer via a formal or `/*@ ghost const T *base = buf; */` and restate the quantified fact directly over `base[k]` with chained `integer` bounds (`lo <= k < hi`).
Avoid loop-entry labels (skipped by E-ACSL) and keep quantified invariants on bounded loops.""",
    },
    {
        "id": "curated:search_loop_witness",
        "source": "curated:acsl-skills@4f913e2/loops.md",
        "title": "Backward scan signed -1 bound and search/running-result witness",
        "priority": 10,
        "content": r"""/* Backward scan (signed index, stops at i == -1 when not found): */
/*@ loop invariant bound: -1 <= i <= n - 1;
    loop invariant miss:  \forall integer k; i + 1 <= k < n ==> a[k] != target;
    loop assigns i;
    loop variant i + 1;
*/
/* Running best/match (universal bound + existential witness): */
/*@ loop invariant bound: 1 <= i <= n;
    loop invariant upper: \forall integer k; 0 <= k < i ==> a[k] <= m;
    loop invariant wit:   \exists integer k; 0 <= k < i && a[k] == m;
    loop assigns i, m;
    loop variant n - i;
*/
A backward scan over a signed index exits at `i == -1`: state `-1 <= i <= n - 1`, `loop variant i + 1;` (non-negative), and chained suffix bounds `i + 1 <= k < n` (E-ACSL requires `<=` on the lower bound).
Pair a running-result universal invariant with an existential witness (`\exists integer k; 0 <= k < i && ...`) or ghost index.""",
    },
)

_INT_RETURN_RE = re.compile(r"\b(?:int|long|short|s?size_t|ptrdiff_t|off_t|u?int[A-Za-z0-9_]*)\b")
_DECREMENT_RE = re.compile(r"--|-=\s*1\b|-\s*1\b")
_BYTE_BUFFER_TYPE_RE = re.compile(r"\b(?:(?:un)?signed\s+char|char|void|u?int8_t|pb_byte_t|byte_t|uint8|int8)\b")
_LENGTH_TYPE_RE = re.compile(
    r"\b(?:s?size_t|ptrdiff_t|off_t|int|unsigned(?:\s+(?:int|long|short))?|long|short|u?int(?:16|32|64)_t)\b"
)
_LENGTH_NAME_RE = re.compile(
    r"(?:^|_)(?:len|length|size|sz|cap|capacity|cnt|count|num|amount|bytes|nbytes|rem|remain|remaining|max|limit|off|offset|pos|idx|index|n)(?:$|_|\d)"
    r"|(?:Len|Length|Size|Count|Amount|Bytes|Remain|Max|Limit|Offset)$"
)
_PTR_INDEX_DEREF_RE = re.compile(r"\*\s*\([^)]*[+-]")


def _is_integer_return_type(ret: Any) -> bool:
    text = " ".join(str(ret or "").split())
    if not text or "*" in text or text == "void":
        return False
    if any(tok in text.split() for tok in ("struct", "union", "enum", "float", "double", "_Bool", "bool")):
        return False
    return bool(_INT_RETURN_RE.search(text))


def _is_byte_pointer_return_type(ret: Any) -> bool:
    """True for cursor-returning byte/char/void pointers (e.g. `const void *`, `const uint8_t *`)."""
    text = " ".join(str(ret or "").split())
    if text.count("*") != 1:
        return False
    if any(tok in text.split() for tok in ("struct", "union", "enum")):
        return False
    return bool(_BYTE_BUFFER_TYPE_RE.search(text))


def _is_byte_buffer_formal(formal: dict[str, Any]) -> bool:
    """True for a single-indirection byte/char/void buffer pointer formal, not `struct Foo *` or `char **`."""
    if formal.get("kind") != "pointer":
        return False
    pointee = " ".join(str(formal.get("pointee") or "").split())
    pointee_canon = " ".join(str(formal.get("pointee_canon") or "").split())
    if "*" in pointee or "*" in pointee_canon:
        return False
    if "char_like" in formal:
        return bool(formal.get("char_like"))
    for candidate in (pointee_canon, pointee):
        if candidate:
            if any(tok in candidate.split() for tok in ("struct", "union", "enum")):
                return False
            return bool(_BYTE_BUFFER_TYPE_RE.search(candidate))
    ftype = " ".join(str(formal.get("type") or "").split())
    if ftype:
        if ftype.count("*") != 1 or any(tok in ftype.split() for tok in ("struct", "union", "enum")):
            return False
        return bool(_BYTE_BUFFER_TYPE_RE.search(ftype))
    return False


def _is_length_scalar_formal(formal: dict[str, Any]) -> bool:
    """True for an integer length/size scalar formal (excluding booleans, floats, enums, and 1-byte tags)."""
    if formal.get("kind") != "scalar":
        return False
    ftype = " ".join(str(formal.get("type") or "").split())
    if ftype:
        if "*" in ftype or any(
            tok in ftype.split() for tok in ("struct", "union", "enum", "float", "double", "_Bool", "bool")
        ):
            return False
        return bool(_LENGTH_TYPE_RE.search(ftype))
    return bool(_LENGTH_NAME_RE.search(str(formal.get("name") or "")))


def _pointer_formal_count(record: dict[str, Any]) -> int:
    return sum(1 for f in record.get("formals") or [] if isinstance(f, dict) and f.get("kind") == "pointer")


def _expr_has_indexing(expr: Any) -> bool:
    text = str(expr or "")
    return "[" in text or bool(_PTR_INDEX_DEREF_RE.search(text))


def _loop_has_indexed_access(loop: dict[str, Any]) -> bool:
    if loop.get("pointer_walkers") or loop.get("in_place") or loop.get("strided_writes"):
        return True
    for entry in loop.get("memory_writes") or []:
        if isinstance(entry, dict) and _expr_has_indexing(entry.get("lval")):
            return True
    for entry in loop.get("reads") or []:
        if isinstance(entry, dict) and _expr_has_indexing(entry.get("lval")):
            return True
    for ex in loop.get("exits") or []:
        if isinstance(ex, dict) and _expr_has_indexing(ex.get("condition")):
            return True
    return _expr_has_indexing(loop.get("guard"))


def _has_buffer_loop_evidence(record: dict[str, Any], feats: dict[str, Any]) -> bool:
    """Genuine pointer/buffer/array loop evidence; never uses `feats['arrays']` (which aliases `loops`)."""
    if (
        bool(feats.get("pointer_walk"))
        or bool(feats.get("in_place_loop"))
        or bool(feats.get("loop_reads_earlier_writes"))
        or bool(feats.get("strided_writes"))
        or bool(feats.get("strings"))
        or bool(record.get("derived_pointers"))
    ):
        return True
    loops = [lp for lp in record.get("loops") or [] if isinstance(lp, dict)]
    return any(_loop_has_indexed_access(lp) for lp in loops)


def _loop_has_decrement(loop: dict[str, Any]) -> bool:
    if _DECREMENT_RE.search(str(loop.get("header") or "")):
        return True
    for scalar in loop.get("scalars") or []:
        if not isinstance(scalar, dict):
            continue
        for upd in scalar.get("updates") or []:
            if _DECREMENT_RE.search(str(upd or "")):
                return True
    return False


def _loop_has_early_exit(loop: dict[str, Any]) -> bool:
    return any(isinstance(ex, dict) and ex.get("kind") in ("return", "break") for ex in loop.get("exits") or [])


def _has_in_loop_return(record: dict[str, Any]) -> bool:
    return any(isinstance(p, dict) and bool(p.get("in_loop")) for p in record.get("return_paths") or [])


def _has_search_or_backward_loop(record: dict[str, Any]) -> bool:
    loops = [lp for lp in record.get("loops") or [] if isinstance(lp, dict)]
    return any(_loop_has_decrement(lp) or _loop_has_early_exit(lp) for lp in loops) or _has_in_loop_return(record)


def _curated_match_score(pattern_id: str, record: dict[str, Any], feats: dict[str, Any]) -> int:
    if pattern_id == "curated:parser_progress":
        formals = [f for f in record.get("formals") or [] if isinstance(f, dict)]
        has_byte_buf = any(_is_byte_buffer_formal(f) for f in formals)
        has_len = any(_is_length_scalar_formal(f) for f in formals)
        has_ptr = any(f.get("kind") == "pointer" for f in formals)
        returns_cursor = _is_byte_pointer_return_type(record.get("return_type"))
        has_out_ptr = _pointer_formal_count(record) >= 2
        base = (
            (has_byte_buf and has_len)
            or (returns_cursor and has_ptr and has_len)
            or (
                has_byte_buf
                and (bool(feats.get("pointer_walk")) or bool(feats.get("strings")))
                and (has_out_ptr or _is_integer_return_type(record.get("return_type")) or returns_cursor)
            )
        )
        if not base:
            return 0
        if str(record.get("return_type") or "").strip() == "void" and not has_out_ptr:
            return 0
        score = 1
        if _is_integer_return_type(record.get("return_type")) or returns_cursor:
            score += 2
        if len(record.get("return_paths") or []) >= 2:
            score += 1
        if bool(feats.get("pointer_walk")):
            score += 1
        return score

    if pattern_id == "curated:quantified_base_restate":
        if not (bool(feats.get("loops")) and _has_buffer_loop_evidence(record, feats)):
            return 0
        score = 1
        if bool(feats.get("pointer_walk")) or bool(record.get("derived_pointers")):
            score += 3
        if bool(feats.get("in_place_loop")) or bool(feats.get("loop_reads_earlier_writes")):
            score += 2
        if bool(feats.get("strided_writes")) or bool(feats.get("strings")):
            score += 1
        return score

    if pattern_id == "curated:search_loop_witness":
        if not (
            bool(feats.get("loops"))
            and _has_buffer_loop_evidence(record, feats)
            and (_has_search_or_backward_loop(record) or bool(feats.get("read_only_loop")))
        ):
            return 0
        loops = [lp for lp in record.get("loops") or [] if isinstance(lp, dict)]
        score = 1
        if any(_loop_has_decrement(lp) for lp in loops):
            score += 3
        if any(_loop_has_early_exit(lp) for lp in loops) or _has_in_loop_return(record):
            score += 2
        if bool(feats.get("read_only_loop")):
            score += 1
        return score

    return 0


def curated_patterns_for(record: dict[str, Any] | None, max_items: int = MAX_CURATED_ITEMS) -> list[dict[str, Any]]:
    """Feature-keyed curated ACSL patterns for one function (immune to _STOPWORDS and seed KB pool)."""
    if record is None or max_items <= 0:
        return []
    feats = record.get("features") or {}
    if not isinstance(feats, dict):
        return []
    scored: list[tuple[int, int, str, dict[str, Any]]] = []
    for entry in CURATED_PATTERNS:
        pid = str(entry.get("id") or "")
        score = _curated_match_score(pid, record, feats)
        if score > 0:
            scored.append((score, int(entry.get("priority") or 0), pid, entry))
    scored.sort(key=lambda t: (-t[0], -t[1], t[2]))
    return [dict(entry) for _, _, _, entry in scored[:max_items]]


# ---------------------------------------------------------------------------
# Loading and rendering
# ---------------------------------------------------------------------------


def default_references_dir() -> Path:
    env = os.environ.get("FRAMAC_REFERENCES_HOST")
    if env and (Path(env) / "INDEX.md").is_file():
        return Path(env)
    return Path(__file__).resolve().parent.parent / "docs" / "references"


def kb_dir_of(overlay: Path) -> Path:
    return Path(overlay) / "reports" / "kb"


def load_kb(overlay: Path, references_dir: Path | None = None) -> dict:
    """Seed (built once into reports/kb/seed.json) merged with the evolved KB."""
    kb_dir = kb_dir_of(overlay)
    seed_path = kb_dir / "seed.json"
    if not seed_path.is_file():
        try:
            seed = build_seed_kb(references_dir or default_references_dir())
            if seed.get("items"):
                atomic_write_json(seed_path, seed)
        except OSError:
            seed = {"items": []}
    else:
        seed = load_json_optional(seed_path, {})
    evolved = load_json_optional(kb_dir / "evolved.json", {})
    ev_items = list(evolved.get("items") or [])
    if strict_retrieval_enabled():
        ev_items = [it for it in ev_items if not isinstance(it, dict) or int(it.get("helpful") or 0) > 0]
    items = list(seed.get("items") or []) + ev_items
    return {"schema": KB_SCHEMA, "items": items}


def kb_section_for(overlay: Path, record: dict | None, top_g: int = TOP_G) -> str:
    """The brief's 'Retrieved ACSL Knowledge' section, or "" when empty."""
    if record is None:
        return ""
    curated = curated_patterns_for(record)
    items = query_kb(load_kb(overlay), function_query(record), top_g)
    if not curated and not items:
        return ""
    lines = ["## Retrieved ACSL Knowledge", ""]
    if curated:
        lines.extend(
            [
                "### Curated Specification Patterns (Feature-Matched)",
                "",
                "Feature-matched ACSL idioms (WP + E-ACSL intersection; capped at "
                f"{MAX_CURATED_ITEMS} items, kept separate from the manual/evolved top-{top_g} pool):",
                "",
            ]
        )
        for item in curated:
            title = item.get("title") or item.get("id") or "pattern"
            lines.append(f"#### {title} (`{item.get('source', '')}`)")
            lines.append("```")
            lines.append(str(item.get("content") or "")[:MAX_CURATED_CHARS])
            lines.append("```")
        if items:
            lines.extend(["", "### Manual & Evolved Matches", ""])
    if items:
        lines.extend(
            [
                "Top matches from the specification knowledge base (seeded from the reference manuals under "
                "`{references_dir}`, evolved from earlier prover runs on this target) for this function's features. "
                "Read the relevant entry before writing annotations:",
                "",
            ]
        )
        for item in items:
            title = item.get("title") or item.get("error") or item.get("id") or "item"
            lines.append(f"### {title} (`{item.get('source', '')}`)")
            lines.append("```")
            lines.append(str(item.get("content") or item.get("fix") or "")[:MAX_ITEM_CHARS])
            lines.append("```")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Evolved KB: mine (error -> fix) items from finished prover tasks
# ---------------------------------------------------------------------------


def error_signature(goal: dict, fn: str = "") -> str:
    """A function-independent signature of a failed goal: kind + annotation minus the
    `typed_<fn>_` prefix WP adds (when the function name is known), digits normalized."""
    ann = str(goal.get("annotation") or "")
    kind = str(goal.get("kind") or "")
    if fn:
        ann = re.sub(rf"^typed_{re.escape(fn)}_", "", ann)
    sig = re.sub(r"\d+", "N", ann) or ann
    return f"{kind}:{sig}"


def _added_acsl_lines(patch_text: str) -> list[str]:
    out: list[str] = []
    for line in patch_text.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            body = line[1:].strip()
            if body and _ACSL_LINE_RE.search(body):
                out.append(body)
    return out


def mine_run(
    run_dir: Path, kb_path: Path | None = None, top_l: int = TOP_L_EVOLVED, finished_only: bool = False
) -> dict:
    """
    Update the evolved KB from a run directory: for each agent with a result, pair the error
    signatures seen in its candidate WP reports with the ACSL lines its merged patch added,
    and update each item's helpfulness triplet (helpful on all_proven, harmful on a stall).
    Keeps the top-L items by helpful-harmful. Never raises on a malformed run dir.
    Each agent is mined once (`mined_agents`), so mining again after every task never counts an
    agent twice. `finished_only` (the scheduler's mode) leaves agents without a result.json for a
    later call instead of scoring them neutral now.
    """
    run_dir = Path(run_dir)
    kb_path = kb_path or kb_dir_of(run_dir / "workspace") / "evolved.json"
    evolved = load_json_optional(kb_path, {"schema": KB_SCHEMA, "kind": "evolved", "items": []})
    items = {it.get("id"): it for it in evolved.get("items") or [] if isinstance(it, dict)}
    mined = {str(a) for a in evolved.get("mined_agents") or []}
    agents = run_dir / "agents"
    if agents.is_dir():
        for agent in sorted(agents.iterdir()):
            if not agent.is_dir() or agent.name in mined:
                continue
            if finished_only and not (agent / "scratch" / "result.json").is_file():
                continue
            arts = agent / "artifacts"
            art_patches = sorted(arts.glob("*.patch")) if arts.is_dir() else []
            if finished_only and not art_patches and any((agent / "scratch").glob("*.patch")):
                # Deferred merge: wait until merge-pending promotes scratch/*.patch into artifacts/.
                continue
            mined.add(agent.name)
            result = load_json_optional(agent / "scratch" / "result.json", {})
            status = str(result.get("status") or "")
            errors: set[str] = set()
            cand_dir = agent / "scratch" / "candidates"
            if cand_dir.is_dir():
                for rep in sorted(cand_dir.rglob("wp_*.json")):
                    doc = load_json_optional(rep, {})
                    fn = str(doc.get("function") or "")
                    for g in doc.get("unproven_goals") or []:
                        if isinstance(g, dict):
                            errors.add(error_signature(g, fn))
            fixes: list[str] = []
            for patch in art_patches:
                try:
                    fixes.extend(_added_acsl_lines(patch.read_text(encoding="utf-8", errors="replace")))
                except OSError:
                    continue
            if not errors or not fixes:
                continue
            fix_blob = " | ".join(dict.fromkeys(fixes))[:MAX_ITEM_CHARS]
            for sig in sorted(errors):
                iid = f"err:{sig}"
                item = items.setdefault(
                    iid,
                    {
                        "id": iid,
                        "kind": "repair",
                        "error": sig,
                        "fix": "",
                        "source": agent.name,
                        "helpful": 0,
                        "harmful": 0,
                        "neutral": 0,
                        "keywords": [],
                    },
                )
                if status == "all_proven":
                    item["helpful"] = item.get("helpful", 0) + 1
                elif status:
                    item["harmful"] = item.get("harmful", 0) + 1
                else:
                    item["neutral"] = item.get("neutral", 0) + 1
                # A verified trajectory's fix wins over a stalled one's.
                if status == "all_proven" or not item.get("fix"):
                    item["fix"] = fix_blob
                item["source"] = agent.name
                item["keywords"] = sorted(_keywords(sig + " " + str(item.get("fix") or fix_blob)))
    ranked = sorted(items.values(), key=lambda it: (-(it.get("helpful", 0) - it.get("harmful", 0)), str(it.get("id"))))
    evolved["items"] = ranked[:top_l]
    evolved["mined_agents"] = sorted(mined)
    evolved["updated_at"] = utc_now()
    try:
        atomic_write_json(kb_path, evolved)
    except OSError:
        pass
    mine_obstructions(run_dir, Path(kb_path).parent / OBSTRUCTIONS_FILE)
    return evolved


def mine_after_complete(run_dir: Path) -> dict:
    """
    The scheduler's step after each `complete`: mine the finished agents into the evolved KB and the
    obstruction store, so dead ends and repairs reach later briefs of other functions. Under its own
    run lock (completes run concurrently).
    """
    run_dir = Path(run_dir)
    with run_lock("spec-kb", run_dir=run_dir):
        evolved = mine_run(run_dir, finished_only=True)
    obstructions = load_json_optional(kb_dir_of(run_dir / "workspace") / OBSTRUCTIONS_FILE, {})
    return {
        "evolved_items": len(evolved.get("items") or []),
        "mined_agents": len(evolved.get("mined_agents") or []),
        "obstructions": len(obstructions.get("items") or []) if isinstance(obstructions, dict) else 0,
    }


# ---------------------------------------------------------------------------
# Obstructions: dead ends not to repeat
# ---------------------------------------------------------------------------


def _load_quiet(path: Path, default: dict) -> dict:
    """load_json_optional, but a malformed, unreadable or non-object file is `default` too."""
    try:
        data = load_json_optional(path, default)
    except Exception:
        return default
    return data if isinstance(data, dict) else default


def _guard_obstruction(report: dict, budget: dict, agent: str, candidate: int | None) -> dict | None:
    if report.get("status") != "rejected_overconstrained":
        return None
    failure = report.get("failure")
    if not isinstance(failure, dict):
        return None
    predicate = str(failure.get("predicate") or "").strip()
    function = str(failure.get("function") or "")
    if not function or function == "unknown_function":
        function = str(budget.get("function") or "")
    if not predicate or not function:
        return None
    digest = hashlib.sha1(predicate.encode("utf-8")).hexdigest()[:12]
    annotation_rte = failure.get("annotation_rte") is True or report.get("annotation_rte") is True
    return {
        # An undefined term and a false clause with the same text are different lessons.
        "id": f"guard:{function}:{digest}{':rte' if annotation_rte else ''}",
        "kind": "guardrail_refutation",
        "function": function,
        "file": str(budget.get("file") or ""),
        "predicate": predicate,
        "label": failure.get("label"),
        "line": failure.get("line"),
        "annotation_rte": annotation_rte,
        "source": agent,
        "candidate": candidate,
    }


def _request_obstruction(req: dict) -> dict | None:
    if req.get("status") != "rejected_by_callee":
        return None
    note = str(req.get("resolution_note") or "").strip()
    clause = str(req.get("needed_clause") or "").strip()
    callee = str(req.get("callee_function") or "")
    if note.startswith(STRUCTURAL_REJECTION_PREFIX) or not clause or not callee or not req.get("id"):
        return None
    if MEMORY_REFUSAL_NOTE in note:  # WP never started: nothing was learned about this clause
        return None
    return {
        "id": f"req:{req['id']}",
        "kind": "rejected_strengthening",
        "callee_function": callee,
        "callee_file": req.get("callee_file"),
        "caller_function": req.get("caller_function"),
        "needed_clause": clause,
        "resolution_note": note,
        "source": str(req["id"]),
    }


def _request_obstructions(requests_path: Path) -> list[dict]:
    doc = _load_quiet(requests_path, {})
    reqs = doc.get("requests")
    found = [_request_obstruction(r) for r in reqs if isinstance(r, dict)] if isinstance(reqs, list) else []
    return [item for item in found if item]


def _run_obstructions(run_dir: Path) -> list[dict]:
    """Every obstruction the run directory shows now, with repeats (one per report or request)."""
    found: list[dict] = []
    agents = run_dir / "agents"
    if agents.is_dir():
        for agent in sorted(agents.iterdir()):
            cand_dir = agent / "scratch" / "candidates"
            if not cand_dir.is_dir():
                continue
            budget = _load_quiet(agent / "scratch" / ".prover_budget.json", {})
            for report in sorted(cand_dir.glob("c*/guard_*.json")):
                m = re.fullmatch(r"c(\d+)", report.parent.name)
                item = _guard_obstruction(_load_quiet(report, {}), budget, agent.name, int(m.group(1)) if m else None)
                if item:
                    found.append(item)
    return found + _request_obstructions(run_dir / "workspace" / "reports" / "strengthen_requests.json")


def mine_obstructions(run_dir: Path, out_path: Path | None = None) -> dict:
    """
    Update `<overlay>/reports/kb/obstructions.json` from a run directory: guardrail refutations recorded under
    agents/*/scratch/candidates/c*/guard_*.json, and strengthening requests a callee prover rejected (never the
    scheduler's structural `not dispatched:` rejections). Items merge by id; `seen` counts the distinct sources
    (agents, requests) that showed one. Capped at MAX_OBSTRUCTIONS_STORED, oldest dropped. Never raises.
    """
    run_dir = Path(run_dir)
    out_path = Path(out_path) if out_path else kb_dir_of(run_dir / "workspace") / OBSTRUCTIONS_FILE
    doc = _load_quiet(out_path, {})
    raw = doc.get("items")
    old: list = raw if isinstance(raw, list) else []
    items: dict[str, dict] = {str(it["id"]): it for it in old if isinstance(it, dict) and it.get("id")}
    try:
        found = _run_obstructions(run_dir)
    except OSError:
        found = []
    for new in found:
        item = items.get(new["id"])
        if item is None:
            items[new["id"]] = {**new, "sources": [new["source"]], "seen": 1}
            continue
        sources = [s for s in item.get("sources") or [item.get("source")] if s]
        if new["source"] not in sources:
            sources.append(new["source"])
            item.update(new)
        item["sources"] = sources
        seen = item.get("seen")
        item["seen"] = max(seen if isinstance(seen, int) else 0, len(sources))
    # Insertion order is age (stored items first, new ones appended): drop the oldest beyond the cap.
    out = {
        "schema": OBSTRUCTION_SCHEMA,
        "updated_at": utc_now(),
        "items": list(items.values())[-MAX_OBSTRUCTIONS_STORED:],
    }
    try:
        atomic_write_json(out_path, out)
    except OSError:
        pass
    return out


def forget_memory_refusals(run_dir: Path) -> int:
    """Drop stored dead ends that only record a WP run refused for memory; returns how many were dropped."""
    run_dir = Path(run_dir)
    path = kb_dir_of(run_dir / "workspace") / OBSTRUCTIONS_FILE
    with run_lock("spec-kb", run_dir=run_dir):
        doc = _load_quiet(path, {})
        items = doc.get("items")
        if not isinstance(items, list):
            return 0
        kept = [i for i in items if not (isinstance(i, dict) and MEMORY_REFUSAL_NOTE in str(i.get("resolution_note")))]
        if len(kept) != len(items):
            atomic_write_json(path, {**doc, "items": kept, "updated_at": utc_now()})
    return len(items) - len(kept)


def forget_requests(run_dir: Path, request_ids: list[str]) -> int:
    """Drop the stored dead ends of strengthening requests that are open again; returns how many were dropped."""
    run_dir = Path(run_dir)
    path = kb_dir_of(run_dir / "workspace") / OBSTRUCTIONS_FILE
    gone = {f"req:{rid}" for rid in request_ids}
    with run_lock("spec-kb", run_dir=run_dir):
        doc = _load_quiet(path, {})
        items = doc.get("items")
        if not isinstance(items, list):
            return 0
        kept = [i for i in items if not (isinstance(i, dict) and i.get("id") in gone)]
        if len(kept) != len(items):
            atomic_write_json(path, {**doc, "items": kept, "updated_at": utc_now()})
    return len(items) - len(kept)


def _plain_name(name: str) -> str:
    return name.rsplit("#", 1)[-1]


def _candidate_order(item: dict) -> int:
    cand = item.get("candidate")
    return -cand if isinstance(cand, int) else 0


def obstructions_for(
    overlay: Path, function: str | None, callees: list[str] | None, extra: list[dict] | None = None
) -> list[dict]:
    """
    The dead ends relevant to one function, at most MAX_OBSTRUCTIONS_RENDERED: guardrail refutations on `function`
    (`extra` first, then the store's, most recent candidate first), then rejected strengthening requests on any of
    `callees` (plain names or `file#fn` keys). Requests are also read from the live
    `<overlay>/reports/strengthen_requests.json`, so a rejection counts before the next `mine`. `extra` are guardrail
    items the caller found itself (an earlier dispatch's refutations of the same function).
    """
    doc = _load_quiet(kb_dir_of(overlay) / OBSTRUCTIONS_FILE, {})
    stored = [it for it in doc.get("items") or [] if isinstance(it, dict)] if isinstance(doc.get("items"), list) else []
    live = _request_obstructions(Path(overlay) / "reports" / "strengthen_requests.json")
    callee_names = {_plain_name(str(c)) for c in callees or [] if c}
    stored_guards = sorted(
        (
            it
            for it in stored
            if it.get("kind") == "guardrail_refutation" and function and it.get("function") == function
        ),
        key=_candidate_order,
    )
    guards: list[dict] = []
    seen_guards: set[tuple[str, bool]] = set()
    for it in [*(extra or []), *stored_guards]:
        key = (str(it.get("predicate") or ""), it.get("annotation_rte") is True)
        if key[0] and key not in seen_guards:
            seen_guards.add(key)
            guards.append(it)
    reqs: list[dict] = []
    seen_reqs: set[str] = set()
    for it in [*stored, *live]:
        if it.get("kind") != "rejected_strengthening":
            continue
        if _plain_name(str(it.get("callee_function") or "")) not in callee_names:
            continue
        rid = str(it.get("id") or "")
        if rid and rid not in seen_reqs:
            seen_reqs.add(rid)
            reqs.append(it)
    return [*guards, *reqs][:MAX_OBSTRUCTIONS_RENDERED]


def _code(text: object) -> str:
    """Inline Markdown code for a clause on one line; a backtick inside would end the span."""
    return "`" + " ".join(str(text).split()).replace("`", "'") + "`"


def obstructions_section_for(
    overlay: Path, function: str | None, callees: list[str] | None, extra: list[dict] | None = None
) -> str:
    """The brief's 'Known Dead Ends (Do Not Repeat)' section, or "" when nothing matches."""
    items = obstructions_for(overlay, function, callees, extra)
    if not items:
        return ""
    lines = [
        "## Known Dead Ends (Do Not Repeat)",
        "",
        "Clauses below were refuted on real inputs or rejected by their callee in this run. Do not write them "
        "again; if you believe one is needed, say so in `unproven_goals` instead.",
        "",
    ]
    for it in items:
        if it.get("kind") == "rejected_strengthening":
            note = " ".join(str(it.get("resolution_note") or "").split())[:MAX_NOTE_CHARS].replace('"', "'")
            caller = it.get("caller_function") or "a caller"
            lines.append(
                f"- Callee `{_plain_name(str(it.get('callee_function')))}`: {_code(it.get('needed_clause'))} was "
                f'requested by `{caller}` and could not be proven ("{note}").'
            )
            continue
        where = []
        if it.get("line") is not None:
            where.append(f"line {it['line']}")
        if it.get("label"):
            where.append(f"label `{it['label']}`")
        loc = f" ({', '.join(where)})" if where else ""
        if it.get("annotation_rte"):
            lines.append(
                f"- {_code(it.get('predicate'))}{loc}: evaluated an undefined term at runtime (guard it with `==>`), "
                "not a false clause."
            )
            continue
        origin = f"candidate {it['candidate']}" if it.get("candidate") is not None else "an earlier candidate"
        if it.get("source"):
            origin += f" of agent {it['source']}"
        lines.append(f"- {_code(it.get('predicate'))}{loc}: failed under E-ACSL on a corpus input ({origin}).")
    return "\n".join(lines) + "\n"


def repair_hints_for_goals(res: dict, kb_dir: Path) -> list[str]:
    """Repair-pattern hints from the evolved KB for the report's failed goals."""
    evolved = load_json_optional(Path(kb_dir) / "evolved.json", {})
    strict = strict_retrieval_enabled()
    items = [
        it
        for it in evolved.get("items") or []
        if isinstance(it, dict) and it.get("kind") == "repair" and (not strict or int(it.get("helpful") or 0) > 0)
    ]
    if not items:
        return []
    hints: list[str] = []
    fn = str(res.get("function") or "")
    for g in res.get("unproven_goals") or []:
        if not isinstance(g, dict):
            continue
        sig = error_signature(g, fn)
        if strict:
            g_kind = str(g.get("kind") or "")
            g_sub = _loop_subkind(sig)
            eligible = [
                it
                for it in items
                if _evolved_item_kind(it) == g_kind
                and (g_sub is None or _loop_subkind(str(it.get("error") or "")) == g_sub)
                and (str(it.get("error") or "") == sig or g_sub is not None)
            ]
            matches = query_kb({"items": eligible}, sig + " " + str(g.get("annotation") or ""), top_g=1)
        else:
            matches = query_kb({"items": items}, sig + " " + str(g.get("annotation") or ""), top_g=1)
        for m in matches:
            fix = str(m.get("fix") or "").strip()
            if fix:
                hints.append(f"Repair pattern from earlier runs for `{sig}`: {fix[:300]}")
        if len(hints) >= MAX_REPAIR_HINTS:
            break
    return hints[:MAX_REPAIR_HINTS]


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Specification knowledge base: seed, query, mine.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_seed = sub.add_parser("build-seed", help="Build the seed KB from the reference manuals")
    p_seed.add_argument("--references", type=Path, default=None)
    p_seed.add_argument("--out", type=Path, required=True)
    p_q = sub.add_parser("query", help="Query a KB file")
    p_q.add_argument("--kb", type=Path, required=True)
    p_q.add_argument("--query", required=True)
    p_q.add_argument("--top-g", type=int, default=TOP_G)
    p_m = sub.add_parser("mine", help="Mine (error->fix) items from a run directory into the evolved KB")
    p_m.add_argument("--run-dir", type=Path, required=True)
    p_m.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    if args.cmd == "build-seed":
        kb = build_seed_kb(args.references or default_references_dir())
        atomic_write_json(args.out, kb)
        print(f"seed: {len(kb['items'])} items -> {args.out}")
        return 0
    if args.cmd == "query":
        kb = load_json_optional(args.kb, {})
        for item in query_kb(kb, args.query, args.top_g):
            print(f"{item.get('id')}  {item.get('title') or item.get('error') or ''}")
        return 0
    if args.cmd == "mine":
        evolved = mine_run(args.run_dir, args.out)
        print(f"evolved: {len(evolved.get('items') or [])} items")
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
