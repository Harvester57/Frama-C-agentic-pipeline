"""
Global setup, recorded sequence cases, handle lifecycle cases, and stateful prefix synthesis for api_harness.
"""

import math
import struct
from collections.abc import Collection, Mapping, Sequence
from typing import Any

from api_harness_analysis import (
    _anon_record_spelling,
    _is_record,
    _is_refcount_without_producer,
    _model_record,
    _raw_ok,
    _respell_anon_records,
    _respell_enum_pointers,
    _respell_qualified_pointers,
    _shared_size,
    _table_type,
    _unspelled_anon_record,
    path_parameter,
    plan_params,
)
from api_harness_bind import (
    _bind_call,
    _init_call,
)
from api_harness_probe import (
    _callee_names,
)
from api_harness_types import (
    _CANCEL_WORDS,
    _CLOSER_WORDS,
    _GLOBAL_ADDITIVE_WORDS,
    _GLOBAL_INIT_WORDS,
    _GLOBAL_SETUP_WORDS,
    _GLOBAL_TEARDOWN_WORDS,
    _INIT_NAME_RE,
    _OPENER_WORDS,
    _RESERVED_REST,
    _SCOPE_WORDS,
    FUZZ_COPY,
    GLOBAL_SETUP_MAX_PREFIX,
    LIFECYCLE_MAX_CALLS,
    LIFECYCLE_MAX_METHODS,
    STATE_FEED_CALLS,
    STATE_MAX_PREFIX,
    STATE_REACH_DEPTH,
    ApiInfo,
    _byte_buffer,
    _Case,
    _CaseError,
    _ClusterInitBudget,
    _EntryTrust,
    _is_input,
    _single_record_pointee,
    _spelled,
    _storage,
    _words,
)
from seed_harvest import is_variadic, split_signature


def _is_global_teardown_name(name: str) -> bool:
    return bool(set(_words(name)) & _GLOBAL_TEARDOWN_WORDS)


def _is_global_setup_name(name: str) -> bool:
    return not _is_global_teardown_name(name) and bool(set(_words(name)) & _GLOBAL_SETUP_WORDS)


def _is_global_init_name(name: str) -> bool:
    return not _is_global_teardown_name(name) and bool(set(_words(name)) & _GLOBAL_INIT_WORDS)


def _is_global_additive_name(name: str) -> bool:
    """Whether a global setup function appends/registers a table entry rather than overwriting a singleton config."""
    return not _is_global_teardown_name(name) and bool(set(_words(name)) & _GLOBAL_ADDITIVE_WORDS)


def _setup_call_arg_key(call: Mapping[str, Any]) -> tuple[tuple[str, tuple[tuple[str, int, str], ...]], ...]:
    """Canonical hashable key for a setup call's concrete recorded arguments."""
    args = call.get("args")
    if not isinstance(args, Mapping):
        return ()
    items: list[tuple[str, tuple[tuple[str, int, str], ...]]] = []
    for k in sorted(args, key=lambda x: (0, int(x)) if str(x).isdigit() else (1, str(x))):
        vals = args[k]
        if not isinstance(vals, list):
            continue
        entries = tuple((str(e[0]), int(e[1]), str(e[2])) for e in vals if isinstance(e, list) and len(e) == 3)
        if entries:
            items.append((str(k), entries))
    return tuple(items)


def _global_teardowns(
    callable_recs: Mapping[str, dict[str, Any]],
    traces: Sequence[Sequence[Mapping[str, Any]]] | None,
    trans_writes: Mapping[str, set[str]],
) -> dict[str, str]:
    """
    Map each global-state setup function to the best trace-observed 0-arg global teardown function
    writing overlapping globals (e.g. `Crypto_Config_MariaDB` / `Crypto_Init` -> `Crypto_Shutdown`).
    Only considers teardowns actually observed in recorded traces and callable in the harness.
    """
    if not trans_writes or not traces:
        return {}
    td_freq: dict[str, int] = {}
    for trace in traces:
        for call in trace:
            fn = call.get("fn")
            if not isinstance(fn, str) or fn not in callable_recs:
                continue
            if not _is_global_teardown_name(fn) or not trans_writes.get(fn):
                continue
            rec = callable_recs[fn]
            if path_parameter(rec):
                continue
            params, _ = plan_params(str(rec.get("signature") or ""), rec.get("formals"))
            if params == []:
                td_freq[fn] = td_freq.get(fn, 0) + 1
    if not td_freq:
        return {}
    out: dict[str, str] = {}
    for fn in sorted(callable_recs):
        if not _is_global_setup_name(fn):
            continue
        sw = trans_writes.get(fn)
        if not sw:
            continue
        cands = [td for td in td_freq if td != fn and (trans_writes.get(td, set()) & sw)]
        if cands:
            sw_set: set[str] = sw
            out[fn] = min(cands, key=lambda td: (-len(trans_writes[td] & sw_set), -td_freq[td], td))
    return out


def _freeing_global_teardowns(
    callable_recs: Mapping[str, dict[str, Any]],
    merged_globals: Mapping[str, dict[str, Any]],
    trans_writes: Mapping[str, set[str]],
    freeing: Collection[str],
) -> dict[str, str]:
    """
    Fallback global teardown pairing when traces did not record a teardown: if a non-`const`
    pointer-to-record global is written by both a setup function `fn` and a 0-arg callable teardown
    `td` that reaches `free()`, pair `fn -> td` so `fn` heap-allocates the matching pointer argument
    and releases it through `td()` instead of leaving a dangling stack pointer for `td()` to free.
    """
    if not merged_globals or not trans_writes or not freeing:
        return {}
    ptr_gnames: set[str] = set()
    for gid, g in merged_globals.items():
        if not isinstance(g, dict) or g.get("const") is True:
            continue
        gname = str(g.get("name") or gid.split("#")[-1])
        if gname and any(_single_record_pointee(str(g.get(k) or "")) for k in ("type", "raw_type")):
            ptr_gnames.add(gname)
    if not ptr_gnames:
        return {}
    freeing_set = set(freeing)
    zero_arg_tds: list[str] = []
    for td, rec in sorted(callable_recs.items()):
        if td not in freeing_set or not _is_global_teardown_name(td):
            continue
        if not (trans_writes.get(td, set()) & ptr_gnames) or path_parameter(rec):
            continue
        params, _ = plan_params(str(rec.get("signature") or ""), rec.get("formals"))
        if params == []:
            zero_arg_tds.append(td)
    if not zero_arg_tds:
        return {}
    out: dict[str, str] = {}
    for fn in sorted(callable_recs):
        if _is_global_teardown_name(fn):
            continue
        sw = trans_writes.get(fn, set()) & ptr_gnames
        if not sw:
            continue
        cands = [td for td in zero_arg_tds if td != fn and (trans_writes.get(td, set()) & sw)]
        if cands:
            out[fn] = min(cands, key=lambda td: (-len(trans_writes[td] & sw), td))
    return out


def _global_pointer_ownership(
    merged_globals: Mapping[str, dict[str, Any]],
    trans_writes: Mapping[str, set[str]],
    global_td: Mapping[str, str],
    freeing: Collection[str],
    anon_tags: Mapping[str, str] | None = None,
) -> tuple[dict[str, set[str]], dict[str, set[str]], set[str]]:
    """
    Classify global pointer ownership for functions that write non-`const` global variables:
      - `freed_ptrs[fn]`: record pointee types of non-`const` pointer globals written by `fn` AND
        written by its global teardown `gtd = global_td[fn]` where `gtd in freeing`. Single cases
        allocate matching non-`const` record-pointer arguments with `calloc` so `gtd()` frees valid
        heap memory rather than a stack object (preventing both bad-free and cross-input
        stack-use-after-scope).
      - `retained_ptrs[fn]`: record pointee types of non-`const` pointer globals written by `fn`
        that are NOT cleared by `gtd` and NOT written by any freeing function; single cases use
        `static` storage so a stored pointer never dangles past function return.
      - `types_known`: functions in `global_td` for which `merged_globals` provides global variable
        type metadata, making single-case global teardown safe even with non-`const` record pointer
        parameters (because every retained freed pointer has been heap-allocated).
    """
    if not merged_globals or not trans_writes:
        return {}, {}, set()
    typedef_to_tags: dict[str, list[str]] = {}
    for tag, tdef in (anon_tags or {}).items():
        typedef_to_tags.setdefault(_spelled(tdef), []).append(_spelled(tag))
    all_global_names: set[str] = set()
    ptr_globals: dict[str, set[str]] = {}
    for gid, g in merged_globals.items():
        if not isinstance(g, dict):
            continue
        gname = str(g.get("name") or gid.split("#")[-1])
        if not gname:
            continue
        all_global_names.add(gname)
        if g.get("const") is True:
            continue
        keys: set[str] = set()
        for raw_t in (str(g.get("type") or ""), str(g.get("raw_type") or "")):
            pt = _single_record_pointee(raw_t)
            if not pt:
                continue
            keys.add(pt)
            if pt in (anon_tags or {}):
                keys.add(_spelled((anon_tags or {})[pt]))
            for tag in typedef_to_tags.get(pt, ()):
                keys.add(tag)
        if keys:
            ptr_globals.setdefault(gname, set()).update(keys)
    freeing_set = set(freeing)
    globals_written_by_freer: set[str] = set()
    for ffn, gset in trans_writes.items():
        if ffn in freeing_set:
            globals_written_by_freer.update(gset)
    freed_ptrs: dict[str, set[str]] = {}
    retained_ptrs: dict[str, set[str]] = {}
    types_known: set[str] = set()
    for fn, written in trans_writes.items():
        if not written:
            continue
        gtd = global_td.get(fn)
        if gtd is not None and (written & all_global_names):
            types_known.add(fn)
        td_writes = trans_writes.get(gtd, set()) if gtd else set()
        for gname in written:
            pt_types = ptr_globals.get(gname)
            if not pt_types:
                continue
            if gtd is not None and gname in td_writes and gtd in freeing_set:
                freed_ptrs.setdefault(fn, set()).update(pt_types)
            elif gtd is not None and gname in td_writes:
                # Teardown clears the global before the case returns without calling free(): stack is safe.
                continue
            elif gname not in globals_written_by_freer:
                retained_ptrs.setdefault(fn, set()).update(pt_types)
    return freed_ptrs, retained_ptrs, types_known


def _global_state_flow(model_functions: Mapping[str, Any]) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    """
    Per function name in the Phase 0 model, the global variable names it transitively writes
    (`writes.globals`) and references (`global_refs` union `writes.globals`) across its call graph.
    Returns `({}, {})` when no function in the model records global writes.
    """
    direct_writes: dict[str, set[str]] = {}
    direct_refs: dict[str, set[str]] = {}
    has_writes = False
    for rec in model_functions.values():
        if not isinstance(rec, dict) or not isinstance(rec.get("name"), str):
            continue
        name = rec["name"]
        writes_obj = rec.get("writes")
        wg = {
            str(g)
            for g in ((writes_obj.get("globals") if isinstance(writes_obj, dict) else None) or [])
            if isinstance(g, str) and g
        }
        if wg:
            has_writes = True
        gr = {str(g).split("#")[-1] for g in (rec.get("global_refs") or []) if isinstance(g, str) and g}
        direct_writes.setdefault(name, set()).update(wg)
        direct_refs.setdefault(name, set()).update(gr | wg)
    if not has_writes:
        return {}, {}
    callees = _callee_names(dict(model_functions))
    trans_writes: dict[str, set[str]] = {}
    trans_refs: dict[str, set[str]] = {}
    for name in sorted(direct_refs):
        reached = {name} | _reach(callees, name)
        tw: set[str] = set()
        tr: set[str] = set()
        for fn in reached:
            tw.update(direct_writes.get(fn, ()))
            tr.update(direct_refs.get(fn, ()))
        trans_writes[name] = tw
        trans_refs[name] = tr
    return trans_writes, trans_refs


def _recorded_arg_bytes(call: Mapping[str, Any], idx: int, kind: str) -> bytes | None:
    """Recorded bytes of argument `idx` with record kind `kind` at offset 0, or None."""
    args = call.get("args")
    if not isinstance(args, dict):
        return None
    vals = args.get(str(idx))
    if not isinstance(vals, list):
        return None
    for val in vals:
        if isinstance(val, list) and len(val) == 3 and val[0] == kind and val[1] == 0:
            try:
                return bytes.fromhex(str(val[2]))
            except ValueError:
                return None
    return None


def _is_pointer_free_setup_struct(ctype: str, raw: bytes | None, api: ApiInfo | None) -> bool:
    """
    Whether a struct/union type `ctype` is proven pointer-free by clang's AST (either via a full
    layout in `api.structs` matching `len(raw)` or via `api.pointer_free_records` for packed or
    bit-field records whose exact `sizeof` is checked at C compile time).
    """
    if not raw or api is None:
        return False
    lay = api.structs.get(ctype)
    if lay is not None:
        return not lay.get("pointers") and int(lay.get("size") or 0) == len(raw)
    return ctype in api.pointer_free_records


def _can_bind_recorded_setup_call(call: Mapping[str, Any], params: list[dict[str, Any]], api: ApiInfo | None) -> bool:
    """
    Whether a global-state setup/teardown call has zero pointer parameters and every parameter can
    be materialized concretely from its recorded trace arguments (never reading fuzz bytes).
    """
    for i, p in enumerate(params):
        kind = p.get("kind")
        if kind == "int":
            raw = _recorded_arg_bytes(call, i, "i")
            if raw is None or not 0 < len(raw) <= 8:
                return False
        elif kind == "float":
            raw = _recorded_arg_bytes(call, i, "f")
            if raw is None or len(raw) not in (4, 8):
                return False
            fmt = "<f" if len(raw) == 4 else "<d"
            if not math.isfinite(struct.unpack(fmt, raw)[0]):
                return False
        elif kind == "struct":
            raw = _recorded_arg_bytes(call, i, "t")
            if not _is_pointer_free_setup_struct(str(p.get("ctype") or ""), raw, api):
                return False
        else:
            return False
    return True


def _bind_recorded_setup_call(
    case: _Case,
    call_pos: int,
    name: str,
    params: list[dict[str, Any]],
    call: Mapping[str, Any],
) -> str:
    """
    Emit a global-state setup or teardown call bound strictly to the concrete values recorded in
    the target's test traces: zero fuzz slots are consumed and `case.rest` stays free for the
    target entry point.
    """
    params = _respell_anon_records(case.api, _respell_enum_pointers(case.api, name, params))
    params = _respell_qualified_pointers(case.api, name, params)
    args: list[str] = []
    for i, p in enumerate(params):
        kind = p.get("kind")
        ctype = str(p["ctype"])
        v = f"c{call_pos}a{i}"
        if kind == "int":
            raw = _recorded_arg_bytes(call, i, "i")
            if raw is None or not 0 < len(raw) <= 8:
                raise _CaseError(f"{name}: missing recorded scalar for setup parameter {i}")
            val = int.from_bytes(raw, "little")
            if ctype == "_Bool":
                args.append(f"((_Bool){1 if val else 0})")
            else:
                signed = not (ctype.startswith(("unsigned", "enum", "_Bool")) or ctype in ("char", "size_t", "uint8_t"))
                if signed and val >= 1 << (8 * len(raw) - 1):
                    val -= 1 << (8 * len(raw))
                lit = f"{val}LL" if val < 0 else f"{val}ULL"
                args.append(f"(({ctype}){lit})")
            case.note(call_pos, i, "global setup call: recorded scalar value from seed traces; not read from input")
        elif kind == "float":
            raw = _recorded_arg_bytes(call, i, "f")
            if raw is None or len(raw) not in (4, 8):
                raise _CaseError(f"{name}: missing recorded float for setup parameter {i}")
            fmt = "<f" if len(raw) == 4 else "<d"
            if not math.isfinite(struct.unpack(fmt, raw)[0]):
                raise _CaseError(f"{name}: non-finite recorded float for setup parameter {i}")
            rec_var = case.declare(f"{v}_rec")
            hex_bytes = ", ".join(f"0x{b:02x}" for b in raw)
            case.decls.append(f"static const unsigned char {rec_var}[{len(raw)}] = {{ {hex_bytes} }};")
            case.decls.append(f"{ctype} {case.declare(v)}; memset(&{v}, 0, sizeof({v}));")
            case.decls.append(f"if (sizeof({v}) == {len(raw)}U) {{ memcpy(&{v}, {rec_var}, {len(raw)}U); }}")
            args.append(v)
            case.note(call_pos, i, "global setup call: recorded float value from seed traces; not read from input")
        elif kind == "struct":
            raw = _recorded_arg_bytes(call, i, "t")
            if raw is None or not _is_pointer_free_setup_struct(ctype, raw, case.api):
                raise _CaseError(f"{name}: cannot concretely bind setup struct parameter {i} ({ctype})")
            rec_var = case.declare(f"{v}_rec")
            hex_bytes = ", ".join(f"0x{b:02x}" for b in raw)
            case.decls.append(f"static const unsigned char {rec_var}[{len(raw)}] = {{ {hex_bytes} }};")
            case.decls.append(f"{ctype} {case.declare(v)}; memset(&{v}, 0, sizeof({v}));")
            case.decls.append(
                f"if (sizeof({v}) == sizeof({rec_var})) {{ memcpy(&{v}, {rec_var}, sizeof({rec_var})); }}"
            )
            args.append(v)
            case.note(call_pos, i, "global setup call: recorded struct bytes from seed traces; not read from input")
        else:
            raise _CaseError(f"{name}: setup parameter {i} has unsupported kind {kind!r}")
    return f"(void){name}({', '.join(args)});"


def _global_setup_prefix(
    trace: list[dict],
    target_indices: list[int],
    records: Mapping[str, dict],
    api: ApiInfo,
    trans_writes: Mapping[str, set[str]],
    trans_refs: Mapping[str, set[str]],
) -> tuple[list[int], int | None]:
    """
    Backward-closed global-state setup calls preceding `target_indices` in `trace` (after the most
    recent teardown) whose transitively written globals feed `target_indices` (directly or through
    later setup calls such as `Crypto_Init`), plus an optional 0-arg trailing teardown call that
    resets those globals. Returns `([], None)` when no global setup applies.
    """
    if not target_indices or not trans_writes:
        return [], None
    first, last = target_indices[0], target_indices[-1]
    needed: set[str] = set()
    for idx in target_indices:
        needed.update(trans_refs.get(str(trace[idx]["fn"]), ()))
    if not needed:
        return [], None
    start = 0
    for k in range(first - 1, -1, -1):
        sfn = str(trace[k]["fn"])
        if _is_global_teardown_name(sfn) and trans_writes.get(sfn):
            start = k + 1
            break
    kept: list[int] = []
    for k in range(first - 1, start - 1, -1):
        sfn = str(trace[k]["fn"])
        if not _is_global_setup_name(sfn):
            continue
        sw = trans_writes.get(sfn)
        if not sw or not (sw & needed):
            continue
        srec = records.get(sfn) or api.records.get(sfn)
        if not srec or path_parameter(srec):
            continue
        params, _ = plan_params(str(srec.get("signature") or ""), srec.get("formals"))
        if params is None or not _can_bind_recorded_setup_call(trace[k], params, api):
            continue
        kept.append(k)
        needed.update(trans_refs.get(sfn, ()))
    if not kept:
        return [], None
    kept.reverse()
    # A sliding trace window without a teardown between two test cases may include an earlier init
    # before a fresh config+init block: keep only the final setup block leading into the last init.
    init_pos = [idx for idx, k in enumerate(kept) if _is_global_init_name(str(trace[k]["fn"]))]
    if len(init_pos) >= 2:
        kept = kept[init_pos[-2] + 1 :]
    # Deduplicate exact duplicate `(fn, args)` setup calls (keeping the first occurrence of additive
    # table registrations and the last occurrence of overwriting setters) without collapsing distinct
    # additive registrations (e.g. multiple GVCIDs for vcid 0, 1, 2, 3).
    exact_keep: dict[tuple[str, Any], int] = {}
    for k in kept:
        sfn = str(trace[k]["fn"])
        ekey = (sfn, _setup_call_arg_key(trace[k]))
        if _is_global_additive_name(sfn):
            exact_keep.setdefault(ekey, k)
        else:
            exact_keep[ekey] = k
    kept = [k for k in kept if exact_keep[(str(trace[k]["fn"]), _setup_call_arg_key(trace[k]))] == k]
    if len(kept) > GLOBAL_SETUP_MAX_PREFIX:
        # Collapse repeated non-additive setters (keeping their last call) before capping.
        last_non_add: dict[str, int] = {}
        for k in kept:
            sfn = str(trace[k]["fn"])
            if not _is_global_additive_name(sfn):
                last_non_add[sfn] = k
        kept = [
            k for k in kept if _is_global_additive_name(str(trace[k]["fn"])) or last_non_add[str(trace[k]["fn"])] == k
        ]
    if len(kept) > GLOBAL_SETUP_MAX_PREFIX:
        # Preserve all non-additive calls (e.g. Config_CryptoLib, Config_TC, Init) plus the earliest
        # distinct additive registrations up to the cap, never slicing off the initial configurator.
        non_add = [k for k in kept if not _is_global_additive_name(str(trace[k]["fn"]))]
        if len(non_add) >= GLOBAL_SETUP_MAX_PREFIX:
            kept = non_add[-GLOBAL_SETUP_MAX_PREFIX:]
        else:
            budget = GLOBAL_SETUP_MAX_PREFIX - len(non_add)
            add_list = [k for k in kept if _is_global_additive_name(str(trace[k]["fn"]))][:budget]
            keep_set = set(non_add) | set(add_list)
            kept = [k for k in kept if k in keep_set]
    setup_writes: set[str] = set()
    for k in kept:
        setup_writes.update(trans_writes.get(str(trace[k]["fn"]), ()))
    teardown: int | None = None
    for k in range(last + 1, min(len(trace), last + 5)):
        tfn = str(trace[k]["fn"])
        if _is_global_setup_name(tfn):
            break
        if _is_global_teardown_name(tfn) and (trans_writes.get(tfn, set()) & setup_writes):
            trec = records.get(tfn) or api.records.get(tfn)
            if not trec or path_parameter(trec):
                continue
            tparams, _ = plan_params(str(trec.get("signature") or ""), trec.get("formals"))
            if tparams == []:
                teardown = k
                break
    return kept, teardown


def _global_setup_plan(
    filtered_traces: list[list[dict]],
    records: Mapping[str, dict],
    singles: Mapping[str, dict],
    api: ApiInfo,
    trans_writes: Mapping[str, set[str]],
    trans_refs: Mapping[str, set[str]],
) -> list[dict[str, Any]]:
    """
    Best recorded global-state setup (+ optional teardown) per distinct non-setup API entry point
    in `records`, ranked to prefer complete setups with teardown, then most frequent concrete
    configuration (function names + recorded arguments) and concise recorded setup, ordered with
    input-reading entry points first.
    """
    if not trans_writes:
        return []
    freq: dict[tuple[str, tuple[str, ...], tuple[Any, ...], str | None], int] = {}
    total_freq: dict[str, int] = {}
    candidates: dict[str, list[dict[str, Any]]] = {}
    for trace in filtered_traces:
        for j, call in enumerate(trace):
            fn = str(call["fn"])
            if fn not in records or _is_global_setup_name(fn) or _is_global_teardown_name(fn):
                continue
            prefix, td = _global_setup_prefix(trace, [j], records, api, trans_writes, trans_refs)
            if not prefix:
                continue
            prefix_sig = tuple(str(trace[k]["fn"]) for k in prefix)
            prefix_args_sig = tuple(_setup_call_arg_key(trace[k]) for k in prefix)
            td_fn = str(trace[td]["fn"]) if td is not None else None
            key = (fn, prefix_sig, prefix_args_sig, td_fn)
            freq[key] = freq.get(key, 0) + 1
            total_freq[fn] = total_freq.get(fn, 0) + 1
            if freq[key] == 1:
                prefix_writes: set[str] = set()
                for k in prefix:
                    prefix_writes.update(trans_writes.get(str(trace[k]["fn"]), ()))
                coverage = len(prefix_writes & trans_refs.get(fn, set()))
                candidates.setdefault(fn, []).append(
                    {
                        "fn": fn,
                        "trace": trace,
                        "prefix": prefix,
                        "target": j,
                        "teardown": td,
                        "prefix_sig": prefix_sig,
                        "prefix_args_sig": prefix_args_sig,
                        "td_fn": td_fn,
                        "coverage": coverage,
                    }
                )
    chosen: list[dict[str, Any]] = []
    for fn, items in candidates.items():
        best = min(
            items,
            key=lambda it: (
                0 if it["teardown"] is not None else 1,
                -it["coverage"],
                -freq[(fn, it["prefix_sig"], it["prefix_args_sig"], it["td_fn"])],
                len(it["prefix"]),
                it["prefix_sig"],
                it["prefix_args_sig"],
                it["td_fn"] or "",
            ),
        )
        chosen.append(best)

    def _reads_input(fn: str) -> bool:
        lay = singles.get(fn)
        return bool(lay and (lay.get("slots") or lay.get("rest")))

    chosen.sort(
        key=lambda it: (
            0 if _reads_input(it["fn"]) else 1,
            -it["coverage"],
            -total_freq.get(it["fn"], 0),
            it["fn"],
        )
    )
    return chosen


def sequence_case(
    trace: list[dict],
    chain: list[int],
    records: dict[str, dict],
    spare: int,
    api: ApiInfo | None = None,
    trust: Mapping[str, _EntryTrust] | None = None,
    setup_positions: Collection[int] | None = None,
    trailing_teardown: str | None = None,
    *,
    probe_telemetry: bool | None = None,
) -> tuple[str | None, dict | None, str | None]:
    """
    The case that replays one chain of a trace: one buffer per shared address (the largest size the
    model or the trace gives it), passed to every call that used that address; every other argument
    as in a single case. The layout's slots name the trace call (`call`, its position in the chain).
    A shared struct object whose first use is not one of its initializers gets the initializer first.
    `trust` gives each function's threat-model roles (by name), bound as in its single case: a trusted
    string is its literal, and a trusted scalar takes one of the values the traces recorded there
    (`_recorded_scalar_arg`), zero when none was. Under `FRAMAC_API_TRUST_SCHEMA`, optional
    `no-attacker-data` configurator/setup calls absent from `records` may be resolved from
    `api.records` (treating their non-shared parameters as trusted) as long as at least one call in
    `chain` is a real entry point in `records`. Positions listed in `setup_positions` are global-state
    setup or teardown calls bound strictly to their concrete recorded trace values (zero fuzz slots).
    `trailing_teardown`, when given, appends a 0-arg global teardown call after the chain.
    """
    try:
        return _sequence_case(
            trace,
            chain,
            records,
            spare,
            api,
            trust,
            setup_positions,
            trailing_teardown,
            probe_telemetry=probe_telemetry,
        )
    except _CaseError as e:
        return None, None, str(e)


def _sequence_case(
    trace: list[dict],
    chain: list[int],
    records: dict[str, dict],
    spare: int,
    api: ApiInfo | None,
    trust: Mapping[str, _EntryTrust] | None = None,
    setup_positions: Collection[int] | None = None,
    trailing_teardown: str | None = None,
    *,
    probe_telemetry: bool | None = None,
) -> tuple[str | None, dict | None, str | None]:
    case = _Case(spare, api, calls=len(chain), probe_telemetry=probe_telemetry)
    case.recorded_scalars = True
    buffers: dict[str, str] = {}
    calls: list[str] = []
    names: list[str] = []
    setup_pos = set(setup_positions or ())
    if not any(trace[k]["fn"] in records for pos, k in enumerate(chain) if pos not in setup_pos):
        return None, None, "sequence has no API entry point"
    last_entry_pos = max(
        (pos for pos, k in enumerate(chain) if pos not in setup_pos and trace[k]["fn"] in records),
        default=-1,
    )
    seen_addr: dict[str, int] = {}
    for pos, k in enumerate(chain):
        if pos in setup_pos:
            continue
        call = trace[k]
        for addr in (call.get("addrs") or {}).values():
            if isinstance(addr, str) and addr not in ("0", "-"):
                seen_addr[addr] = seen_addr.get(addr, 0) + 1
    shared_addrs = {a for a, c in seen_addr.items() if c > 1}
    for pos, k in enumerate(chain):
        call = trace[k]
        name = call["fn"]
        rec = records.get(name)
        is_configurator = False
        if rec is None:
            if case.api.trust_schema and name in case.api.records:
                rec = case.api.records[name]
                is_configurator = True
            else:
                return None, None, f"{name} is not an API function of this module"
        params, why = plan_params(str(rec.get("signature") or ""), rec.get("formals"))
        if params is None:
            return None, None, f"{name}: {why}"
        if pos in setup_pos:
            calls.append(_bind_recorded_setup_call(case, pos, name, params, call))
            names.append(name)
            continue
        shared: dict[int, str] = {}
        before: list[str] = []
        for idx_s, addr in (call.get("addrs") or {}).items():
            if addr not in shared_addrs:
                continue
            idx = int(idx_s)
            if idx >= len(params) or params[idx]["kind"] != "ptr":
                continue
            if _table_type(case.api, params[idx]) is not None:
                # Rule G: a shared buffer would be a zeroed table; each call gets its own (NULL or harness
                # functions), the same for every call of the chain.
                continue
            if addr not in buffers:
                var = f"s{len(buffers)}"
                size = _shared_size(trace, chain, records, addr, case.api)
                pointee = str(params[idx].get("pointee") or "")
                is_record = _is_record(pointee)
                lay = case.api.structs.get(pointee) if is_record else None
                n_bytes = str(size or spare)
                if is_record:
                    # Room for the whole object, whatever size the call sites showed.
                    obj = _anon_record_spelling(case.api, pointee)
                    n_bytes = f"({n_bytes} > sizeof({obj}) ? {n_bytes} : sizeof({obj}))"
                case.decls.append(_byte_buffer(_storage(size or None), case.declare(var), n_bytes))
                # Filled from the input when its first use reads it, its size is known, and it holds
                # no pointer.
                raw_ok = not is_record or _raw_ok(lay)
                if not is_configurator and size and _is_input(list(rec.get("formals") or []), idx) and raw_ok:
                    case.slot(var, size, pos, idx, "bytes", addr=False)
                buffers[addr] = var
                own_init = idx == 0 and name in case.api.candidates.get(pointee, set())
                if pointee in case.api.inits and not own_init:
                    if case.api.trust_schema and case.api.inits[pointee] in case.api.byval_inits:
                        # QCBOR run-1: `s1 = UsefulBuf_FromSZ(...)` assigned a struct to the byte array, and
                        # the compile probe dropped the recorded encoder chain. Assign through the type.
                        obj = _anon_record_spelling(case.api, pointee)
                        before.append(_init_call(case, pointee, var, pos, idx, var=f"*({obj} *){var}"))
                    else:
                        before.append(_init_call(case, pointee, var, pos, idx))
                elif not own_init and pointee in case.api.init_skip_notes:
                    for note_msg in case.api.init_skip_notes[pointee]:
                        case.note(pos, idx, note_msg)
            shared[idx] = buffers[addr]
        if is_configurator:
            # W2-C: optional no-attacker-data configurator call in a recorded chain — treat all
            # non-shared parameters as trusted so caller-storage buffers get fixed harness arrays,
            # trusted C-strings get literals, and trusted scalars take recorded values or zero.
            et: _EntryTrust | None = _EntryTrust(input_role="entry", attacker_params=[])
        else:
            et = (trust or {}).get(name)
        bound = _bind_call(
            case,
            pos,
            name,
            params,
            list(rec.get("formals") or []),
            rec,
            shared,
            entry_trust=et,
            record_ret=(pos == last_entry_pos),
        )
        calls.append(" ".join([*before, bound]))
        names.append(name)
    if trailing_teardown and (not names or names[-1] != trailing_teardown):
        calls.append(f"(void){trailing_teardown}();")
        names.append(trailing_teardown)
        case.notes.append(f"call {len(names) - 1}: global state reset after setup with {trailing_teardown}")
    layout = case.layout("sequence", names)
    first_non_setup = next((pos for pos in range(len(chain)) if pos not in setup_pos), len(chain))
    if first_non_setup > 0:
        layout["setup_calls"] = list(names[:first_non_setup])
    return case.statements(calls), layout, None


def lifecycle_methods(htype: str, records: dict[str, dict], api: ApiInfo) -> list[str]:
    """
    The functions a lifecycle case of handle type `htype` may call on its handle: the API functions
    with a case (`records`) that take exactly one handle of that type, other than its constructor
    and the functions named like its destructor (the case releases the handle itself, last).
    """
    out: list[str] = []
    for name in sorted(records):
        if sum(1 for t in (api.handles.get(name) or {}).values() if t == htype) != 1:
            continue
        if name == api.ctors.get(htype) or name in api.dtor_names.get(htype, set()):
            continue
        if name == (api.out_ctors.get(htype) or ("", 0))[0]:
            continue
        out.append(name)
    return out[:LIFECYCLE_MAX_METHODS]


def lifecycle_case(
    htype: str,
    methods: list[str],
    records: dict[str, dict],
    spare: int,
    api: ApiInfo,
    max_calls: int = LIFECYCLE_MAX_CALLS,
) -> tuple[str | None, dict | None, str | None]:
    """
    A synthesized call sequence on one handle (H2): the constructor builds it (call 0, its arguments
    from the input as in any case, except that it never takes the rest of the input: an unsized input
    string is a `STRING_SLOT_BYTES` slot, NUL-terminated, and an unsized byte pair a zeroed spare
    buffer with a length read from the input and clamped to it), then while the input lasts, up to `max_calls` times, one input
    byte picks one of `methods` (call k + 1 for methods[k]), called on the handle with its other
    arguments read from the input at that point, then the destructor releases the handle (after its
    `close`, `handle_closers`; neither is a method, a release inside the loop would be a use after
    free the harness makes). Only the
    constructor's slots are fixed, so they are the layout's slots (seeds start from the constructor's
    recorded arguments); the method calls read their bytes in the loop. A NULL handle runs no method.
    """
    try:
        return _lifecycle_case(htype, methods, records, spare, api, max_calls)
    except _CaseError as e:
        return None, None, str(e)


def _lifecycle_case(
    htype: str, methods: list[str], records: dict[str, dict], spare: int, api: ApiInfo, max_calls: int
) -> tuple[str | None, dict | None, str | None]:
    ctor, dtor = api.ctors.get(htype), api.dtors.get(htype)
    out: int | None = None
    if ctor is None and htype in api.out_ctors:
        ctor, out = api.out_ctors[htype]
        if htype in api.parents:
            return None, None, f"{htype}: its constructor {ctor} needs a parent handle"
    if ctor is None or dtor is None:
        return None, None, f"{htype}: no constructor or destructor known"
    if not methods:
        return None, None, f"{htype}: no other function takes the handle"
    crec = api.records.get(ctor) or records.get(ctor) or {}
    cparams, why = plan_params(str(crec.get("signature") or ""), crec.get("formals"))
    if cparams is None:
        return None, None, f"{ctor}: {why}"
    ncalls = len(methods) + 2
    case = _Case(spare, api, calls=ncalls)
    formals = list(crec.get("formals") or [])
    # The method loop reads its op bytes and arguments after the constructor's slots: the constructor
    # never takes the rest of the input (the layout's `rest` is null), as in `_construct`.
    case.rest = _RESERVED_REST
    try:
        if out is None:
            make = _bind_call(case, 0, ctor, cparams, formals, crec, allow_init=False)
            # Without initializers the statement is the call alone: keep its result instead of dropping it.
            make = make.replace("(void)", f"{htype} {case.declare('fc_h')} = ", 1)
        else:
            # An out-parameter constructor writes the handle; one that fails leaves it NULL.
            make = _bind_call(case, 0, ctor, cparams, formals, crec, {out: "&fc_h"}, allow_init=False)
            make = f"{htype} {case.declare('fc_h')} = 0; {make}"
    finally:
        case.rest = None
    branches: list[str] = []
    for k, name in enumerate(methods):
        rec = records[name]
        params, why = plan_params(str(rec.get("signature") or ""), rec.get("formals"))
        if params is None:
            return None, None, f"{name}: {why}"
        idx = next(i for i, t in (api.handles.get(name) or {}).items() if t == htype)
        sub = _Case(spare, api, calls=ncalls)
        call = _bind_call(sub, k + 1, name, params, list(rec.get("formals") or []), rec, {idx: "fc_h"})
        case.notes.extend(sub.notes)
        branches.append(f"if (fc_k == {k}U) {{ {' '.join([*sub.decls, *sub.post, call])} }}")
    closer = api.closers.get(htype)
    release = f"(void){closer}(fc_h); (void){dtor}(fc_h);" if closer else f"(void){dtor}(fc_h);"
    init_fail_else = f" else {{ FRAMAC_PROBE_INIT_FAIL({case.probe_selector}); }}" if case.probe_telemetry else ""
    loop = (
        f"if (fc_h != 0) {{ for (unsigned int fc_i = 0; fc_i < {max_calls}U; fc_i++) {{ unsigned char fc_op = 0;"
        f" if (fuzz_len < fuzz_off + 1) {{ break; }} memcpy(&fc_op, {FUZZ_COPY}, 1); fuzz_off += 1;"
        f" unsigned int fc_k = (unsigned int)fc_op % {len(methods)}U; {' else '.join(branches)} }}"
        f" {release} }}{init_fail_else}"
    )
    layout = case.layout("lifecycle", [ctor, dtor])
    layout.update(handle=htype, methods=list(methods), max_calls=max_calls)
    # Rule F's outputs of the constructor (built with allow_init=False), freed after its destructor.
    frees, case.owned_frees = case.owned_frees, []
    return case.statements([make, loop, *frees]), layout, None


def _scope_noun(words: list[str]) -> str | None:
    """The noun of a scope an accessor works in (`get_int_in_map` -> `map`), or None."""
    for k, w in enumerate(words[:-1]):
        if w in _SCOPE_WORDS:
            return words[k + 1]
    return None


def _closer_word(words: list[str]) -> str | None:
    return next((w for w in words if w in _CLOSER_WORDS or w in _CANCEL_WORDS), None)


def _is_opener(words: list[str]) -> bool:
    return any(w in _OPENER_WORDS for w in words) and _closer_word(words) is None and _scope_noun(words) is None


def _reach(callees: Mapping[str, set[str]], name: str, depth: int = STATE_REACH_DEPTH) -> set[str]:
    """The functions `name` reaches through the model's direct call sites, within `depth` calls."""
    seen: set[str] = set()
    frontier = set(callees.get(name, ()))
    for _ in range(depth):
        frontier -= seen
        if not frontier:
            break
        seen |= frontier
        frontier = set().union(*(callees.get(f, set()) for f in frontier))
    return seen


def _context_type(rec: dict, api: ApiInfo) -> str | None:
    """The struct a function works on through its first parameter, when an initializer sets it up."""
    params, _ = plan_params(str(rec.get("signature") or ""), rec.get("formals"))
    if not params or params[0]["kind"] != "ptr":
        return None
    pointee = str(params[0].get("pointee") or "")
    return pointee if _is_record(pointee) and "*" not in pointee and pointee in api.inits else None


def _input_of(layout: dict) -> tuple[bool, bool]:
    """
    Of a single case: (whether the entry point's own call reads the input, whether the initializer of
    its context reads data, not only a size). An initializer or builder made for another argument of
    the call (`inits[].for.param` other than 0) feeds the call's own input.
    """
    ctx_inits = {
        int(i["call"])
        for i in layout.get("inits") or []
        if isinstance(i, dict) and (i.get("for") or {}).get("call") == 0 and (i.get("for") or {}).get("param") == 0
    }
    used = [*(layout.get("slots") or []), *([layout["rest"]] if layout.get("rest") else [])]
    own = any(int(s.get("call", 0)) not in ctx_inits for s in used)
    data = any(int(s.get("call", 0)) in ctx_inits and s.get("kind") not in ("int", "field_len") for s in used)
    return own, data


def _context_segments(traces: list[list[dict]] | None, init_names: set[str]) -> list[tuple[str, list[dict]]]:
    """
    The calls of the traces on one context object, with the initializer that set it up: from a call of
    an initializer on an address (its first argument) to the next one on that address, the initializer
    left out. Calls on an address no recorded initializer set up are in no segment.
    """
    out: list[tuple[str, list[dict]]] = []
    for trace in traces or []:
        open_seg: dict[str, list[dict]] = {}
        for call in trace:
            addr = (call.get("addrs") or {}).get("0")
            if not isinstance(addr, str) or addr in ("0", "-"):
                continue
            if call.get("fn") in init_names:
                open_seg[addr] = []
                out.append((str(call["fn"]), open_seg[addr]))
            elif addr in open_seg:
                open_seg[addr].append(call)
    return [(fn, s) for fn, s in out if s]


def _compress_prefix(pre: list[dict]) -> list[dict]:
    """
    At most `STATE_MAX_PREFIX` of a recorded prefix: the openers still open when the entry point ran,
    then the calls just before it, back to the last closer or the innermost of those openers.
    """
    if len(pre) <= STATE_MAX_PREFIX:
        return pre
    stack: list[int] = []
    for k, c in enumerate(pre):
        words = _words(str(c.get("fn")))
        if _closer_word(words) is not None:
            if stack:
                stack.pop()
        elif _is_opener(words):
            stack.append(k)
    keep = stack[-STATE_MAX_PREFIX:]
    lo = keep[-1] if keep else -1
    k = len(pre) - 1
    while len(keep) < STATE_MAX_PREFIX and k > lo:
        if _closer_word(_words(str(pre[k].get("fn")))) is not None:
            break
        keep.append(k)
        k -= 1
    return [pre[k] for k in sorted(set(keep))]


def _best_opener(
    cands: list[str], against: set[str], words: dict[str, list[str]], rank: dict[str, tuple[Any, ...]]
) -> str:
    """The opener sharing most words with `against` (open/close words aside), then the most recorded."""
    plain = against - _OPENER_WORDS - set(_CLOSER_WORDS) - _CANCEL_WORDS
    return min(cands, key=lambda o: (-len(plain & set(words[o])), *rank[o]))


def stateful_prefixes(
    records: dict[str, dict],
    singles: dict[str, dict],
    api: ApiInfo,
    model_functions: dict,
    traces: list[list[dict]] | None = None,
    configurators: Collection[str] | None = None,
) -> list[dict[str, Any]]:
    """
    The entry points whose single case can only reach an error path on a fresh context, each with the
    calls that set up the state it needs: [{entry, state, calls, why}], `calls` ending with the entry
    point. `records` are the entry points with a single case (`singles`: name -> its layout); the
    context of a function is the struct its first parameter points to, when an initializer sets it up.

    Which entry points (each rule names the opener it needs, if any):
      - a closer (`close`, `exit`, `end`, `leave`, `pop`, `cancel`, ...): the opener of the same name
        with the opening word (`close_nesting` -> `open_nesting`), its own or a direct callee's, else
        the opener sharing most words with it;
      - an accessor of a scope (`get_int_in_map`, `enter_array_from_map`): an opener whose name has the
        scope's noun (`enter_bounded_map`); and any other function of the context that reaches the
        functions all of those accessors reach and neither the opener nor the initializer does (QCBOR's
        `SeekToLabelN` reaches `MapSearch` as the `*InMap*` accessors do);
      - a function whose case reads no input of its own, on a context whose initializer reads no data
        (QCBOR's encoder: its only input was the storage size).
    The calls before it (at most `STATE_MAX_PREFIX`): (a) `recorded`, the calls the target's tests made
    on the same object before calling it (`_compress_prefix`), when a trace holds one with an opener
    (or any call, for the third rule); else (b) `model`, the opener, then `STATE_FEED_CALLS` calls of
    the context's most recorded data call when its initializer reads no data. Deterministic.
    """
    callees = _callee_names(model_functions)
    counts: dict[str, int] = {}
    for trace in traces or []:
        for call in trace:
            if isinstance(call.get("fn"), str):
                counts[call["fn"]] = counts.get(call["fn"], 0) + 1
    by_ctx: dict[str, list[str]] = {}
    for name in sorted(records):
        ctx = _context_type(records[name], api)
        if ctx is None or name == api.inits.get(ctx) or _INIT_NAME_RE.search(name) or name not in singles:
            continue
        by_ctx.setdefault(ctx, []).append(name)
    init_names = set(api.inits.values()) | {
        n for names in api.candidates.values() for n in names if _INIT_NAME_RE.search(n)
    }
    prefix_allowed = set(records) | (set(configurators) if configurators else set())
    segments = _context_segments(traces, init_names)

    def nparams(n: str) -> int:
        parts = split_signature(str(records[n].get("signature") or ""))
        return len(parts[1]) if parts else 99

    out: list[dict[str, Any]] = []
    for ctx, methods in sorted(by_ctx.items()):
        words = {m: _words(m) for m in methods}
        common = set.intersection(*(set(w) for w in words.values()))
        openers = [m for m in methods if _is_opener(words[m])]
        inputs = {m: _input_of(singles[m]) for m in methods}
        init_data = any(data for _own, data in inputs.values())
        rank = {o: (-counts.get(o, 0), nparams(o), o) for o in openers}
        needs: dict[str, tuple[str | None, str]] = {}
        groups: dict[str, list[str]] = {}  # per opener, the accessors of its scope
        for m in methods:
            if m in openers:
                pass
            elif (cw := _closer_word(words[m])) is not None:
                paired = None
                for callee in [m, *sorted(callees.get(m, ()))]:
                    c_words = _words(callee)
                    c_cw = _closer_word(c_words)
                    if c_cw in _CLOSER_WORDS:
                        want = [_CLOSER_WORDS[c_cw] if w == c_cw else w for w in c_words]
                        paired = next((o for o in openers if words[o] == want), None)
                        if paired is not None:
                            break
                if paired is None and openers:
                    paired = _best_opener(openers, set(words[m]) - common, words, rank)
                if paired is not None:
                    needs[m] = (paired, f"is a closer ({cw}): {paired} opens first")
                    continue
            elif (noun := _scope_noun(words[m])) is not None:
                scoped = [o for o in openers if noun in words[o]]
                if scoped:
                    entered = _best_opener(scoped, set(words[m]) - common, words, rank)
                    needs[m] = (entered, f"works in a {noun}: {entered} enters one first")
                    groups.setdefault(entered, []).append(m)
                    continue
            own, _data = inputs[m]
            # A destructor releases the object whatever it holds: no state to set up first.
            if not own and not init_data and m not in api.struct_dtor_names.get(ctx, set()):
                needs[m] = (None, "reads no input of its own, and the context's initializer reads no data")
        # The scope closure: what every accessor of one opener's scope reaches and the setup does not.
        init_reach = _reach(callees, api.inits[ctx]) | {api.inits[ctx]}
        for o, members in sorted(groups.items()):
            if len(members) < 2:
                continue
            guarded = set.intersection(*(_reach(callees, m) for m in members)) - _reach(callees, o) - init_reach
            guarded -= set(methods) | {o}
            # The entry points of that part of the call graph: functions of it no other one calls.
            tops = {g for g in guarded if not any(g in callees.get(h, set()) for h in guarded)}
            for m in methods:
                if m in needs or m in openers or not tops:
                    continue
                hit = sorted(_reach(callees, m) & tops)
                if hit:
                    needs[m] = (o, f"reaches {hit[0]} as the accessors of that scope do: {o} enters one first")
        feeders = [m for m in methods if m not in needs and m not in openers and inputs[m][0]]
        feeder = min(feeders, key=lambda f: (-counts.get(f, 0), nparams(f), f)) if feeders else None
        for m in sorted(needs):
            opener, why = needs[m]
            prefix: list[str] | None = None
            state = "model"
            for seg_init, seg in segments:
                if seg_init != api.inits[ctx] and seg_init not in api.candidates.get(ctx, set()):
                    continue  # another object at a reused address
                for j, c in enumerate(seg):
                    if c.get("fn") != m:
                        continue
                    pre = [x for x in seg[:j] if x.get("fn") in prefix_allowed]
                    if not pre or (opener is not None and not any(_is_opener(_words(str(x["fn"]))) for x in pre)):
                        continue
                    prefix = [str(x["fn"]) for x in _compress_prefix(pre)]
                    state = "recorded"
                    break
                if prefix is not None:
                    break
            if prefix is None:
                prefix = [opener] if opener is not None else []
                if not init_data and feeder is not None:
                    prefix += [feeder] * STATE_FEED_CALLS
            prefix = prefix[:STATE_MAX_PREFIX]
            if prefix:
                out.append({"entry": m, "state": state, "calls": [*prefix, m], "why": why})
    return out


def _sequence_configurator_records(
    dag: dict,
    model: dict,
    module: str,
    mm: Any,
    records: dict[str, dict],
    api: ApiInfo,
    anon_tags: dict[str, str],
    visible: set[str] | None,
    tm_active: bool,
    entry_trust_map: Mapping[str, _EntryTrust],
    skipped: Mapping[str, str],
    cluster_budget: _ClusterInitBudget | None = None,
) -> dict[str, dict]:
    """
    W2-C: module-local, non-static, non-variadic, header-visible `no-attacker-data` configurator
    and setup calls (e.g., `QCBORDecode_SetMemPool`, `QCBOREncode_Init`, `UsefulOutBuf_Init`,
    `QCBORDecode_CompatibilityV1`) that may remain inside recorded trace segments alongside real
    entry points in `records`.

    Excludes `main`, static/header-inline functions, variadic functions, path-taking functions,
    trusted-only (`trusted_caller`) functions, already-skipped attacker-data entry points, freeing
    destructors, refcount helpers without a producer, and functions outside the module's scope.
    Disabled when `api.trust_schema` is False (`FRAMAC_API_TRUST_SCHEMA=off` rollback).
    """
    if not api.trust_schema:
        return {}
    functions = dag.get("functions") or {}
    scope_keys = list(mm.scope_functions(module))
    if not scope_keys:
        scope_keys = list((mm.unit_record(module)).get("functions") or [])
    scope_key_set = set(scope_keys) | set(mm.scope_entry_points(module))
    forbidden_dtors = (
        {n for ns in api.owner_names.values() for n in ns}
        | set(api.struct_freers.values())
        | {n for ns in api.dtor_names.values() for n in ns}
    )
    out: dict[str, dict] = {}
    for key in sorted(scope_key_set):
        drec = functions.get(key) or {}
        name = str(drec.get("name") or key.split("#")[-1])
        if not name or name == "main" or name in records or name in out or name in forbidden_dtors:
            continue
        if drec.get("is_static"):
            continue
        if tm_active:
            et = entry_trust_map.get(key) or _EntryTrust()
            if et.trusted_caller or et.input_role is not None:
                continue
        elif key in skipped:
            continue
        mrec = _model_record(model, drec, key)
        if not mrec or mrec.get("static"):
            continue
        if visible is not None and name not in visible:
            continue
        if _unspelled_anon_record(mrec, anon_tags):
            continue
        if is_variadic(str(mrec.get("signature") or ""), mrec.get("formals")):
            continue
        if path_parameter(mrec):
            continue
        if cluster_budget is not None and not cluster_budget.fits(name):
            continue
        params, _ = plan_params(str(mrec.get("signature") or ""), mrec.get("formals"))
        if params is None or _is_refcount_without_producer(name, params, api):
            continue
        out[name] = mrec
    return out
