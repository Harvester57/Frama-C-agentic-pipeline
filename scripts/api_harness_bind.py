"""
Argument binding and single/variadic dispatch case synthesis for api_harness.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from api_harness_analysis import (
    _anon_record_spelling,
    _array_count,
    _constructible,
    _domain_rules,
    _free_byte_ptr_like,
    _index_rules,
    _indexed_scalars,
    _is_nonconst_input_buf,
    _is_nullable_allocator_param,
    _is_record,
    _is_refcount_without_producer,
    _is_trusted_cstring,
    _layout_why,
    _len_before_ptr,
    _len_field,
    _len_ptr_pair,
    _len_ptr_params,
    _lookup_schema_instances,
    _opaque,
    _owned_out_param,
    _owned_result,
    _param_roles,
    _probe_ret_kind,
    _raw_ok,
    _realloc_like,
    _realloc_rules,
    _record_schema_extern,
    _recorded_scalar_arg,
    _releasable,
    _respell_anon_records,
    _respell_enum_pointers,
    _respell_qualified_pointers,
    _return_type,
    _scalar_array,
    _spell_params,
    _strip_builder_pair_sizes,
    _table_arg,
    _table_type,
    _target_claims_rest,
    _trusted_string_arg,
    _variable_length,
    _writable_buffer_struct_fields,
    plan_params,
)
from api_harness_probe import (
    callback_stub,
)
from api_harness_types import (
    _CTOR_BOILERPLATE_WORDS,
    _FREEING_DTOR_RE,
    _INIT_NAME_RE,
    _RESERVED_REST,
    _SCALAR_MAX_POS,
    ARRAY_ELEMENTS,
    ARRAY_STRING_BYTES,
    ARRAY_STRINGS,
    CALLER_STORAGE_NOTE,
    FUZZ_COPY,
    MAX_HANDLE_DEPTH,
    MAX_SCHEMA_INSTANCES,
    MAX_VARIADIC_CASES,
    PAIR_BYTES,
    REALLOC_OLD_BYTES,
    REFCOUNT_EXEMPT_REASON,
    SCALAR_BYTES,
    STRING_SLOT_BYTES,
    TRUSTED_PARAM_NO_INSTANCE_FMT,
    VARIADIC_KIND,
    ApiInfo,
    _AutoExempt,
    _bsd_queue_head_fields,
    _byte_buffer,
    _can_copy_sequence_rest,
    _Case,
    _CaseError,
    _charlike,
    _EntryTrust,
    _is_buf_len_ptr_pair,
    _is_input,
    _is_pair,
    _len_cap_expr,
    _lone_output,
    _name,
    _object_decl,
    _rest_len_post,
    _sentinel_sized,
    _sizes_text,
    _spelled,
    _storage,
    _Unbuildable,
    _words,
    c_string_literal,
    param_size,
)
from seed_harvest import is_variadic, split_signature


def _bind_secondary_rest_buf(
    case: _Case,
    call: int,
    i: int,
    v: str,
    ln: str,
    ltype: str,
    *,
    heap_capacity: bool,
    guards: list[str],
    after: list[str],
) -> None:
    """
    Bind a subsequent call's unsized input buffer in a multi-call sequence by copying up to `ln`
    bytes of `case.rest` (before any earlier call can mutate `fuzz_buf`). Uses a spare-sized heap
    capacity buffer for `heap_buffer_fns`, or an exact-size `malloc` allocation (one-past-end for
    0 bytes) otherwise so ASan and E-ACSL enforce exact right-hand bounds.
    """
    limit = _SCALAR_MAX_POS.get(ltype)
    case.decls.append(f"{ltype} {case.declare(ln)}; memset(&{ln}, 0, sizeof({ln}));")
    case.slot(ln, SCALAR_BYTES.get(ltype), call, i + 1, "int")
    if heap_capacity:
        buf = case.spare
        case.decls.append(f"unsigned char *{case.declare(v)} = (unsigned char *)calloc(1, {buf}U);")
        guards.append(f"{v} != 0")
        after.append(f"free({v});")
        cap = _len_cap_expr(ltype, f"{buf}U")
        case.post.append(
            f"{{ size_t rest_n = (fuzz_len > fuzz_off) ? (fuzz_len - fuzz_off) : 0U; "
            f"if (rest_n > {cap}) {{ rest_n = {cap}; }} "
            f"if ((unsigned long long){ln} > (unsigned long long)rest_n) {{ {ln} = ({ltype})rest_n; }} "
            f"if ({v} != 0 && (size_t){ln} > 0U) {{ memcpy({v}, {FUZZ_COPY}, (size_t){ln}); }} }}"
        )
        case.note(call, i, "writable capacity input buffer: copied from the rest of the input for subsequent call")
    else:
        alloc = case.declare(f"{v}_alloc")
        case.decls.append(f"unsigned char *{alloc} = 0; unsigned char *{case.declare(v)} = 0;")
        guards.append(f"{alloc} != 0")
        after.append(f"free({alloc});")
        clamp = f"if (rest_n > {limit}U) {{ rest_n = {limit}U; }} " if limit is not None else ""
        n_var = f"{v}_n"
        case.post.append(
            f"{{ size_t rest_n = (fuzz_len > fuzz_off) ? (fuzz_len - fuzz_off) : 0U; {clamp}"
            f"if ((unsigned long long){ln} > (unsigned long long)rest_n) {{ {ln} = ({ltype})rest_n; }} "
            f"size_t {n_var} = (size_t){ln}; "
            f"{alloc} = (unsigned char *)malloc({n_var} > 0U ? {n_var} : 1U); "
            f"if ({alloc} != 0) {{ {v} = ({n_var} > 0U) ? {alloc} : ({alloc} + 1); "
            f"if ({n_var} > 0U) {{ memcpy({v}, {FUZZ_COPY}, {n_var}); }} }} }}"
        )
        case.note(call, i, "exact-size input buffer: copied from the rest of the input for subsequent call")


def _array_object(case: _Case, call: int, i: int, p: dict, size: int | None, is_input: bool) -> str:
    """
    Declare the array behind parameter `i` (`_array_count`); returns its element count as a C
    expression. It has ARRAY_ELEMENTS valid elements (or the elements of its call sites' size,
    `param_size`): an array of byte strings points each element to a distinct NUL-terminated string
    (`ARRAY_STRINGS`, in writable storage), other pointer elements are NULL, scalars and structs are
    zeroed, and element 0 is read from the input as the one object was before, so the layout does
    not change. A pointer element is never read from the input.
    """
    v = f"c{call}a{i}"
    pointee = str(p.get("pointee") or "void")
    elem = str(p.get("decl") or pointee)
    n_expr = f"{ARRAY_ELEMENTS}ULL"
    if pointee.endswith("*"):
        inner = pointee[:-1].strip()
        case.decls.append(f"{elem} {case.declare(v)}[{ARRAY_ELEMENTS}]; memset({v}, 0, sizeof({v}));")
        if inner in ("char", "signed char", "unsigned char"):
            # `const` strings get room for their text; strings the callee may write a spare buffer each.
            width = ARRAY_STRING_BYTES if "const" in elem.rsplit("*", 1)[0] else case.spare
            store = case.declare(f"{v}s")
            case.decls.append(
                f"static {inner} {store}[{ARRAY_ELEMENTS}][{width}]; memset({store}, 0, sizeof({store}));"
            )
            for k, s in enumerate(ARRAY_STRINGS[:ARRAY_ELEMENTS]):
                if s:
                    case.decls.append(f'memcpy({store}[{k}], "{s}", {len(s)});')
                case.decls.append(f"{v}[{k}] = ({elem}){store}[{k}];")
            what = "distinct NUL-terminated strings"
        else:
            what = "NULL pointers"
    else:
        lay = case.api.structs.get(pointee) if _is_record(pointee) else None
        raw_ok = pointee != "_Bool" and (not _is_record(pointee) or _raw_ok(lay))
        if is_input and not raw_ok and lay is None:
            case.note(call, i, f"{_layout_why(case.api, pointee)}: the elements are zeroed, not read from the input")
        if size:
            case.decls.append(
                f"{elem} {case.declare(v)}[({size} + sizeof({elem}) - 1) / sizeof({elem})]; memset({v}, 0, sizeof({v}));"
            )
            if is_input and raw_ok:
                case.slot(v, size, call, i, "bytes", addr=False)
            n_expr = f"(sizeof({v}) / sizeof({v}[0]))"
        else:
            case.decls.append(f"{elem} {case.declare(v)}[{ARRAY_ELEMENTS}]; memset({v}, 0, sizeof({v}));")
            if is_input and pointee == "_Bool":
                case.bool_slot(f"{v}[0]", call, i, "pointee")
            elif is_input and raw_ok:
                case.slot(f"{v}[0]", SCALAR_BYTES.get(pointee) or (lay or {}).get("size"), call, i, "pointee")
        if is_input and not raw_ok and lay is not None and lay.get("what") == "struct":
            _fill_fields(case, call, i, f"{v}[0]", lay, 0)
        what = "zeroed elements, element 0 read from the input" if is_input else "zeroed elements"
    if size:
        case.note(call, i, f"array of the call sites' {size} bytes ({what}); its count is mapped into 1..its elements")
    else:
        n = ARRAY_ELEMENTS
        case.note(call, i, f"array of {n} elements ({what}); its count is mapped into 1..{n}")
    return n_expr


def _array_args(
    case: _Case, call: int, params: list[dict], formals: list[dict], rec: dict, i: int, j: int
) -> list[str]:
    """
    The arguments of arrays `i`..`j - 1` and their count `j` (`_array_count`). The count keeps the
    input slot it had and is mapped into 1..elements of the smallest array: never past an array, and
    never 0 (`ARRAY_ELEMENTS`).
    """
    args: list[str] = []
    bound = ""
    for k in range(i, j):
        n_expr = _array_object(case, call, k, params[k], param_size(rec, k), _is_input(formals, k))
        bound = n_expr if not bound or bound == n_expr else f"({bound} < {n_expr} ? {bound} : {n_expr})"
        args.append(f"({params[k]['type']})c{call}a{k}")
    ln = f"c{call}a{j}"
    ct = params[j]["ctype"]
    case.decls.append(f"{ct} {case.declare(ln)}; memset(&{ln}, 0, sizeof({ln}));")
    case.slot(ln, SCALAR_BYTES.get(ct), call, j, "int")
    # 1..bound, counts 1..bound kept as read; no unsigned wrap (a short input leaves the count 0),
    # which -warn-unsigned-overflow and E-ACSL's --rte=all would report in the harness.
    case.decls.append(f"{ln} = ({ct})(1ULL + ((unsigned long long){ln} % {bound} + ({bound} - 1ULL)) % {bound});")
    return [*args, ln]


def _init_bsd_queues(case: _Case, expr: str, lay: dict | None, seen: frozenset[str] = frozenset()) -> bool:
    """
    Emit valid empty-list initialization for BSD `TAILQ_HEAD` / `STAILQ_HEAD` (`obj.tqh_first = NULL;
    obj.tqh_last = &obj.tqh_first;`), recursively for nested structs. Returns True when any queue
    head was initialized.
    """
    pair = _bsd_queue_head_fields(lay)
    if pair is not None:
        case.decls.append(f"{expr}.{pair[0]} = NULL; {expr}.{pair[1]} = &{expr}.{pair[0]};")
        return True
    if not isinstance(lay, dict) or lay.get("what") != "struct":
        return False
    did = False
    for f in lay.get("fields") or []:
        if isinstance(f, dict) and f.get("kind") == "record" and f.get("what") == "struct":
            sub_ctype = str(f.get("ctype") or "")
            sub_lay = case.api.structs.get(sub_ctype)
            if sub_lay is not None and sub_ctype not in seen:
                if _init_bsd_queues(case, f"{expr}.{f['name']}", sub_lay, seen | {sub_ctype}):
                    did = True
    return did


def _fill_fields(case: _Case, call: int, param: int, expr: str, lay: dict, base: int) -> None:
    """
    Fill the fields of a struct with pointers (`expr`, already zeroed) without putting an input byte
    into a pointer: (pointer, length) pairs, and (length, byte pointer) pairs (`_len_ptr_pair`), get
    generator-owned storage and a length clamped to it, other pointers a zeroed spare buffer,
    function pointers stay NULL, scalars and pointer-free members come from the input, except the
    length of a pointer to wider elements before it (`_len_before_ptr`), which stays 0.
    """
    if case.api.trust_schema and (qpair := _bsd_queue_head_fields(lay)) is not None:
        case.decls.append(f"{expr}.{qpair[0]} = NULL; {expr}.{qpair[1]} = &{expr}.{qpair[0]};")
        return
    fields = list(lay.get("fields") or [])
    i = 0
    while i < len(fields):
        f = fields[i]
        fx = f"{expr}.{f['name']}"
        off = base + int(f["off"])
        nxt = fields[i + 1] if i + 1 < len(fields) else None
        # The storage of a pointer field, named after the field's path. The path of an object in an
        # array is `c0a0[0]`: every character an identifier cannot hold becomes `_` (`c0a0_0_f2`).
        tag = f"{re.sub(r'[^A-Za-z0-9_]', '_', expr)}f{i}"
        pair: tuple[dict, dict, int] | None = None  # (pointer field, length field, pointer index)
        if f["kind"] == "ptr" and nxt is not None and _len_field(nxt):
            pair = (f, nxt, i)
        elif nxt is not None and _len_ptr_pair(fields, i):
            pair = (nxt, f, i + 1)
        elif nxt is not None and _len_before_ptr(fields, i):
            # The length of a pointer to elements of a size the layout does not give (GMP's `_mp_size`
            # before `_mp_d`): a value read from the input could reach past the pointer's spare buffer.
            case.note(
                call, param, f"field {f['name']}: the length of {nxt['name']}, whose elements have no known size: 0"
            )
            i += 1
            continue
        if pair is not None:
            pf, lf, k = pair
            px, lx, poff = f"{expr}.{pf['name']}", f"{expr}.{lf['name']}", base + int(pf["off"])
            ptag = f"{re.sub(r'[^A-Za-z0-9_]', '_', expr)}f{k}"
            if pf.get("const") and case.rest is None:
                case.rest = {"call": call, "param": param, "kind": "bytes", "off": poff}
                case.post.append(f"{px} = (void *)(fuzz_buf + fuzz_off); {lx} = ({lf['ctype']})(fuzz_len - fuzz_off);")
            else:
                size = PAIR_BYTES if pf.get("const") else case.spare
                case.decls.append(_byte_buffer(_storage(None), case.declare(ptag), size))
                if pf.get("const"):
                    case.slot(ptag, size, call, param, "field_bytes", addr=False, off=poff)
                case.slot(lx, int(lf["size"]), call, param, "field_len", off=poff, max=size)
                case.decls.append(
                    f"if ((unsigned long long){lx} > {size}ULL) {{ {lx} = ({lf['ctype']}){size}; }} {px} = (void *){ptag};"
                )
            i += 2
            continue
        if f["kind"] == "ptr":
            case.decls.append(f"{_byte_buffer('static ', case.declare(tag), case.spare)} {fx} = (void *){tag};")
        elif f["kind"] == "int" and f.get("ctype") == "_Bool":
            case.bool_slot(fx, call, param, "field", off=off)
        elif f["kind"] in ("int", "float", "enum") or (f["kind"] in ("array", "record") and _raw_ok(f)):
            case.slot(fx, int(f["size"]), call, param, "field", addr=f["kind"] != "array", off=off)
        elif f["kind"] == "record" and f.get("what") == "struct" and f.get("ctype") in case.api.structs:
            _fill_fields(case, call, param, fx, case.api.structs[f["ctype"]], off)
        elif f["kind"] != "fnptr":
            case.note(call, param, f"field {f['name']}: holds pointers or _Bool the generator cannot place: zeroed")
        i += 1


def _struct_value(case: _Case, call: int, param: int, v: str, ctype: str) -> None:
    """A struct (or union) by value: read from the input without pointers, else filled field by field."""
    case.decls.append(f"{ctype} {case.declare(v)}; memset(&{v}, 0, sizeof({v}));")
    lay = case.api.structs.get(ctype)
    if lay is None:
        case.note(call, param, f"{_layout_why(case.api, ctype)}: zeroed, not read from the input")
    elif _raw_ok(lay):
        case.slot(v, int(lay["size"]), call, param, "struct")
    elif lay.get("what") == "struct":
        _fill_fields(case, call, param, v, lay, 0)
    else:
        case.note(call, param, f"{ctype}: a union with pointers or _Bool: zeroed, not read from the input")


def _init_call(
    case: _Case,
    pointee: str,
    target: str,
    call: int,
    param: int,
    *,
    var: str | None = None,
    schema_inst: dict[str, Any] | None = None,
    feed_rest: bool = False,
) -> str:
    """
    The initializer or S2 builder call of a struct object before call `call`.
    For a pointer initializer, `target` is its address expression (`&var` or a shared buffer);
    for a by-value builder (S2, `fn in api.byval_inits`), `var` is assigned the returned struct.
    When `feed_rest=True` under `FRAMAC_API_TRUST_SCHEMA`, call-site `param_sizes` on read-only
    `(buf, len)` / `(len, buf)` pairs are stripped so the builder consumes whole-input `rest`.
    """
    fn = case.api.inits[pointee]
    rec = case.api.records.get(fn) or {}
    formals = list(rec.get("formals") or [])
    params, _ = plan_params(str(rec.get("signature") or ""), formals)
    k = case.ncalls + len(case.inits)
    case.inits.append({"fn": fn, "call": k, "for": {"call": call, "param": param}})
    if case.api.trust_schema and case.builder is None:
        case.builder = fn
    schema_bindings: dict[int, tuple[str, bool]] | None = None
    if case.api.trust_schema and fn in case.api.schema_inits:
        s_idx, s_pointee = case.api.schema_inits[fn]
        inst = schema_inst
        if inst is None:
            insts = _lookup_schema_instances(case.api, s_pointee)
            if not insts:
                raise _AutoExempt(TRUSTED_PARAM_NO_INSTANCE_FMT.format(name=f"param{param}"))
            inst = insts[0]
        gname = str(inst["name"])
        _record_schema_extern(case.api, inst, s_pointee)
        schema_bindings = {s_idx: (gname, True)}
    use_builder_rest = case.api.trust_schema and feed_rest
    call_rec = _strip_builder_pair_sizes(params or [], formals, rec) if use_builder_rest else rec
    if case.api.trust_schema and fn in case.api.byval_inits:
        stmt = _bind_call(
            case,
            k,
            fn,
            params or [],
            formals,
            call_rec,
            shared={},
            allow_init=False,
            schema_bindings=schema_bindings,
            builder_rest=use_builder_rest,
        )
        if isinstance(case.rest, dict) and case.rest.get("call") == k:
            case.builder = fn
        lhs = var or target.lstrip("&")
        return stmt.replace(f"(void){fn}(", f"{lhs} = {fn}(", 1)
    stmt = _bind_call(
        case,
        k,
        fn,
        params or [],
        formals,
        call_rec,
        {0: target},
        allow_init=False,
        schema_bindings=schema_bindings,
        builder_rest=use_builder_rest,
    )
    if case.api.trust_schema and isinstance(case.rest, dict) and case.rest.get("call") == k:
        case.builder = fn
    return stmt


def _choose_handle_ctor(api: ApiInfo, htype: str, caller_name: str | None) -> str:
    """
    Pick the handle constructor for `htype` when calling `caller_name`. Under `FRAMAC_API_TRUST_SCHEMA`,
    score candidate constructors by shared distinctive identifier words with `caller_name`
    (`modbus_tcp_pi_listen` -> `modbus_new_tcp_pi`, `modbus_rtu_*` -> `modbus_new_rtu`) before
    falling back to fewest parameters and name.
    """
    default = api.ctors[htype]
    cands = api.ctor_cands.get(htype) or []
    if not api.trust_schema or not caller_name or len(cands) <= 1:
        return default
    cand_word_sets = {c: set(_words(c)) for c in cands}
    common = set.intersection(*cand_word_sets.values()) if cand_word_sets else set()
    caller_words = set(_words(caller_name))
    distinctive = {c: ws - common - _CTOR_BOILERPLATE_WORDS for c, ws in cand_word_sets.items()}
    matched_any = any(bool(distinctive[c] & caller_words) for c in cands)
    if not matched_any:
        return default

    def score(c: str) -> tuple[int, int, int, str]:
        d = distinctive[c]
        rec = api.records.get(c) or {}
        parts = split_signature(str(rec.get("signature") or ""))
        nparams = len(parts[1]) if parts else 99
        return (-len(d & caller_words), len(d - caller_words), nparams, c)

    return min(cands, key=score)


def _handle_call(case: _Case, htype: str, var: str, call: int, param: int, caller_name: str | None = None) -> str:
    """`<handle type> var = <constructor>(...);` before call `call`, the constructor's arguments by the usual rules."""
    fn = _choose_handle_ctor(case.api, htype, caller_name)
    rec = case.api.records.get(fn) or {}
    params, _ = plan_params(str(rec.get("signature") or ""), rec.get("formals"))
    k = case.ncalls + len(case.inits)
    case.inits.append({"fn": fn, "call": k, "for": {"call": call, "param": param}})
    stmt = _bind_call(case, k, fn, params or [], list(rec.get("formals") or []), rec, allow_init=False)
    # Without initializers the statement is the call alone: keep its result instead of dropping it.
    return stmt.replace("(void)", f"{htype} {case.declare(var)} = ", 1)


def _construct(
    case: _Case,
    htype: str,
    var: str,
    call: int,
    param: int,
    depth: int = 0,
    caller_name: str | None = None,
) -> tuple[list[str], str | None, list[str], str | None]:
    """
    Build a handle of `htype` in `var` before call `call`: (the statements that declare and build it,
    its own release or None, the releases of the parents built for it (child first), the guard the
    call needs or None). A constructor that returns the handle is called as before (`_handle_call`).
    An out-parameter constructor gets `&var` (`H var = 0;`), and the call runs only when it wrote a
    handle (`var != 0`); a child handle's parent is built first, the child's constructor runs only on
    a built parent, and the parent is released after the call: it owns the child. An out-parameter
    constructor never takes the rest of the input: it stays for the call under test (an unsized
    input string of it is a `STRING_SLOT_BYTES` slot, NUL-terminated, `_bind_call`).
    """
    api = case.api
    if htype in api.ctors:
        return (
            [_handle_call(case, htype, var, call, param, caller_name=caller_name)],
            _handle_release(api, htype, var),
            [],
            None,
        )
    fn, out = api.out_ctors[htype]
    rec = api.records.get(fn) or {}
    params, why = plan_params(str(rec.get("signature") or ""), rec.get("formals"))
    if params is None:
        raise _Unbuildable(f"{fn}, the constructor of opaque handle {htype}: {why}")
    before: list[str] = []
    later: list[str] = []
    shared = {out: f"&{var}"}
    parent_guard: str | None = None
    if htype in api.parents:
        pidx, ptype = api.parents[htype]
        if depth >= MAX_HANDLE_DEPTH or not _constructible(api, ptype):
            raise _Unbuildable(f"no constructor for opaque handle {ptype}")
        if not _releasable(api, ptype):
            raise _Unbuildable(f"no destructor for opaque handle {ptype}")
        pvar = f"{var}p"
        pstmts, prelease, pparents, pguard = _construct(case, ptype, pvar, call, param, depth + 1)
        before += pstmts
        later = [*([prelease] if prelease else []), *pparents]
        shared[pidx] = pvar
        parent_guard = pguard or f"{pvar} != 0"
    k = case.ncalls + len(case.inits)
    case.inits.append({"fn": fn, "call": k, "for": {"call": call, "param": param}})
    reserved = case.rest is None
    if reserved:
        case.rest = _RESERVED_REST
    try:
        stmt = _bind_call(case, k, fn, params, list(rec.get("formals") or []), rec, shared, allow_init=False)
    finally:
        if reserved and case.rest is _RESERVED_REST:
            case.rest = None
    if parent_guard:
        stmt = f"if ({parent_guard}) {{ {stmt} }}"
    before.append(f"{htype} {case.declare(var)} = 0; {stmt}")
    return before, _handle_release(api, htype, var), later, f"{var} != 0"


def _handle_release(api: ApiInfo, htype: str, var: str, called: str | None = None) -> str | None:
    """
    The release of handle `var` of `htype` after call `called`, or None: no destructor, or `called`
    is itself named like a destructor of the handle. The handle's `close` (`api.closers`) runs before
    its freeing destructor; when `called` is that `close`, only the destructor follows it.
    """
    dtor = api.dtors.get(htype)
    if dtor is None:
        return None
    closer = api.closers.get(htype)
    if called is not None and called in api.dtor_names.get(htype, set()) and called != closer:
        return None
    calls = [f"(void){f}({var});" for f in (closer, dtor) if f and f != called]
    return f"if ({var} != 0) {{ {' '.join(calls)} }}"


def _made_struct(name: str, rec: dict, params: list[dict], api: ApiInfo) -> str | None:
    """
    The struct type whose object call `name` makes and hands to its caller, or None: named like an
    initializer (`modbus_mapping_new_start_address`), returning `struct S *` (a complete struct, so no
    handle), taking no `struct S *`, reaching an allocator, its header not returning a `const`
    pointee, and `S` has a destructor named for freeing (`api.struct_freers`: `modbus_mapping_free`).
    A wrong release would be a crash only the harness makes, so every condition must hold.
    """
    ret = _return_type(rec)
    if not ret.endswith("*") or not _INIT_NAME_RE.search(name):
        return None
    pointee = ret[:-1].strip()
    if not _is_record(pointee) or "*" in pointee or pointee not in api.struct_freers:
        return None
    if name not in api.allocating or name in api.const_returns:
        return None
    if any(p["kind"] == "ptr" and str(p.get("pointee") or "") == pointee for p in params):
        return None
    return pointee


def _struct_release(api: ApiInfo, pointee: str, name: str, expr: str) -> str | None:
    """The release of struct object `expr` after call `name`, or None (no destructor, or `name` is one)."""
    dtor = api.struct_dtors.get(pointee)
    if dtor is None or name in api.struct_dtor_names.get(pointee, set()):
        return None
    return f"(void){dtor}({expr});"


def _produced_struct(name: str, rec: dict, params: list[dict], api: ApiInfo) -> str | None:
    """The struct type `name` makes for a destructor that takes tables (`api.producers`), or None."""
    ret = _return_type(rec)
    if not ret.endswith("*"):
        return None
    made = ret[:-1].strip()
    if name not in api.producers.get(made, []) or made not in api.owners:
        return None
    if any(p["kind"] == "ptr" and str(p.get("pointee") or "") == made for p in params):
        return None
    return made


def _produced_object(case: _Case, made: str, var: str, call: int, param: int) -> str:
    """
    `S *var = <producer>(...)` before call `call` (rule G): the object its destructor may free, made
    by the struct's best producer with its arguments by the usual rules (a byte input is the rest of
    the input). The call under test runs only when it is not NULL (the caller's guard).
    """
    fn = case.api.producers[made][0]
    rec = case.api.records.get(fn) or {}
    params, why = plan_params(str(rec.get("signature") or ""), rec.get("formals"))
    if params is None:
        raise _CaseError(f"{fn}, the producer of {made}: {why}")
    k = case.ncalls + len(case.inits)
    case.inits.append({"fn": fn, "call": k, "for": {"call": call, "param": param}})
    stmt = _bind_call(case, k, fn, params, list(rec.get("formals") or []), rec, allow_init=False)
    target = f"(void){fn}("
    if stmt.count(target) != 1:
        raise _CaseError(f"{fn}, the producer of {made}: its call cannot be kept for the call under test")
    spelled = _anon_record_spelling(case.api, made)
    return f"{spelled} *{case.declare(var)} = 0; " + stmt.replace(target, f"{var} = ({spelled} *){fn}(", 1)


def _owner_release(case: _Case, call: int, made: str, expr: str) -> str:
    """The release of object `expr` of `made` by its destructor that takes tables (`api.owners`), each table by `_table_arg`."""
    api = case.api
    fn = api.owners[made]
    rec = api.records.get(fn) or {}
    formals = list(rec.get("formals") or [])
    params, why = plan_params(str(rec.get("signature") or ""), formals)
    if not params:
        raise _CaseError(f"{fn}, the destructor of {made}: {why}")
    args = [f"({params[0]['type']}){expr}"]
    for j in range(1, len(params)):
        if api.trust_schema and _is_nullable_allocator_param(_name(formals, j), params[j]):
            args.append("NULL")
            continue
        if _table_type(api, params[j]) is None:
            raise _CaseError(f"{fn}, the destructor of {made}: argument {j} is not a table of function pointers")
        args.append(_table_arg(case, call, j, params[j], f"c{call}d{j}", noted=False))
    return f"(void){fn}({', '.join(args)});"


@dataclass
class _BindCtx:
    """Mutable binding state accumulated while lowering one function call's arguments."""

    case: _Case
    call: int
    name: str
    params: list[dict]
    formals: list[dict]
    rec: dict
    shared: dict[int, str]
    allow_init: bool
    entry_trust: _EntryTrust | None
    schema_bindings: dict[int, tuple[str, bool]]
    builder_schema: dict[int, dict[str, Any]]
    builder_rest: bool
    roles: list[str] | None
    target_claims_rest: bool
    varlen: bool
    handles: dict[int, str]
    outs: dict[int, str]
    realloc: tuple[list[int], list[int]] | None
    indexed: set[int]
    args: list[str] = field(default_factory=list)
    before: list[str] = field(default_factory=list)
    after: list[str] = field(default_factory=list)
    guards: list[str] = field(default_factory=list)
    bound_handles: set[int] = field(default_factory=set)
    scalars: dict[int, str] = field(default_factory=dict)
    pairs: list[tuple[int, str, bool]] = field(default_factory=list)
    owned_outs: list[str] = field(default_factory=list)
    global_heap_vars: list[str] = field(default_factory=list)
    bare: list[str] = field(default_factory=list)
    realloc_old: str | None = None


def _bind_handle_param(ctx: _BindCtx, i: int, p: dict, v: str) -> bool:
    """Bind an opaque or constructed handle parameter if applicable; return True when consumed."""
    htype = ctx.handles.get(i) if i not in ctx.shared and p["kind"] == "ptr" else None
    # A pointer to a struct the headers only declare is a handle or nothing: never a stack object.
    if htype is None or not (ctx.allow_init or _opaque(htype)):
        return False
    api = ctx.case.api
    same = sum(1 for t in ctx.handles.values() if t == htype)
    if not ctx.allow_init or not _constructible(api, htype):
        if _opaque(htype):
            raise _Unbuildable(f"no constructor for opaque handle {htype}")
        return False
    if not _releasable(api, htype):
        if _opaque(htype):
            raise _Unbuildable(f"no destructor for opaque handle {htype}")
        ctx.case.note(ctx.call, i, f"{htype}: no destructor known: a zeroed buffer, not a constructed handle")
        return False
    if same > 1:
        why = f"{htype}: the call takes {same} such handles and who owns them afterwards is not known"
        if _opaque(htype):
            raise _Unbuildable(why)
        ctx.case.note(ctx.call, i, f"{why}: zeroed buffers, not constructed handles")
        return False
    # A handle: the constructor's result, released afterwards unless this call is the release.
    made_here, release, parents_release, guard = _construct(ctx.case, htype, v, ctx.call, i, caller_name=ctx.name)
    ctx.bound_handles.add(i)
    ctx.before += made_here
    if guard:
        ctx.guards.append(guard)
    if release and ctx.name in api.dtor_names.get(htype, set()):
        # The call under test is a destructor: nothing after it, or only the freeing
        # destructor after the handle's `close`.
        release = _handle_release(api, htype, v, ctx.name)
    if release:
        ctx.after.append(release)
    ctx.after += parents_release
    ctx.args.append(f"({p['type']}){v}")
    return True


def _bind_shared_param(ctx: _BindCtx, i: int, p: dict, nxt: dict | None, role: str | None) -> int:
    """Bind a parameter backed by a sequence-shared buffer (and any paired length); return param step."""
    case = ctx.case
    api = case.api
    if i == 0 and p["kind"] == "ptr" and ctx.name in api.owner_names.get(str(p.get("pointee") or ""), set()):
        # Rule G: a buffer a recorded chain shares is no object the destructor's producer made.
        raise _CaseError(f"{ctx.name} frees its argument: a buffer the harness shares is no object its producer made")
    ctx.args.append(f"({p['type']}){ctx.shared[i]}")
    if nxt is not None and (i + 1) not in ctx.shared and _is_pair(ctx.params, i, ctx.formals):
        sh_in = (
            role not in ("output", "caller_storage", "trusted")
            and param_size(ctx.rec, i) is None
            and (
                _is_input(ctx.formals, i)
                or _is_nonconst_input_buf(
                    ctx.name, ctx.params, i, ctx.formals, api, role=role, entry_trust=ctx.entry_trust
                )
            )
        )
        ln = f"c{ctx.call}a{i + 1}"
        if sh_in and case.rest is None:
            case.decls.append(f"{nxt['ctype']} {case.declare(ln)} = 0;")
            case.rest = {"call": ctx.call, "param": i, "kind": "bytes"}
            cap = _len_cap_expr(nxt["ctype"], f"sizeof({ctx.shared[i]})")
            case.post.append(
                f"{{ size_t rest_n = (fuzz_len > fuzz_off) ? (fuzz_len - fuzz_off) : 0U; "
                f"if (rest_n > {cap}) {{ rest_n = {cap}; }} "
                f"if (rest_n > 0) {{ memcpy({ctx.shared[i]}, {FUZZ_COPY}, rest_n); }} "
                f"{ln} = ({nxt['ctype']})rest_n; }}"
            )
            case.note(ctx.call, i, "shared input buffer: copied from the rest of the input")
            ctx.args.append(ln)
            ctx.pairs.append((i, ln, True))
        else:
            # The length of a shared buffer: from the input, clamped to that buffer.
            case.decls.append(f"{nxt['ctype']} {case.declare(ln)}; memset(&{ln}, 0, sizeof({ln}));")
            case.slot(ln, SCALAR_BYTES.get(nxt["ctype"]), ctx.call, i + 1, "int")
            case.decls.append(
                f"if ((unsigned long long){ln} > sizeof({ctx.shared[i]})) {{ {ln} = ({nxt['ctype']})sizeof({ctx.shared[i]}); }}"
            )
            ctx.args.append(ln)
            ctx.pairs.append((i, ln, False))
        return 2
    if nxt is not None and (i + 1) not in ctx.shared and _is_buf_len_ptr_pair(ctx.params, i, ctx.formals):
        sh_lp_in = role not in ("output", "caller_storage", "trusted") and (
            _is_input(ctx.formals, i)
            or _is_nonconst_input_buf(
                ctx.name, ctx.params, i, ctx.formals, api, role=role, entry_trust=ctx.entry_trust, is_len_ptr=True
            )
        )
        if sh_lp_in:
            lpt = str(nxt.get("pointee") or "int")
            ln = f"c{ctx.call}a{i + 1}"
            if case.rest is None and param_size(ctx.rec, i) is None:
                case.decls.append(f"{lpt} {case.declare(ln)} = 0;")
                case.rest = {"call": ctx.call, "param": i, "kind": "bytes"}
                cap = _len_cap_expr(lpt, f"sizeof({ctx.shared[i]})")
                case.post.append(
                    f"{{ size_t rest_n = (fuzz_len > fuzz_off) ? (fuzz_len - fuzz_off) : 0U; "
                    f"if (rest_n > {cap}) {{ rest_n = {cap}; }} "
                    f"if (rest_n > 0) {{ memcpy({ctx.shared[i]}, {FUZZ_COPY}, rest_n); }} "
                    f"{ln} = ({lpt})rest_n; }}"
                )
                case.note(ctx.call, i, "shared input buffer with pointer-to-length: copied from the rest of the input")
                ctx.args.append(f"({nxt['type']})&{ln}")
                ctx.pairs.append((i, ln, True))
            else:
                case.decls.append(f"{lpt} {case.declare(ln)}; memset(&{ln}, 0, sizeof({ln}));")
                case.slot(ln, SCALAR_BYTES.get(lpt), ctx.call, i + 1, "int")
                case.decls.append(
                    f"if ((unsigned long long){ln} > sizeof({ctx.shared[i]})) {{ {ln} = ({lpt})sizeof({ctx.shared[i]}); }}"
                )
                ctx.args.append(f"({nxt['type']})&{ln}")
                ctx.pairs.append((i, ln, False))
            return 2
    return 1


def _bind_len_ptr_prefix_param(ctx: _BindCtx, i: int, p: dict, v: str) -> None:
    """Bind a `(len, buf)` parameter pair where the length precedes the byte pointer."""
    case = ctx.case
    q = ctx.params[i + 1]
    if case.rest is None:
        case.rest = {"call": ctx.call, "param": i + 1, "kind": "bytes"}
        if ctx.builder_rest:
            empty_var = case.declare(f"{v}_empty")
            case.decls.append(f"static uint8_t {empty_var}[1] = {{0}};")
            ctx.args.append(f"({p['type']})((fuzz_len > fuzz_off) ? (fuzz_len - fuzz_off) : 0U)")
            ctx.args.append(f"({q['type']})((fuzz_len > fuzz_off) ? (fuzz_buf + fuzz_off) : {empty_var})")
        else:
            ctx.args.append(f"({p['type']})(fuzz_len - fuzz_off)")
            ctx.args.append(f"({q['type']})(fuzz_buf + fuzz_off)")
        case.note(ctx.call, i, "length before the byte pointer it counts: the rest of the input")
    else:
        dv = f"c{ctx.call}a{i + 1}"
        case.decls.append(f"{p['ctype']} {case.declare(v)}; memset(&{v}, 0, sizeof({v}));")
        case.slot(v, SCALAR_BYTES.get(p["ctype"]), ctx.call, i, "int")
        case.decls.append(_byte_buffer(_storage(None), case.declare(dv), case.spare))
        case.decls.append(f"if ((unsigned long long){v} > {case.spare}ULL) {{ {v} = ({p['ctype']}){case.spare}; }}")
        ctx.args += [v, f"({q['type']}){dv}"]
        case.note(ctx.call, i, "length before the byte pointer it counts: clamped to a zeroed spare buffer")


def _bind_ptr_pair_param(
    ctx: _BindCtx, i: int, p: dict, nxt: dict, v: str, role: str | None, is_input: bool, size: int | None
) -> None:
    """Bind a `(buf, len)` pointer+length pair."""
    case = ctx.case
    api = case.api
    nonconst_in = not is_input and _is_nonconst_input_buf(
        ctx.name, ctx.params, i, ctx.formals, api, role=role, entry_trust=ctx.entry_trust
    )
    if is_input and case.rest is None and size is None:
        case.rest = {"call": ctx.call, "param": i, "kind": "bytes"}
        if ctx.builder_rest:
            empty_var = case.declare(f"{v}_empty")
            case.decls.append(f"static uint8_t {empty_var}[1] = {{0}};")
            ctx.args.append(f"({p['type']})((fuzz_len > fuzz_off) ? (fuzz_buf + fuzz_off) : {empty_var})")
            ctx.args.append(f"({nxt['type']})((fuzz_len > fuzz_off) ? (fuzz_len - fuzz_off) : 0U)")
            ctx.pairs.append((i, "((fuzz_len > fuzz_off) ? (fuzz_len - fuzz_off) : 0U)", True))
        else:
            ctx.args.append(f"({p['type']})(fuzz_buf + fuzz_off)")
            ctx.args.append(f"({nxt['type']})(fuzz_len - fuzz_off)")
            ctx.pairs.append((i, "(fuzz_len - fuzz_off)", True))
    elif nonconst_in and case.rest is None and size is None:
        ln = f"c{ctx.call}a{i + 1}"
        case.decls.append(f"{nxt['ctype']} {case.declare(ln)} = 0;")
        case.rest = {"call": ctx.call, "param": i, "kind": "bytes"}
        if ctx.name in api.heap_buffer_fns:
            # Callers querying `malloc_usable_size` require a heap-block base pointer
            # (not the interior `fuzz_buf + fuzz_off` after the dispatch selector) with
            # capacity for the configured maximum frame size.
            buf = case.spare
            case.decls.append(f"unsigned char *{case.declare(v)} = (unsigned char *)calloc(1, {buf}U);")
            ctx.guards.append(f"{v} != 0")
            ctx.after.append(f"free({v});")
            cap = _len_cap_expr(nxt["ctype"], f"{buf}U")
            case.post.append(
                f"{{ size_t rest_n = (fuzz_len > fuzz_off) ? (fuzz_len - fuzz_off) : 0U; "
                f"if (rest_n > {cap}) {{ rest_n = {cap}; }} "
                f"if ({v} != 0 && rest_n > 0) {{ memcpy({v}, {FUZZ_COPY}, rest_n); }} "
                f"{ln} = ({nxt['ctype']})rest_n; }}"
            )
            case.note(ctx.call, i, "writable heap capacity input buffer: copied from the rest of the input")
            ctx.args.append(f"({p['type']}){v}")
        else:
            # `fuzz_buf` in harness_dual.c.template is already a writable exact-size heap
            # copy in LLVMFuzzerTestOneInput (and writable input_buf in eva_main), so
            # passing `fuzz_buf + fuzz_off` directly preserves exact end bounds for ASan,
            # E-ACSL, and Eva without zero-padding past the frame length.
            case.post.append(_rest_len_post(ln, nxt["ctype"]))
            case.note(ctx.call, i, "writable input buffer: the rest of the input (exact bounds)")
            ctx.args.append(f"({p['type']})(fuzz_buf + fuzz_off)")
        ctx.args.append(ln)
        ctx.pairs.append((i, ln, True))
    elif (is_input or nonconst_in) and size is None and _can_copy_sequence_rest(case, ctx.call):
        ln = f"c{ctx.call}a{i + 1}"
        _bind_secondary_rest_buf(
            case,
            ctx.call,
            i,
            v,
            ln,
            nxt["ctype"],
            heap_capacity=(ctx.name in api.heap_buffer_fns and not is_input),
            guards=ctx.guards,
            after=ctx.after,
        )
        ctx.args.append(f"({p['type']}){v}")
        ctx.args.append(ln)
        ctx.pairs.append((i, ln, True))
    else:
        buf = size or case.spare
        heap_buf = ctx.name in api.heap_buffer_fns and not is_input
        if heap_buf:
            case.decls.append(f"unsigned char *{case.declare(v)} = (unsigned char *)calloc(1, {buf}U);")
            ctx.guards.append(f"{v} != 0")
            ctx.after.append(f"free({v});")
            if size and nonconst_in:
                case.decls.append(
                    f"if ({v} != 0 && fuzz_len >= fuzz_off + {size}U) {{ "
                    f"memcpy({v}, {FUZZ_COPY}, {size}U); fuzz_off += {size}U; }}"
                )
                case.slots.append({"call": ctx.call, "param": i, "size": size, "kind": "bytes"})
        else:
            case.decls.append(_byte_buffer(_storage(size), case.declare(v), buf))
            if size and (is_input or nonconst_in):
                case.slot(v, size, ctx.call, i, "bytes", addr=False)
        ln = f"c{ctx.call}a{i + 1}"
        case.decls.append(f"{nxt['ctype']} {case.declare(ln)}; memset(&{ln}, 0, sizeof({ln}));")
        case.slot(ln, SCALAR_BYTES.get(nxt["ctype"]), ctx.call, i + 1, "int")
        case.decls.append(f"if ((unsigned long long){ln} > {buf}ULL) {{ {ln} = ({nxt['ctype']}){buf}; }}")
        ctx.args.append(f"({p['type']}){v}")
        ctx.args.append(ln)
        ctx.pairs.append((i, ln, False))


def _bind_ptr_len_ptr_param(
    ctx: _BindCtx, i: int, p: dict, nxt: dict, v: str, role: str | None, is_input: bool, size: int | None
) -> bool:
    """Bind a `(buf, len_ptr)` pair when the buffer is an input; return True if consumed."""
    case = ctx.case
    api = case.api
    nonconst_lp_in = not is_input and _is_nonconst_input_buf(
        ctx.name, ctx.params, i, ctx.formals, api, role=role, entry_trust=ctx.entry_trust, is_len_ptr=True
    )
    if not (is_input or nonconst_lp_in):
        return False
    buf = size or case.spare
    lpt = str(nxt.get("pointee") or "int")
    ln = f"c{ctx.call}a{i + 1}"
    if size is None and case.rest is None:
        case.decls.append(f"{lpt} {case.declare(ln)} = 0;")
        case.rest = {"call": ctx.call, "param": i, "kind": "bytes"}
        if ctx.name in api.heap_buffer_fns and not is_input:
            case.decls.append(f"unsigned char *{case.declare(v)} = (unsigned char *)calloc(1, {buf}U);")
            ctx.guards.append(f"{v} != 0")
            ctx.after.append(f"free({v});")
            cap = _len_cap_expr(lpt, f"{buf}U")
            case.post.append(
                f"{{ size_t rest_n = (fuzz_len > fuzz_off) ? (fuzz_len - fuzz_off) : 0U; "
                f"if (rest_n > {cap}) {{ rest_n = {cap}; }} "
                f"if ({v} != 0 && rest_n > 0) {{ memcpy({v}, {FUZZ_COPY}, rest_n); }} "
                f"{ln} = ({lpt})rest_n; }}"
            )
            case.note(
                ctx.call,
                i,
                "writable heap capacity input buffer with pointer-to-length: copied from the rest of the input",
            )
            ctx.args.append(f"({p['type']}){v}")
        else:
            case.post.append(_rest_len_post(ln, lpt))
            case.note(
                ctx.call,
                i,
                "writable input buffer with pointer-to-length: the rest of the input (exact bounds)",
            )
            ctx.args.append(f"({p['type']})(fuzz_buf + fuzz_off)")
        ctx.args.append(f"({nxt['type']})&{ln}")
        ctx.pairs.append((i, ln, True))
    elif size is None and _can_copy_sequence_rest(case, ctx.call):
        _bind_secondary_rest_buf(
            case,
            ctx.call,
            i,
            v,
            ln,
            lpt,
            heap_capacity=(ctx.name in api.heap_buffer_fns and not is_input),
            guards=ctx.guards,
            after=ctx.after,
        )
        ctx.args.append(f"({p['type']}){v}")
        ctx.args.append(f"({nxt['type']})&{ln}")
        ctx.pairs.append((i, ln, True))
    else:
        heap_buf = ctx.name in api.heap_buffer_fns and not is_input
        if heap_buf:
            case.decls.append(f"unsigned char *{case.declare(v)} = (unsigned char *)calloc(1, {buf}U);")
            ctx.guards.append(f"{v} != 0")
            ctx.after.append(f"free({v});")
            if size:
                case.decls.append(
                    f"if ({v} != 0 && fuzz_len >= fuzz_off + {size}U) {{ "
                    f"memcpy({v}, {FUZZ_COPY}, {size}U); fuzz_off += {size}U; }}"
                )
                case.slots.append({"call": ctx.call, "param": i, "size": size, "kind": "bytes"})
        else:
            case.decls.append(_byte_buffer(_storage(size), case.declare(v), buf))
            if size:
                case.slot(v, size, ctx.call, i, "bytes", addr=False)
        case.decls.append(f"{lpt} {case.declare(ln)}; memset(&{ln}, 0, sizeof({ln}));")
        case.slot(ln, SCALAR_BYTES.get(lpt), ctx.call, i + 1, "int")
        case.decls.append(f"if ((unsigned long long){ln} > {buf}ULL) {{ {ln} = ({lpt}){buf}; }}")
        ctx.args.append(f"({p['type']}){v}")
        ctx.args.append(f"({nxt['type']})&{ln}")
        ctx.pairs.append((i, ln, False))
    return True


def _bind_ptr_object_param(
    ctx: _BindCtx, i: int, p: dict, v: str, pointee: str, is_input: bool, size: int | None
) -> None:
    """Bind a standalone pointer to a scalar, struct, or array object."""
    case = ctx.case
    api = case.api
    # A pointer to a scalar or a struct: an array of the known size, else one object. A struct
    # with pointers (or of unknown layout) is never read from the input as raw bytes, nor is a
    # pointer (`const char **`): input bytes would become an address the callee follows.
    lay = api.structs.get(pointee) if _is_record(pointee) else None
    raw_ok = pointee != "_Bool" and not pointee.endswith("*") and (not _is_record(pointee) or _raw_ok(lay))
    if is_input and pointee.endswith("*"):
        case.note(ctx.call, i, f"{pointee}: a pointer, zeroed (NULL), never read from the input")
    elif is_input and not raw_ok and lay is None:
        case.note(ctx.call, i, f"{_layout_why(api, pointee)}: the object is zeroed, not read from the input")
    # The object's type as declared: the header's spelling of a qualified pointer (`decl`,
    # `_respell_qualified_pointers`), else the model's pointee.
    elem = p.get("decl") or pointee
    if size:
        case.decls.append(
            f"{elem} {case.declare(v)}[({size} + sizeof({elem}) - 1) / sizeof({elem})]; memset({v}, 0, sizeof({v}));"
        )
        if is_input and raw_ok:
            case.slot(v, size, ctx.call, i, "bytes", addr=False)
            if _sentinel_sized(ctx.rec, i) and not _is_record(pointee):
                # Its terminator value is not known (QCBOR ends tag-number lists on
                # CBOR_TAG_INVALID64, not 0): left as read, and said so.
                case.note(
                    ctx.call,
                    i,
                    f"{pointee} array of {_sizes_text(ctx.rec, i)} bytes at the call sites and no length: "
                    "probably terminated by a sentinel the generator does not know; not terminated",
                )
        elif is_input and lay is not None and lay.get("what") == "struct":
            _fill_fields(case, ctx.call, i, f"{v}[0]", lay, 0)
        elif api.trust_schema and not is_input and lay is not None and lay.get("what") == "struct":
            _init_bsd_queues(case, f"{v}[0]", lay)
        elif _owned_out_param(ctx.name, ctx.params, ctx.formals, i, api):
            # Rule F: a heap object the call hands to its caller through `char **`.
            ctx.owned_outs.append(f"{v}[0]")
            case.note(ctx.call, i, "heap output the caller owns: freed after the call and its object's release")
        if not _is_record(pointee):
            ctx.bare.append(f"(sizeof({v}) / sizeof({v}[0]))")
        ctx.args.append(f"({p['type']}){v}")
    elif ctx.varlen and _lone_output(ctx.params, ctx.formals, i):
        case.decls.append(_byte_buffer("static ", case.declare(v), case.spare))
        ctx.args.append(f"({p['type']}){v}")
    elif _scalar_array(p):
        # A pointer to a non-byte scalar of no known size (libmodbus run-1: `modbus_get_float_abcd(
        # const uint16_t *src)` reads src[0] and src[1]): zeroed elements, element 0 read from the
        # input as the one object was, so the layout does not move. A larger buffer never makes a
        # crash; a smaller one does. A call indexing it by a count or an index
        # (`_indexed_scalars`) gets a spare buffer's worth of elements, which bounds them.
        if ctx.indexed:
            case.decls.append(
                f"static {elem} {case.declare(v)}[({case.spare} + sizeof({elem}) - 1) / sizeof({elem})]; "
                f"memset({v}, 0, sizeof({v}));"
            )
            what = f"{case.spare} bytes of elements"
        else:
            case.decls.append(f"{elem} {case.declare(v)}[{ARRAY_ELEMENTS}]; memset({v}, 0, sizeof({v}));")
            what = f"{ARRAY_ELEMENTS} elements"
        if is_input:
            case.slot(f"{v}[0]", SCALAR_BYTES.get(pointee), ctx.call, i, "pointee")
        case.note(
            ctx.call,
            i,
            f"{pointee} of no known size: an array of {what}, zeroed"
            + (", element 0 read from the input" if is_input else ""),
        )
        ctx.bare.append(f"(sizeof({v}) / sizeof({v}[0]))")
        ctx.args.append(f"({p['type']}){v}")
    else:
        pt_keys = (
            {_spelled(pointee), _spelled(elem), _spelled(api.anon_tags.get(pointee, ""))} - {""}
            if _is_record(pointee) and not is_input
            else set()
        )
        if ctx.allow_init and case.ncalls == 1 and pt_keys and (pt_keys & api.global_freed_ptrs.get(ctx.name, set())):
            case.decls.append(f"{elem} *{case.declare(v)} = ({elem} *)calloc(1, sizeof({elem}));")
            if api.trust_schema and lay is not None and lay.get("what") == "struct":
                n_before = len(case.decls)
                _init_bsd_queues(case, f"(*{v})", lay)
                if len(case.decls) > n_before:
                    q_inits = case.decls[n_before:]
                    del case.decls[n_before:]
                    case.decls.append(f"if ({v} != 0) {{ {' '.join(q_inits)} }}")
            ctx.guards.append(f"{v} != 0")
            ctx.global_heap_vars.append(v)
            case.note(
                ctx.call,
                i,
                f"heap-allocated with calloc: stored in a global pointer released by "
                f"{api.global_teardown.get(ctx.name, 'teardown')}",
            )
            ctx.args.append(v)
        elif (
            ctx.allow_init
            and case.ncalls == 1
            and pt_keys
            and (pt_keys & api.global_retained_ptrs.get(ctx.name, set()))
        ):
            case.decls.append(f"static {elem} {case.declare(v)}; memset(&{v}, 0, sizeof({v}));")
            if api.trust_schema and lay is not None and lay.get("what") == "struct":
                _init_bsd_queues(case, v, lay)
            case.note(ctx.call, i, "static storage: pointer may be retained in a global variable")
            ctx.args.append(f"&{v}")
        else:
            case.decls.append(f"{elem} {case.declare(v)}; memset(&{v}, 0, sizeof({v}));")
            if is_input and pointee == "_Bool":
                case.bool_slot(v, ctx.call, i, "pointee")
            elif is_input and raw_ok:
                case.slot(v, SCALAR_BYTES.get(pointee) or (lay or {}).get("size"), ctx.call, i, "pointee")
            elif is_input and lay is not None and lay.get("what") == "struct":
                _fill_fields(case, ctx.call, i, v, lay, 0)
            elif api.trust_schema and not is_input and lay is not None and lay.get("what") == "struct":
                _init_bsd_queues(case, v, lay)
            elif _owned_out_param(ctx.name, ctx.params, ctx.formals, i, api):
                # Rule F: a heap object the call hands to its caller through `char **`.
                ctx.owned_outs.append(v)
                case.note(ctx.call, i, "heap output the caller owns: freed after the call and its object's release")
            ctx.args.append(f"&{v}")


def _bind_ptr_param(ctx: _BindCtx, i: int, p: dict, nxt: dict | None, v: str, role: str | None) -> int:
    """Bind a non-shared, non-handle pointer parameter; return number of parameters consumed."""
    case = ctx.case
    api = case.api
    pointee = p.get("pointee") or "void"
    is_input = False if role in ("output", "caller_storage") else _is_input(ctx.formals, i)
    size = None if ctx.varlen and _lone_output(ctx.params, ctx.formals, i) else param_size(ctx.rec, i)
    charlike = _charlike(p)
    pair = _is_pair(ctx.params, i, ctx.formals)
    own_init = (i == 0 and ctx.name in api.candidates.get(pointee, set())) or (
        api.trust_schema and ctx.name in api.candidates.get(pointee, set())
    )
    if i == 0 and ctx.name in api.owner_names.get(pointee, set()):
        # Rule G (sudo run-1: `change_window_size__free_unpacked(&c0a0, &c0a1)` on a stack
        # message): a destructor that also takes tables frees what its producer returned. The
        # producer runs first, and the call under test only on a non-NULL result.
        if not api.producers.get(pointee):
            raise _CaseError(
                f"frees an object only its producer makes: no function of the unit returns the {pointee} * "
                f"{ctx.name} frees; a stack or zeroed object would be an invalid free only the harness makes"
            )
        ctx.before.append(_produced_object(case, pointee, v, ctx.call, i))
        ctx.guards.append(f"{v} != 0")
        case.note(ctx.call, i, f"the {pointee} {api.producers[pointee][0]} returned, freed by this call when not NULL")
        ctx.args.append(f"({p['type']}){v}")
        return 1
    if (
        ctx.allow_init
        and i not in ctx.shared
        and pointee not in api.inits
        and ctx.name in api.struct_dtor_names.get(pointee, set())
        and _FREEING_DTOR_RE.search(ctx.name)
    ):
        # libmodbus run-1: `modbus_mapping_free(&c0a0)` on a zeroed stack object, an invalid
        # free only the harness made. With no initializer nothing sets up an object on the
        # stack; the case of a constructor that returns one releases it (`_made_struct`).
        raise _CaseError(
            f"frees its argument: a zeroed {p.get('decl') or pointee} on the stack would be an invalid free only the "
            "harness makes (no initializer of the struct); a constructor's case releases what it returns"
        )
    if ctx.allow_init and pointee in api.inits and not own_init:
        # A context object: its initializer runs first, never a zeroed or input-filled object.
        if (
            api.trust_schema
            and api.inits[pointee] in api.schema_inits
            and i not in ctx.builder_schema
            and not _lookup_schema_instances(api, api.schema_inits[api.inits[pointee]][1])
        ):
            pname = _name(ctx.formals, i) or f"param{i}"
            raise _AutoExempt(TRUSTED_PARAM_NO_INSTANCE_FMT.format(name=pname))
        case.decls.append(f"{p.get('decl') or pointee} {case.declare(v)}; memset(&{v}, 0, sizeof({v}));")
        if api.trust_schema and ctx.target_claims_rest:
            reserved = case.rest is None
            if reserved:
                case.rest = _RESERVED_REST
            try:
                ctx.before.append(
                    _init_call(case, pointee, f"&{v}", ctx.call, i, var=v, schema_inst=ctx.builder_schema.get(i))
                )
            finally:
                if reserved and case.rest is _RESERVED_REST:
                    case.rest = None
        else:
            ctx.before.append(
                _init_call(
                    case,
                    pointee,
                    f"&{v}",
                    ctx.call,
                    i,
                    var=v,
                    schema_inst=ctx.builder_schema.get(i),
                    feed_rest=api.trust_schema,
                )
            )
        ctx.args.append(f"&{v}")
        release = _struct_release(api, pointee, ctx.name, f"&{v}")
        if release:
            ctx.after.append(release)
        return 1
    if _table_type(api, p) is not None:
        # Rule G: a table of function pointers is NULL (a documented default) or harness functions.
        ctx.args.append(_table_arg(case, ctx.call, i, p, v))
        return 1
    if role == "trusted":
        # SD2(c): a trusted pointer with no schema instance and no builder is never fuzzed or zeroed.
        pname = _name(ctx.formals, i) or f"param{i}"
        raise _AutoExempt(TRUSTED_PARAM_NO_INSTANCE_FMT.format(name=pname))
    if ctx.allow_init and not own_init and pointee in api.init_skip_notes:
        for note_msg in api.init_skip_notes[pointee]:
            case.note(ctx.call, i, note_msg)
    j = _array_count(ctx.params, i, ctx.formals)
    # No array of the group may be an object the generator builds otherwise: shared with
    # another call, a handle, or a struct the unit initializes.
    if j is not None and not any(
        k in ctx.shared or k in ctx.handles or k in ctx.outs or str(ctx.params[k].get("pointee") or "") in api.inits
        for k in range(i, j + 1)
    ):
        ctx.args += _array_args(case, ctx.call, ctx.params, ctx.formals, ctx.rec, i, j)
        return (j + 1) - i
    if api.trust_schema and role == "caller_storage" and pair and nxt is not None and (i + 1) not in ctx.shared:
        # S2 caller-storage shape (b): trusted writable `(void */byte *, size_t)` scratch pair.
        buf_var = case.declare(f"{v}_buf")
        case.decls.append(_byte_buffer("static ", buf_var, case.spare))
        ln = f"c{ctx.call}a{i + 1}"
        attacker_sized = ctx.roles is not None and ctx.roles[i + 1] == "attacker"
        if attacker_sized:
            case.decls.append(f"{nxt['ctype']} {case.declare(ln)}; memset(&{ln}, 0, sizeof({ln}));")
            case.slot(ln, SCALAR_BYTES.get(nxt["ctype"]), ctx.call, i + 1, "int")
            case.decls.append(
                f"if ((unsigned long long){ln} > sizeof({buf_var})) {{ {ln} = ({nxt['ctype']})sizeof({buf_var}); }}"
            )
            case.note(
                ctx.call,
                i,
                f"{CALLER_STORAGE_NOTE} (attacker-sized length clamped to 0..sizeof({buf_var}))",
            )
        else:
            case.decls.append(f"{nxt['ctype']} {case.declare(ln)} = ({nxt['ctype']})sizeof({buf_var});")
            case.note(ctx.call, i, CALLER_STORAGE_NOTE)
        ctx.args.append(f"({p['type']}){buf_var}")
        ctx.args.append(ln)
        ctx.pairs.append((i, ln, False))
        return 2
    if (
        pair
        and nxt is not None
        and (i + 1) not in ctx.shared
        and (ctx.roles is None or ctx.roles[i + 1] != "trusted_scalar")
    ):
        _bind_ptr_pair_param(ctx, i, p, nxt, v, role, is_input, size)
        return 2
    if (
        _is_buf_len_ptr_pair(ctx.params, i, ctx.formals)
        and nxt is not None
        and (i + 1) not in ctx.shared
        and (ctx.roles is None or ctx.roles[i + 1] != "trusted_scalar")
        and _bind_ptr_len_ptr_param(ctx, i, p, nxt, v, role, is_input, size)
    ):
        return 2
    if charlike and size is None and is_input and pointee in ("char", "signed char") and (case.rest is _RESERVED_REST):
        # A string of a call that may not take the rest (a constructor, `_construct`, or a
        # lifecycle case's): a bounded input slot, NUL-terminated. A zeroed buffer would be the
        # empty string, which a constructor may refuse (modbus_new_tcp returns NULL on it).
        case.decls.append(_byte_buffer(_storage(STRING_SLOT_BYTES), case.declare(v), STRING_SLOT_BYTES))
        case.slot(v, STRING_SLOT_BYTES, ctx.call, i, "bytes", addr=False)
        case.post.append(f"{v}[sizeof({v}) - 1] = 0;")
        case.note(
            ctx.call,
            i,
            f"string of no known size: a {STRING_SLOT_BYTES}-byte input slot, NUL-terminated "
            "(the rest of the input stays for the calls after it)",
        )
        ctx.args.append(f"({p['type']}){v}")
        return 1
    if charlike:
        buf = size or case.spare
        case.decls.append(_byte_buffer(_storage(size), case.declare(v), buf))
        if size and is_input:
            case.slot(v, size, ctx.call, i, "bytes", addr=False)
            if _sentinel_sized(ctx.rec, i):
                # No length goes with it and the call sites pass several sizes: the callee finds
                # the end by a terminator, as a string's NUL (QCBOR's QCBOR_TYPE_NONE-terminated
                # type lists). The last byte stays 0 after the input fills the array.
                case.post.append(f"{v}[sizeof({v}) - 1] = 0;")
                case.note(
                    ctx.call,
                    i,
                    f"byte array of {_sizes_text(ctx.rec, i)} bytes at the call sites and no length: "
                    "zero-terminated (its last byte is 0)",
                )
        elif size is None and is_input and pointee in ("char", "signed char") and case.rest is None:
            case.rest = {"call": ctx.call, "param": i, "kind": "string"}
            case.post.append(
                f"{{ size_t rest_n = (fuzz_len > fuzz_off) ? (fuzz_len - fuzz_off) : 0U; "
                f"if (rest_n > sizeof({v}) - 1) {{ rest_n = sizeof({v}) - 1; }} "
                f"if (rest_n > 0) {{ memcpy({v}, {FUZZ_COPY}, rest_n); }} {v}[rest_n] = 0; }}"
            )
        ctx.bare.append(f"(sizeof({v}) / sizeof({v}[0]))")
        ctx.args.append(f"({p['type']}){v}")
        return 1
    _bind_ptr_object_param(ctx, i, p, v, pointee, is_input, size)
    return 1


def _bind_struct_param(ctx: _BindCtx, i: int, p: dict, v: str, role: str | None) -> None:
    """Bind a by-value struct parameter."""
    case = ctx.case
    api = case.api
    ctype = p["ctype"]
    if api.trust_schema and ctx.allow_init and ctype in api.inits and ctx.name not in api.candidates.get(ctype, set()):
        if (
            api.inits[ctype] in api.schema_inits
            and i not in ctx.builder_schema
            and not _lookup_schema_instances(api, api.schema_inits[api.inits[ctype]][1])
        ):
            pname = _name(ctx.formals, i) or f"param{i}"
            raise _AutoExempt(TRUSTED_PARAM_NO_INSTANCE_FMT.format(name=pname))
        case.decls.append(f"{ctype} {case.declare(v)}; memset(&{v}, 0, sizeof({v}));")
        if api.trust_schema and ctx.target_claims_rest:
            reserved = case.rest is None
            if reserved:
                case.rest = _RESERVED_REST
            try:
                ctx.before.append(
                    _init_call(case, ctype, f"&{v}", ctx.call, i, var=v, schema_inst=ctx.builder_schema.get(i))
                )
            finally:
                if reserved and case.rest is _RESERVED_REST:
                    case.rest = None
        else:
            ctx.before.append(
                _init_call(
                    case,
                    ctype,
                    f"&{v}",
                    ctx.call,
                    i,
                    var=v,
                    schema_inst=ctx.builder_schema.get(i),
                    feed_rest=api.trust_schema,
                )
            )
        ctx.args.append(v)
        return
    if api.trust_schema and role == "caller_storage":
        # S2 caller-storage shape (a): trusted by-value writable buffer struct (`{ptr, len}` / `{len, ptr}`).
        buf_fields = _writable_buffer_struct_fields(api.structs.get(ctype))
        if buf_fields is not None:
            pf, lf = buf_fields
            buf_var = case.declare(f"{v}_buf")
            case.decls.append(_byte_buffer("static ", buf_var, case.spare))
            case.decls.append(f"{ctype} {case.declare(v)}; memset(&{v}, 0, sizeof({v}));")
            case.decls.append(
                f"{v}.{pf['name']} = (void *){buf_var}; {v}.{lf['name']} = ({lf['ctype']})sizeof({buf_var});"
            )
            case.note(ctx.call, i, CALLER_STORAGE_NOTE)
            ctx.args.append(v)
            return
        pname = _name(ctx.formals, i) or f"param{i}"
        raise _AutoExempt(TRUSTED_PARAM_NO_INSTANCE_FMT.format(name=pname))
    if role == "trusted":
        pname = _name(ctx.formals, i) or f"param{i}"
        raise _AutoExempt(TRUSTED_PARAM_NO_INSTANCE_FMT.format(name=pname))
    _struct_value(case, ctx.call, i, v, ctype)
    ctx.args.append(v)


def _emit_bound_call(ctx: _BindCtx, extra_args: list[str] | None, record_ret: bool) -> str:
    """Finalize domain rules, return-value ownership releases, global teardown, and guards."""
    case = ctx.case
    api = case.api
    if ctx.realloc is not None:
        _realloc_rules(case, ctx.call, ctx.scalars, ctx.params, *ctx.realloc)
    _domain_rules(case, ctx.call, ctx.name, ctx.params, ctx.formals, ctx.scalars, ctx.pairs)
    _index_rules(case, ctx.call, ctx.params, ctx.scalars, ctx.indexed, ctx.bare)
    ctx.args += extra_args or []
    if (
        ctx.allow_init
        and ctx.params
        and 0 not in ctx.shared
        and 0 not in ctx.bound_handles
        and ctx.params[0]["kind"] == "ptr"
    ):
        # An initializer's own case: what it set up in its (unshared) object is released after it. A
        # handle a constructor built is released as a handle already (`_construct`), never twice.
        pointee0 = str(ctx.params[0].get("pointee") or "")
        if ctx.name in api.candidates.get(pointee0, set()):
            release = _struct_release(api, pointee0, ctx.name, ctx.args[0])
            if release:
                ctx.after.append(release)
    made = api.returns.get(ctx.name) if ctx.allow_init else None
    made_struct = _made_struct(ctx.name, ctx.rec, ctx.params, api) if ctx.allow_init else None
    produced = _produced_struct(ctx.name, ctx.rec, ctx.params, api) if ctx.allow_init and made_struct is None else None
    sel = case.probe_selector
    probe_ret = case.probe_telemetry and record_ret
    rk = _probe_ret_kind(ctx.rec) if probe_ret else "void"
    call_expr = f"{ctx.name}({', '.join(ctx.args)})"
    if made is not None and made in api.dtors:
        # The call under test makes a handle: release it, or every run of the case leaks one.
        r = f"c{ctx.call}r"
        probe_stmt = (
            f" FRAMAC_PROBE_RET_PTR({sel}, (const void *)({r}));"
            if rk == "ptr"
            else (f" FRAMAC_PROBE_RET_I64({sel}, (int64_t)({r}));" if rk == "i64" else "")
        )
        own = f"{{ {made} {r} = {call_expr};{probe_stmt} {_handle_release(api, made, r)} }}"
    elif made_struct is not None:
        # The call under test makes a struct object its caller frees (libmodbus's modbus_mapping_new*).
        r = f"c{ctx.call}r"
        freer = api.struct_freers[made_struct]
        made_c = _anon_record_spelling(api, made_struct)
        probe_stmt = f" FRAMAC_PROBE_RET_PTR({sel}, (const void *)({r}));" if probe_ret else ""
        own = f"{{ {made_c} * {r} = {call_expr};{probe_stmt} if ({r} != 0) {{ (void){freer}({r}); }} }}"
        case.notes.append(f"call {ctx.call} result: a {made_struct} the caller owns, released with {freer}")
    elif produced is not None:
        # Rule G: the object a producer returns is freed by the destructor that takes its tables
        # (`X__unpack` -> `X__free_unpacked(r, allocator)`), or every run of the case leaks one.
        r = f"c{ctx.call}r"
        made_c = _anon_record_spelling(api, produced)
        release = _owner_release(case, ctx.call, produced, r)
        probe_stmt = f" FRAMAC_PROBE_RET_PTR({sel}, (const void *)({r}));" if probe_ret else ""
        own = f"{{ {made_c} * {r} = {call_expr};{probe_stmt} if ({r} != 0) {{ {release} }} }}"
        case.notes.append(f"call {ctx.call} result: a {produced} the caller owns, released with {api.owners[produced]}")
    elif ctx.realloc_old is not None:
        # Rule E: the result is freed; on failure (a new size of at least 1) the old pointer still is the caller's.
        r = f"c{ctx.call}r"
        probe_stmt = f" FRAMAC_PROBE_RET_PTR({sel}, (const void *)({r}));" if probe_ret else ""
        realloc_fail = f" else {{ FRAMAC_PROBE_INIT_FAIL({sel}); }}" if probe_ret else ""
        own = (
            f"if ({ctx.realloc_old} != 0) {{ void *{r} = (void *){call_expr};{probe_stmt} "
            f"if ({r} != 0) {{ free({r}); }} else {{ free({ctx.realloc_old}); }} }}{realloc_fail}"
        )
    elif ctx.allow_init and _owned_result(ctx.name, ctx.rec, ctx.params, ctx.formals, api):
        # Rule F: a heap result the caller owns, freed, or every run of the case leaks it.
        r = f"c{ctx.call}r"
        probe_stmt = f" FRAMAC_PROBE_RET_PTR({sel}, (const void *)({r}));" if probe_ret else ""
        own = f"{{ void *{r} = (void *){call_expr};{probe_stmt} free({r}); }}"
        case.notes.append(f"call {ctx.call} result: a heap object the caller owns, freed after the call")
    elif rk == "ptr":
        r = f"c{ctx.call}pr"
        own = f"{{ const void *{r} = (const void *)({call_expr}); FRAMAC_PROBE_RET_PTR({sel}, {r}); (void){r}; }}"
    elif rk == "i64":
        r = f"c{ctx.call}pr"
        own = f"{{ int64_t {r} = (int64_t)({call_expr}); FRAMAC_PROBE_RET_I64({sel}, {r}); (void){r}; }}"
    else:
        own = f"(void){call_expr};"
    if ctx.allow_init:
        # Rule F's outputs: after this call's releases, the destructor that hands them over included.
        # Those of an initializer or a constructor run first wait for the call under test's.
        ctx.after += [*(f"free({v});" for v in ctx.owned_outs), *case.owned_frees]
        case.owned_frees = []
        has_nonconst_record_ptr = any(
            p["kind"] == "ptr" and _is_record(str(p.get("pointee") or "")) and not _is_input(ctx.formals, k)
            for k, p in enumerate(ctx.params)
        )
        if (
            case.ncalls == 1
            and ctx.name in api.global_teardown
            and (not has_nonconst_record_ptr or ctx.name in api.global_types_known)
        ):
            gtd = api.global_teardown[ctx.name]
            if ctx.global_heap_vars:
                own = f"{own} (void){gtd}();"
            else:
                ctx.after.append(f"(void){gtd}();")
            case.notes.append(f"call {ctx.call}: global state reset after setup with {gtd}")
    else:
        case.owned_frees += [f"free({v});" for v in ctx.owned_outs]
    if ctx.guards:
        # Only on handles an out-parameter constructor built or calloc'd global-pointer args:
        # on partial allocation failure, free every heap-allocated global-pointer argument.
        fail_parts: list[str] = [f"free({v});" for v in ctx.global_heap_vars]
        if probe_ret:
            fail_parts.append(f"FRAMAC_PROBE_INIT_FAIL({sel});")
        if fail_parts:
            own = f"if ({' && '.join(ctx.guards)}) {{ {own} }} else {{ {' '.join(fail_parts)} }}"
        else:
            own = f"if ({' && '.join(ctx.guards)}) {{ {own} }}"
    return " ".join([*ctx.before, own, *ctx.after])


def _bind_call(
    case: _Case,
    call: int,
    name: str,
    params: list[dict],
    formals: list[dict],
    rec: dict,
    shared: dict[int, str] | None = None,
    allow_init: bool = True,
    extra_args: list[str] | None = None,
    entry_trust: _EntryTrust | None = None,
    schema_bindings: dict[int, tuple[str, bool]] | None = None,
    builder_schema: dict[int, dict[str, Any]] | None = None,
    builder_rest: bool = False,
    record_ret: bool = False,
) -> str:
    """
    The declarations and slots of one call's arguments (added to `case`); returns the call statement,
    preceded by the initializer calls of its struct objects. `extra_args` follow the arguments built
    from `params` as they are (the objects behind a variadic call, `variadic_case`).
    """
    shared = shared or {}
    schema_bindings = schema_bindings or {}
    builder_schema = builder_schema or {}
    params = _respell_anon_records(case.api, _respell_enum_pointers(case.api, name, params))
    params = _respell_qualified_pointers(case.api, name, params)
    api = case.api
    if allow_init and _is_refcount_without_producer(name, params, api):
        raise _AutoExempt(REFCOUNT_EXEMPT_REASON)
    roles = (
        _param_roles(params, formals, rec, api, entry_trust) if (api.trust_schema and entry_trust is not None) else None
    )
    target_claims_rest = (
        api.trust_schema
        and allow_init
        and _target_claims_rest(name, params, formals, rec, api, shared, roles, schema_bindings, entry_trust)
    )
    ctx = _BindCtx(
        case=case,
        call=call,
        name=name,
        params=params,
        formals=formals,
        rec=rec,
        shared=shared,
        allow_init=allow_init,
        entry_trust=entry_trust,
        schema_bindings=schema_bindings,
        builder_schema=builder_schema,
        builder_rest=builder_rest,
        roles=roles,
        target_claims_rest=target_claims_rest,
        varlen=_variable_length(params, formals, rec, shared, name=name, api=api, roles=roles, entry_trust=entry_trust),
        handles=api.handles.get(name) or {},
        outs=api.outs.get(name) or {},
        realloc=_realloc_like(name, params, formals, rec, api) if allow_init and 0 not in shared else None,
        indexed=_indexed_scalars(params, formals),
    )
    i = 0
    n = len(params)
    while i < n:
        p = params[i]
        v = f"c{call}a{i}"
        nxt = params[i + 1] if i + 1 < n else None
        role = roles[i] if roles is not None else None
        if i in schema_bindings:
            gname, by_ref = schema_bindings[i]
            if case.schema_instance is None:
                case.schema_instance = gname
            case.note(call, i, f"trusted parameter: const schema instance {gname}")
            ctx.args.append(f"&{gname}" if by_ref else gname)
            i += 1
            continue
        if role in ("trusted_scalar", "caller_storage_len"):
            case.decls.append(f"{p['ctype']} {case.declare(v)}; memset(&{v}, 0, sizeof({v}));")
            recorded = (
                (api.trusted_scalars.get(name) or {}).get(i)
                if case.recorded_scalars and p["kind"] == "int" and p.get("ctype") != "_Bool"
                else None
            )
            if recorded:
                # QCBOR run-1: a zeroed `uType` made `EnterBoundedMapOrArray` enter nothing in a chain.
                _recorded_scalar_arg(case, call, i, p, v, recorded)
            else:
                case.note(call, i, "trusted scalar parameter per threat model: zeroed, not read from the input")
            ctx.args.append(v)
            i += 1
            continue
        if (
            api.trust_schema
            and role == "trusted"
            and p["kind"] == "ptr"
            and i not in shared
            and _is_nullable_allocator_param(_name(formals, i), p)
        ):
            case.note(call, i, "trusted nullable default allocator parameter: NULL")
            ctx.args.append("NULL")
            i += 1
            continue
        if api.trust_schema and i not in shared and _is_trusted_cstring(params, formals, rec, i, roles):
            # QCBOR run-1: a label the application chooses (`const char *szLabel`) is a literal it
            # could pass, never fuzz bytes; without it the entry point was exempted unreached.
            ctx.args.append(_trusted_string_arg(case, call, i, p, name))
            i += 1
            continue
        if _bind_handle_param(ctx, i, p, v):
            i += 1
            continue
        out_h = ctx.outs.get(i) if i not in shared and p["kind"] == "ptr" and not _is_input(formals, i) else None
        if out_h is not None:
            # A handle the call writes (`H **`): a NULL handle, its address passed. A constructor's own
            # case releases what it built; another function's output may be borrowed, and a child's
            # parent owns it, so neither is released.
            case.decls.append(f"{out_h} {case.declare(v)} = 0;")
            ctx.args.append(f"({p['type']})&{v}")
            out_release = _handle_release(api, out_h, v)
            if allow_init and name in api.out_ctor_names.get(out_h, set()) and out_release:
                ctx.after.append(out_release)
            i += 1
            continue
        if i in shared:
            i += _bind_shared_param(ctx, i, p, nxt, role)
            continue
        if p["kind"] == "int" and (i + 1) not in shared and _len_ptr_params(params, i, formals, rec):
            # A length before the byte pointer it counts (`X__unpack(allocator, len, data)`): the rest of
            # the input, as a (pointer, length) pair; else a spare buffer and a length clamped to it.
            _bind_len_ptr_prefix_param(ctx, i, p, v)
            i += 2
            continue
        if p["kind"] == "fnptr":
            proto = (api.callbacks.get(name) or {}).get(i)
            if proto is not None:
                # A NULL callback crashes a function that calls it unchecked: a crash only the harness made.
                stub = f"framac_cb_{name}_{i}"
                api.stubs.setdefault(stub, callback_stub(stub, proto))
                case.note(call, i, f"function pointer: {stub}, a stub that writes nothing and returns zero")
                ctx.args.append(stub)
            else:
                case.note(
                    call, i, "function pointer: NULL (no callback stub: no layout probe, or its prototype not spelled)"
                )
                ctx.args.append("0")
            i += 1
            continue
        if p["kind"] == "ptr" and i == 0 and ctx.realloc is not None:
            # Rule E: the old pointer of a realloc-like call is the harness's own allocation.
            ctx.realloc_old = case.declare(v)
            case.decls.append(
                f"unsigned char *{v} = (unsigned char *)malloc({REALLOC_OLD_BYTES}); "
                f"if ({v} != 0) {{ memset({v}, 0, {REALLOC_OLD_BYTES}); }}"
            )
            case.note(call, i, f"old pointer of a realloc-like call: a {REALLOC_OLD_BYTES}-byte malloc of the harness")
            ctx.args.append(f"({p['type']}){v}")
            i += 1
            continue
        if (
            p["kind"] == "ptr"
            and i == 0
            and allow_init
            and 0 not in shared
            and _free_byte_ptr_like(name, params, formals, api)
        ):
            # Rule E: a single-argument `*_free*(byte *)` helper frees a heap pointer, never a static array.
            case.decls.append(f"unsigned char *{case.declare(v)} = (unsigned char *)calloc(1, {REALLOC_OLD_BYTES}U);")
            case.note(call, i, f"argument of a freeing helper: a {REALLOC_OLD_BYTES}-byte calloc of the harness")
            ctx.args.append(f"({p['type']}){v}")
            i += 1
            continue
        if p["kind"] == "ptr":
            i += _bind_ptr_param(ctx, i, p, nxt, v, role)
            continue
        if p["kind"] == "struct":
            _bind_struct_param(ctx, i, p, v, role)
            i += 1
            continue
        # A scalar or an enum.
        case.decls.append(f"{p['ctype']} {case.declare(v)}; memset(&{v}, 0, sizeof({v}));")
        if p["ctype"] == "_Bool":
            case.bool_slot(v, call, i, "int")
        else:
            case.slot(v, SCALAR_BYTES.get(p["ctype"]), call, i, "int")
        ctx.scalars[i] = v
        ctx.args.append(v)
        i += 1
    return _emit_bound_call(ctx, extra_args, record_ret)


def single_case(
    name: str,
    model_rec: dict,
    spare: int,
    api: ApiInfo | None = None,
    *,
    entry_trust: _EntryTrust | None = None,
    schema_bindings: dict[int, tuple[str, bool]] | None = None,
    builder_schema: dict[int, dict[str, Any]] | None = None,
    probe_telemetry: bool | None = None,
) -> tuple[str | None, dict | None, str | None]:
    """(statements, layout, why not) of the case that calls one API function."""
    params, why = plan_params(str(model_rec.get("signature") or ""), model_rec.get("formals"))
    if params is None:
        return None, None, why
    case = _Case(spare, api, calls=1, probe_telemetry=probe_telemetry)
    try:
        call = _bind_call(
            case,
            0,
            name,
            params,
            list(model_rec.get("formals") or []),
            model_rec,
            entry_trust=entry_trust,
            schema_bindings=schema_bindings,
            builder_schema=builder_schema,
            record_ret=True,
        )
    except _CaseError as e:
        return None, None, str(e)
    return case.statements([call]), case.layout("single", [name]), None


def _single_cases_for_entry(
    name: str,
    model_rec: dict,
    spare: int,
    api: ApiInfo,
    entry_trust: _EntryTrust | None = None,
) -> tuple[list[tuple[str, dict[str, Any]]], str | None, bool, set[str]]:
    """
    Build one or more single cases for an entry point under `FRAMAC_API_TRUST_SCHEMA`:
    returns `(made_cases, skip_reason, is_auto_exempt, used_schema_sources)`.
    When `api.trust_schema` is False, emits at most one case identically to `single_case`.
    When `api.trust_schema` is True, expands up to `MAX_SCHEMA_INSTANCES` cases per `(entry, instance)`
    for trusted schema parameters (S3) and schema-taking builders (S2/SD1b).
    """
    if not api.trust_schema:
        stmt, lay, why = single_case(name, model_rec, spare, api)
        return ([(stmt, lay)] if stmt is not None and lay is not None else []), why, False, set()

    params_raw, why = plan_params(str(model_rec.get("signature") or ""), model_rec.get("formals"))
    if params_raw is None:
        return [], why, False, set()
    formals = list(model_rec.get("formals") or [])
    try:
        params = _respell_anon_records(api, _respell_enum_pointers(api, name, params_raw))
        params = _respell_qualified_pointers(api, name, params)
    except _CaseError as exc:
        return [], str(exc), isinstance(exc, _AutoExempt), set()

    if _is_refcount_without_producer(name, params, api):
        return [], REFCOUNT_EXEMPT_REASON, True, set()

    roles = _param_roles(params, formals, model_rec, api, entry_trust) if entry_trust is not None else None
    handles = api.handles.get(name) or {}

    direct_schema_opts: dict[int, tuple[bool, str, str | None, list[dict[str, Any]]]] = {}
    builder_schema_opts: dict[int, tuple[str, list[dict[str, Any]]]] = {}

    for i, p in enumerate(params):
        role = roles[i] if roles is not None else None
        pname = _name(formals, i) or f"param{i}"
        if p["kind"] == "ptr":
            pointee = str(p.get("pointee") or "")
            decl = p.get("decl")
            htype = handles.get(i)
            is_handle = htype is not None and _constructible(api, htype) and _releasable(api, htype)
            own_init = name in api.candidates.get(pointee, set())
            has_builder = pointee in api.inits and not own_init
            if has_builder and api.inits[pointee] in api.schema_inits:
                _, s_pointee = api.schema_inits[api.inits[pointee]]
                insts = _lookup_schema_instances(api, s_pointee)
                if not insts:
                    return [], TRUSTED_PARAM_NO_INSTANCE_FMT.format(name=pname), True, set()
                builder_schema_opts[i] = (s_pointee, insts)
                continue
            if (
                role == "trusted"
                and not is_handle
                and not has_builder
                and _table_type(api, p) is None
                and not _is_nullable_allocator_param(pname, p)
                and not _is_trusted_cstring(params, formals, model_rec, i, roles)
            ):
                insts = _lookup_schema_instances(api, pointee, decl)
                if not insts:
                    return [], TRUSTED_PARAM_NO_INSTANCE_FMT.format(name=pname), True, set()
                direct_schema_opts[i] = (True, pointee, decl, insts)
        elif p["kind"] == "struct":
            ctype = str(p.get("ctype") or "")
            own_init = name in api.candidates.get(ctype, set())
            has_builder = ctype in api.inits and not own_init
            if has_builder and api.inits[ctype] in api.schema_inits:
                _, s_pointee = api.schema_inits[api.inits[ctype]]
                insts = _lookup_schema_instances(api, s_pointee)
                if not insts:
                    return [], TRUSTED_PARAM_NO_INSTANCE_FMT.format(name=pname), True, set()
                builder_schema_opts[i] = (s_pointee, insts)
                continue
            if role == "trusted" and not has_builder:
                # Caller-storage buffer structs have role == "caller_storage" (backed by fixed harness array).
                insts = _lookup_schema_instances(api, ctype, None)
                if not insts:
                    return [], TRUSTED_PARAM_NO_INSTANCE_FMT.format(name=pname), True, set()
                direct_schema_opts[i] = (False, ctype, None, insts)

    if not direct_schema_opts and not builder_schema_opts:
        case = _Case(spare, api, calls=1)
        try:
            call_stmt = _bind_call(
                case, 0, name, params_raw, formals, model_rec, entry_trust=entry_trust, record_ret=True
            )
        except _AutoExempt as exc:
            return [], str(exc), True, set()
        except _CaseError as exc:
            return [], str(exc), False, set()
        return [(case.statements([call_stmt]), case.layout("single", [name]))], None, False, set()

    # Expand up to MAX_SCHEMA_INSTANCES along the primary schema parameter (direct trusted schema first).
    primary_direct = min(direct_schema_opts) if direct_schema_opts else None
    primary_builder = min(builder_schema_opts) if primary_direct is None and builder_schema_opts else None
    combos: list[
        tuple[dict[int, tuple[str, bool]], dict[int, dict[str, Any]], list[tuple[dict[str, Any], str, str | None]]]
    ] = []

    if primary_direct is not None:
        by_ref, p_pointee, p_decl, p_insts = direct_schema_opts[primary_direct]
        for inst in p_insts[:MAX_SCHEMA_INSTANCES]:
            sb: dict[int, tuple[str, bool]] = {primary_direct: (str(inst["name"]), by_ref)}
            used_meta: list[tuple[dict[str, Any], str, str | None]] = [(inst, p_pointee, p_decl)]
            for j, (j_ref, j_pointee, j_decl, j_insts) in direct_schema_opts.items():
                if j == primary_direct:
                    continue
                sb[j] = (str(j_insts[0]["name"]), j_ref)
                used_meta.append((j_insts[0], j_pointee, j_decl))
            bs = {j: j_insts[0] for j, (_, j_insts) in builder_schema_opts.items()}
            for _j, (j_sp, j_insts) in builder_schema_opts.items():
                used_meta.append((j_insts[0], j_sp, None))
            combos.append((sb, bs, used_meta))
    elif primary_builder is not None:
        p_sp, p_insts = builder_schema_opts[primary_builder]
        for inst in p_insts[:MAX_SCHEMA_INSTANCES]:
            bs = {primary_builder: inst}
            used_meta = [(inst, p_sp, None)]
            for j, (j_sp, j_insts) in builder_schema_opts.items():
                if j == primary_builder:
                    continue
                bs[j] = j_insts[0]
                used_meta.append((j_insts[0], j_sp, None))
            combos.append(({}, bs, used_meta))

    made: list[tuple[str, dict[str, Any]]] = []
    schema_sources: set[str] = set()
    last_err: str | None = None
    last_exempt = False
    for sb, bs, used_meta in combos:
        case = _Case(spare, api, calls=1)
        try:
            call_stmt = _bind_call(
                case,
                0,
                name,
                params_raw,
                formals,
                model_rec,
                entry_trust=entry_trust,
                schema_bindings=sb,
                builder_schema=bs,
                record_ret=True,
            )
        except _AutoExempt as exc:
            last_err, last_exempt = str(exc), True
            continue
        except _CaseError as exc:
            last_err, last_exempt = str(exc), False
            continue
        for inst, pointee, decl in used_meta:
            _record_schema_extern(api, inst, pointee, decl)
            gfile = str(inst.get("file") or "")
            if gfile.endswith(".c"):
                schema_sources.add(gfile)
        made.append((case.statements([call_stmt]), case.layout("single", [name])))
    if not made:
        return [], last_err, last_exempt, set()
    return made, None, False, schema_sources


def variadic_case(
    name: str, model_rec: dict, site: dict, spare: int, api: ApiInfo | None = None
) -> tuple[str | None, dict | None, str | None]:
    """
    (statements, layout, why not) of the case that calls a variadic function as one call site of the
    target's own programs does (`site`: a case of scripts/variadic_calls.py). What the call site
    fixes stays fixed, so the case is a call the target itself makes, with another input:

      - the format (the last fixed parameter, `const char *`) is the call site's string literal. It
        is never read from the fuzz input: a fuzzed format would ask for objects the case does not
        pass, and every report would be the harness's own fault;
      - each argument after it is an object the case declares with exactly the call site's type
        (`char c0v0[80]`, `struct minmea_float c0v1`), zeroed, on the stack, passed as there (the
        array itself, or the object's address): a write past it is caught at its real size. No
        input byte goes into these objects, and none becomes a pointer;
      - the other fixed parameters follow the rules of every case, except that a `const` byte
        pointer among them keeps no size from the call sites (`param_sizes` there is the length of
        the literals the callers pass, not a contract): the first takes the rest of the input as a
        NUL-terminated string.

    The layout has kind `variadic` and records `format` (the literal's bytes as latin-1 text),
    `format_param` and `varargs` ({type, pass}), for the seed writer and for a reviewer.
    """
    sig = str(model_rec.get("signature") or "")
    parts = split_signature(sig)
    if parts is None or not is_variadic(sig, model_rec.get("formals")):
        return None, None, "not a variadic function"
    # A definition Frama-C translated lists the rest as one more parameter (`__va_params`).
    types = list(parts[1]) if parts[2] else list(parts[1])[:-1]
    params, why = _spell_params(types)
    if params is None:
        return None, None, why
    formals = [f for f in model_rec.get("formals") or [] if isinstance(f, dict)][: len(params)]
    fmt_at = len(params) - 1
    if fmt_at < 0 or site.get("format_param") != fmt_at:
        return None, None, "the call site's format is not the last fixed parameter of the model's signature"
    fmt_param = params[fmt_at]
    if fmt_param["kind"] != "ptr" or fmt_param.get("pointee") != "char" or not _is_input(formals, fmt_at):
        return None, None, "the last fixed parameter is not `const char *`: no format to fix"
    fmt = site.get("format")
    try:
        fmt_bytes = fmt.encode("latin-1") if isinstance(fmt, str) else None
    except UnicodeEncodeError:
        fmt_bytes = None
    if fmt_bytes is None:
        return None, None, "the call site has no format literal"
    case = _Case(spare, api, calls=1)
    extra: list[str] = []
    varargs: list[dict[str, str]] = []
    try:
        for j, va in enumerate(site.get("varargs") or []):
            ctype, how = (str(va.get("type") or ""), va.get("pass")) if isinstance(va, dict) else ("", None)
            v = case.declare(f"c0v{j}")
            decl = _object_decl(ctype, v)
            if decl is None or how not in ("addr", "array") or (how == "array" and not decl[1]):
                return None, None, f"variable argument {j}: an object of type {ctype!r} cannot be declared"
            case.decls.append(f"{decl[0]}; memset({v if decl[1] else '&' + v}, 0, sizeof({v}));")
            extra.append(v if how == "array" else f"&{v}")
            varargs.append({"type": " ".join(ctype.split()), "pass": str(how)})
            if (case.api.structs.get(ctype.split("[")[0].strip()) or {}).get("pointers"):
                case.note(0, fmt_at + 1 + j, f"{ctype}: holds pointers: the object is zeroed")
        sizes = {
            k: s
            for k, s in (model_rec.get("param_sizes") or {}).items()
            if not (k.isdigit() and int(k) < len(params) and _charlike(params[int(k)]) and _is_input(formals, int(k)))
        }
        rec = {**model_rec, "param_sizes": sizes}
        literal = c_string_literal(fmt_bytes)
        call = _bind_call(case, 0, name, params, formals, rec, {fmt_at: literal}, extra_args=extra, record_ret=True)
    except _CaseError as e:
        return None, None, str(e)
    layout = case.layout(VARIADIC_KIND, [name])
    layout.update(format=fmt, format_param=fmt_at, varargs=varargs)
    return case.statements([call]), layout, None


def variadic_cases(
    key: str, name: str, model_rec: dict, sites: Sequence[dict], spare: int, api: ApiInfo | None = None
) -> tuple[list[tuple[str, dict]], list[dict]]:
    """
    The cases of one variadic entry point, one per distinct (format, objects) of its harvested call
    sites, at most MAX_VARIADIC_CASES: ((statements, layout) list, the call sites left out with
    `why`). Call sites that pass an array come first: a buffer whose size the callee cannot see is
    where an unchecked copy shows, so the cap never drops them for a scalar-only format.
    """
    made: list[tuple[str, dict]] = []
    dropped: list[dict] = []
    seen: set[str] = set()

    def arrays_first(item: tuple[int, dict]) -> tuple[bool, int]:
        vas = item[1].get("varargs") or []
        return (not any(isinstance(v, dict) and v.get("pass") == "array" for v in vas), item[0])

    for _, site in sorted(enumerate(s for s in sites if isinstance(s, dict)), key=arrays_first):
        ident = json.dumps([site.get("format"), site.get("varargs")], sort_keys=True, default=str)
        if ident in seen:
            continue
        seen.add(ident)
        left_out = {"entry": key, "format": str(site.get("format")), "varargs": site.get("varargs") or []}
        if len(made) >= MAX_VARIADIC_CASES:
            dropped.append({**left_out, "why": f"more than {MAX_VARIADIC_CASES} variadic cases of {name}"})
            continue
        stmt, layout, why = variadic_case(name, model_rec, site, spare, api)
        if stmt is None or layout is None:
            dropped.append({**left_out, "why": str(why)})
            continue
        made.append((stmt, {**layout, "entry": key}))
    return made, dropped
