"""
API discovery, threat-model/schema resolution, struct/handle/ownership and domain analysis for api_harness.
"""

import re
from collections.abc import Collection, Sequence
from pathlib import Path
from typing import Any

from api_harness_probe import (
    _number,
    _reaching,
    callback_stub,
)
from api_harness_types import (
    _ANON_ENUM_RE,
    _ANON_RECORD_RE,
    _ANON_TAG_RE,
    _ARRAY_COUNT_RE,
    _ARRAY_LEN_RE,
    _BORROWED_OUT_WORDS,
    _BY_VAL_BUILDER_NAME_RE,
    _BYTE_POINTEES,
    _CLOSE_DTOR_RE,
    _CSTR_WORDS,
    _CURSOR_OUT_WORDS,
    _DTOR_NAME_RE,
    _ERROR_WORD_RE,
    _FREEING_DTOR_RE,
    _IDENT_RE,
    _IN_BUF_WORDS,
    _INDEX_WORDS,
    _INIT_NAME_RE,
    _NULLABLE_ALLOCATOR_NAMES,
    _OUT_BUF_WORDS,
    _OUT_CTOR_NAME_RE,
    _OWNED_BYTE_RET_TYPES,
    _OWNED_OUT_WORDS,
    _OWNED_PRODUCER_WORDS,
    _OWNED_RESULT_WORDS,
    _PRODUCER_NAME_RE,
    _REALLOC_NAME_RE,
    _REALLOC_USED_WORDS,
    _REFCOUNT_NAME_RE,
    _SCALAR_SPELLING_RE,
    _SCHEMA_INIT_NAME_RE,
    _STDIO_FILE_RE,
    _TABLE_ALLOC_WORDS,
    _TABLE_CALLOC_WORDS,
    _TABLE_FREE_WORDS,
    _TABLE_REALLOC_WORDS,
    _TRIPLE_COUNT_WORDS,
    _TRIPLE_SIZE_WORDS,
    ALLOCATORS,
    CALLBACK_STUB_MARKER,
    MAX_RECORDED_SCALARS,
    MAX_SCHEMA_INSTANCES,
    REALLOC_OLD_BYTES,
    SCALAR_BYTES,
    TRACES_JSONL,
    TRUSTED_STRING_DEFAULT,
    TRUSTED_STRING_MAX_BYTES,
    ApiInfo,
    OutParamConstructors,
    _bsd_queue_head_fields,
    _byte_buffer,
    _Case,
    _CaseError,
    _charlike,
    _ClusterInitBudget,
    _dtor_rank,
    _EntryTrust,
    _is_buf_len_ptr_pair,
    _is_input,
    _is_pair,
    _is_path_name,
    _lone_output,
    _name,
    _range_partner,
    _spelled,
    _Unbuildable,
    _words,
    c_string_literal,
    param_size,
)
from seed_harvest import (
    _LEN_NAME_RE,
    _norm_type,
    _strip_attributes,
    classify_type,
    is_length,
    is_length_ptr,
    is_variadic,
    split_signature,
)


def recorded_input_buffers(traces: list[list[dict]] | None) -> dict[str, set[int]]:
    """
    Per function name, the parameter indices where recorded seed traces captured a non-empty,
    non-zero length-sized byte buffer (`b` record) on entry. Pointee-only `p` records are ignored
    because they are non-zero for scalar out-parameters too.
    """
    out: dict[str, set[int]] = {}
    for trace in traces or []:
        for call in trace:
            fn = call.get("fn")
            if not isinstance(fn, str):
                continue
            for k_s, vals in (call.get("args") or {}).items():
                if not str(k_s).isdigit() or not isinstance(vals, list):
                    continue
                for entry in vals:
                    if not isinstance(entry, list) or len(entry) < 3 or entry[0] != "b":
                        continue
                    hx = entry[2]
                    if not isinstance(hx, str) or not hx:
                        continue
                    try:
                        raw = bytes.fromhex(hx)
                    except ValueError:
                        continue
                    if raw and any(raw):
                        out.setdefault(fn, set()).add(int(k_s))
                        break
    return out


def _is_nonconst_input_buf(
    name: str,
    params: list[dict],
    i: int,
    formals: list[dict],
    api: ApiInfo,
    *,
    role: str | None = None,
    entry_trust: _EntryTrust | None = None,
    is_len_ptr: bool = False,
) -> bool:
    """
    Whether a non-`const` byte buffer at `i` (paired with a length or length-pointer at `i + 1`)
    carries input data (read-only missing `const`, or read-and-modified in place).

    Never promotes parameters marked `output`, `caller_storage`, or `trusted` by a threat model.
    Requires positive evidence from at least one of:
      1. Threat model explicitly naming parameter `i` in `attacker_params`;
      2. Recorded seed traces passing a non-empty, non-zero `b` byte buffer at entry;
      3. Parameter or paired-length formal name containing an input word (`_IN_BUF_WORDS`),
         while neither formal name contains an output word (`_OUT_BUF_WORDS`).
    For `(byte *, int)` pairs, when the length formal is named, it must match `_LEN_NAME_RE`
    (so `(char *hostname, uint16_t port)` or `(uint8_t *p, uint16_t byte_idx)` is never promoted).
    """
    if role in ("output", "caller_storage", "trusted"):
        return False
    if i + 1 >= len(params) or params[i]["kind"] != "ptr" or not _charlike(params[i]):
        return False
    if _is_input(formals, i):
        return False
    pname = _name(formals, i)
    lname = _name(formals, i + 1)
    if not is_len_ptr and lname is not None and not _LEN_NAME_RE.search(lname):
        return False
    if entry_trust is not None and entry_trust.attacker_params is not None and pname in entry_trust.attacker_params:
        return True
    pwords = set(_words(pname or ""))
    lwords = set(_words(lname or ""))
    if (pwords | lwords) & _OUT_BUF_WORDS:
        return False
    if i in (api.recorded_input_buffers.get(name) or ()):
        return True
    return bool((pwords | lwords) & _IN_BUF_WORDS)


def _array_element(p: dict) -> bool:
    return p["kind"] == "ptr" and not _charlike(p) and not p.get("anon_enum")


def _array_count(params: list[dict], i: int, formals: list[dict]) -> int | None:
    """
    The index of the count of the arrays starting at parameter `i`, or None. An array is a pointer to
    non-byte elements; one or more of them in a row followed by their count make a group
    (`const char *strings[], size_t count`; `const char *keys[], bool found[], size_t count`). The
    count is an integer `is_length` accepts whose formal name says count (`_ARRAY_COUNT_RE`), or
    length or size when no array of the group points to a struct. Only the last array of a group
    may point to a struct, and only with a count-named count: `(struct ctx *c, size_t size)` is far
    more often a context and some size than an array of contexts. Without the count's name nothing
    says it counts elements: a pointer and a value (`int *dst, unsigned value`) are no group (the
    pointer is a small array, `_scalar_array`, and the value stays as read).
    """
    j = i
    while j < len(params) and _array_element(params[j]):
        j += 1
    if j == i or j >= len(params):
        return None
    name = _name(formals, j)
    if name is None or not is_length(params[j], name):
        return None
    records = [_is_record(str(params[k].get("pointee") or "")) for k in range(i, j)]
    if any(records[:-1]):
        return None
    if _ARRAY_COUNT_RE.search(name):
        return j
    return None if records[-1] or not _ARRAY_LEN_RE.search(name) else j


def _variable_length(
    params: list[dict],
    formals: list[dict],
    rec: dict,
    shared: dict[int, str],
    *,
    name: str = "",
    api: ApiInfo | None = None,
    roles: list[str] | None = None,
    entry_trust: _EntryTrust | None = None,
) -> bool:
    """
    Whether the call reads an input pair of no known size, so its length comes from the fuzz input. A
    lone output pointer of such a call (crypto_box's `c`, sized by `mlen`) may receive that many bytes,
    whatever size its call sites showed: it gets a spare buffer.
    """
    for i in range(len(params)):
        if i in shared or param_size(rec, i) is not None:
            continue
        role = roles[i] if roles is not None else None
        if _is_pair(params, i, formals):
            if _is_input(formals, i) or (
                api is not None
                and _is_nonconst_input_buf(name, params, i, formals, api, role=role, entry_trust=entry_trust)
            ):
                return True
        elif _is_buf_len_ptr_pair(params, i, formals):
            if _is_input(formals, i) or (
                api is not None
                and _is_nonconst_input_buf(
                    name, params, i, formals, api, role=role, entry_trust=entry_trust, is_len_ptr=True
                )
            ):
                return True
    return False


def _is_record(t: str) -> bool:
    return t.startswith(("struct ", "union "))


def _layout_why(api: ApiInfo, ctype: str) -> str:
    if not api.probed:
        return f"{ctype}: no struct layout (the layout probe did not run)"
    return f"{ctype}: layout not known (not defined in the headers, a bit-field, packed, or an anonymous member)"


def _raw_ok(lay: dict | None) -> bool:
    """Whether a struct, union or member may be copied from input bytes: no pointer and no `_Bool` in it."""
    return lay is not None and not lay.get("pointers") and not lay.get("bools")


def _len_field(f: dict) -> bool:
    return f.get("kind") == "int" and is_length({"kind": "int", "ctype": f.get("ctype")}, f.get("name"))


def _len_before_ptr(fields: list[dict], i: int) -> bool:
    """
    Whether field `i` is a length the field's name says (`len`, `size`, `count`, ...: an unsigned
    field before a pointer is not always its length) followed by a pointer no length follows: a
    (pointer, length) pair keeps its own (`{size_t n; char *buf; size_t buf_len;}` pairs `buf` with
    `buf_len`).
    """
    if i + 1 >= len(fields) or not _len_field(fields[i]) or fields[i + 1]["kind"] != "ptr":
        return False
    if not _LEN_NAME_RE.search(str(fields[i].get("name") or "")):
        return False
    return not (i + 2 < len(fields) and _len_field(fields[i + 2]))


def _len_ptr_pair(fields: list[dict], i: int) -> bool:
    """
    Whether fields `i`, `i + 1` are a (length, pointer) pair: nginx's `ngx_str_t { size_t len; u_char
    *data; }` (`_len_before_ptr`), the pointer a byte pointer, so a length clamped to its storage in
    bytes keeps every access inside it. A length before a pointer to wider elements (GMP's
    `__mpz_struct { int _mp_alloc; int _mp_size; mp_limb_t *_mp_d; }`) counts elements of a size the
    layout does not give: `_fill_fields` leaves it 0 rather than read it from the input.
    """
    return _len_before_ptr(fields, i) and bool(fields[i + 1].get("bytes"))


def _is_nullable_allocator_param(param_name: str | None, p: dict[str, Any]) -> bool:
    """
    Under `FRAMAC_API_TRUST_SCHEMA`, whether a `"trusted"` pointer parameter is a nullable default
    allocator (`ProtobufCAllocator *allocator`, `alloc`, `mem_alloc`) that may safely bind to `NULL`.
    Never matches schema/descriptor/iterator/field pointers (`pb_msgdesc_t`,
    `ProtobufCMessageDescriptor`, `pb_field_iter_t`, `pb_field_t`, etc.).
    """
    if p.get("kind") != "ptr":
        return False
    pname_low = (param_name or "").strip().lower()
    if pname_low in _NULLABLE_ALLOCATOR_NAMES or "allocator" in _words(param_name):
        return True
    for spelling in (p.get("pointee"), p.get("decl"), p.get("type")):
        if isinstance(spelling, str) and "allocator" in spelling.lower():
            return True
    return False


def _is_writable_byte_ptr_field(f: dict[str, Any]) -> bool:
    """Whether a struct field is a non-const byte/void pointer (`void *`, `unsigned char *`, `uint8_t *`, `char *`)."""
    if f.get("kind") != "ptr" or f.get("const"):
        return False
    if f.get("bytes") is True:
        return True
    if f.get("bytes") is False:
        return False
    pointee = str(f.get("pointee") or "").strip()
    if pointee:
        norm = _norm_type(pointee)
        return norm in _BYTE_POINTEES or norm == "uint8_t"
    return False


def _is_caller_storage_len_field(f: dict[str, Any]) -> bool:
    """Whether a struct field is a size/length integer field of a caller-storage buffer struct."""
    if not _len_field(f):
        return False
    fname = str(f.get("name") or "")
    return bool(_LEN_NAME_RE.search(fname) or (set(_words(fname)) & _TRIPLE_SIZE_WORDS))


def _writable_buffer_struct_fields(lay: dict[str, Any] | None) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """
    S2 caller-storage shape (a): a struct whose fields are exactly one writable byte/void pointer
    (`void *`, `unsigned char *`, `uint8_t *`, `char *`, non-`const` pointee) and one size/length
    integer field, in either `{ptr, len}` or `{len, ptr}` field order, with no function-pointer or
    other pointer fields (e.g. QCBOR's `UsefulBuf { void *ptr; size_t len; }`).
    Returns `(ptr_field, len_field)` or None.
    """
    if not isinstance(lay, dict) or lay.get("what") != "struct":
        return None
    fields = list(lay.get("fields") or [])
    if len(fields) != 2 or not all(isinstance(f, dict) for f in fields):
        return None
    f0, f1 = fields[0], fields[1]
    if _is_writable_byte_ptr_field(f0) and _is_caller_storage_len_field(f1):
        return f0, f1
    if _is_caller_storage_len_field(f0) and _is_writable_byte_ptr_field(f1):
        return f1, f0
    return None


def _is_caller_storage_pair(
    params: list[dict[str, Any]],
    i: int,
    formals: list[dict[str, Any]],
    rec: dict[str, Any],
    api: ApiInfo,
) -> bool:
    """
    S2 caller-storage shape (b): a trusted writable `(void */byte *, size_t)` scratch pair whose
    pointer is non-`const` (`formals[i]["kind"] == "pointer"`), not an opaque handle, followed by
    a length integer whose name says length/size/capacity (or an unnamed `size_t`/`unsigned long`).
    """
    if i + 1 >= len(params) or not _is_pair(params, i, formals):
        return False
    if _is_input(formals, i):
        return False
    fn_name = str(rec.get("name") or "")
    if i in (api.handles.get(fn_name) or {}):
        return False
    lname = _name(formals, i + 1)
    if lname:
        return bool(_LEN_NAME_RE.search(lname) or (set(_words(lname)) & _TRIPLE_SIZE_WORDS))
    return str(params[i + 1].get("ctype") or "") in ("unsigned long", "unsigned long long")


def _is_trusted_cstring(params: list[dict], formals: list[dict], rec: dict, i: int, roles: list[str] | None) -> bool:
    """
    Under `FRAMAC_API_TRUST_SCHEMA`, whether trusted parameter `i` is a NUL-terminated string the
    application chooses (QCBOR's `const char *szLabel`), bound to a literal (`_trusted_string_arg`)
    instead of exempting the entry point. Only a `char`/`signed char` pointee the model positively
    marks read-only (`const_pointer`), with no size its call sites give: a byte buffer (`void`,
    `unsigned char`), a fixed-size object or a pointer the callee may write keeps the
    `TRUSTED_PARAM_NO_INSTANCE_FMT` exemption. An unsigned scalar beside it that the threat model
    leaves trusted (`trusted_scalar`: QCBOR's `szLabel, uint32_t uConvertTypes`) is no length of
    the string, only zeroed; one it gives the attacker would be a length beside a literal: exempt.
    """
    if roles is None or i >= len(params) or i >= len(formals) or i >= len(roles) or roles[i] != "trusted":
        return False
    p = params[i]
    if p.get("kind") != "ptr" or str(p.get("pointee") or "") not in ("char", "signed char"):
        return False
    if not isinstance(formals[i], dict) or formals[i].get("kind") != "const_pointer":
        return False
    if param_size(rec, i) is not None:
        return False
    if _is_pair(params, i, formals) and (i + 1 >= len(roles) or roles[i + 1] != "trusted_scalar"):
        return False
    return not (i > 0 and _len_ptr_params(params, i - 1, formals, rec) and roles[i - 1] != "trusted_scalar")


def recorded_strings(traces: list[list[dict]] | None) -> dict[str, dict[int, str]]:
    """
    Per function and argument index, the NUL-terminated string (`s` records of seed_harvest.py
    traces) the target's tests pass most often there; ties go to the shorter, then the smaller text.
    Only printable ASCII of 1 to `TRUSTED_STRING_MAX_BYTES` bytes counts, so the literal is stable.
    """
    counts: dict[tuple[str, int], dict[str, int]] = {}
    for trace in traces or []:
        for call in trace:
            fn = call.get("fn")
            args = call.get("args")
            if not isinstance(fn, str) or not isinstance(args, dict):
                continue
            for idx, vals in args.items():
                if not str(idx).isdigit() or not isinstance(vals, list):
                    continue
                for val in vals:
                    if not (isinstance(val, list) and len(val) == 3 and val[0] == "s" and isinstance(val[2], str)):
                        continue
                    try:
                        data = bytes.fromhex(val[2])
                    except ValueError:
                        continue
                    if not 0 < len(data) <= TRUSTED_STRING_MAX_BYTES or not all(0x20 <= b < 0x7F for b in data):
                        continue
                    seen = counts.setdefault((fn, int(idx)), {})
                    text = data.decode("ascii")
                    seen[text] = seen.get(text, 0) + 1
    out: dict[str, dict[int, str]] = {}
    for (fn, idx), seen in sorted(counts.items()):
        out.setdefault(fn, {})[idx] = min(seen, key=lambda t: (-seen[t], len(t), t))
    return out


def recorded_scalars(traces: list[list[dict]] | None) -> dict[str, dict[int, list[tuple[int, int]]]]:
    """
    Per function and argument index, the integers (`i` records of seed_harvest.py traces, little
    endian, at most 8 bytes) the target's tests pass there, as (byte width, unsigned value): at most
    `MAX_RECORDED_SCALARS` distinct ones, the most frequent first, ties by value.
    `_recorded_scalar_arg` reads them with the parameter's signedness.
    """
    counts: dict[tuple[str, int], dict[tuple[int, int], int]] = {}
    for trace in traces or []:
        for call in trace:
            fn = call.get("fn")
            args = call.get("args")
            if not isinstance(fn, str) or not isinstance(args, dict):
                continue
            for idx, vals in args.items():
                if not str(idx).isdigit() or not isinstance(vals, list):
                    continue
                for val in vals:
                    if not (isinstance(val, list) and len(val) == 3 and val[0] == "i" and val[1] == 0):
                        continue
                    try:
                        data = bytes.fromhex(str(val[2]))
                    except ValueError:
                        continue
                    if not 0 < len(data) <= 8:
                        continue
                    seen = counts.setdefault((fn, int(idx)), {})
                    key = (len(data), int.from_bytes(data, "little"))
                    seen[key] = seen.get(key, 0) + 1
    out: dict[str, dict[int, list[tuple[int, int]]]] = {}
    for (fn, idx), seen in sorted(counts.items()):
        out.setdefault(fn, {})[idx] = sorted(seen, key=lambda k: (-seen[k], k[1], k[0]))[:MAX_RECORDED_SCALARS]
    return out


def _recorded_scalar_arg(case: _Case, call: int, i: int, p: dict, v: str, recorded: list[tuple[int, int]]) -> None:
    """
    A trusted scalar of a sequence case (`_Case.recorded_scalars`) the traces recorded: read from the
    input, then kept to the values the target's tests passed there (the application's own choices,
    as `_trusted_string_arg`'s literal), never zero unless they passed zero.
    """
    ctype = str(p["ctype"])
    signed = not (ctype.startswith(("unsigned", "enum", "_Bool")) or ctype in ("char", "size_t", "uint8_t"))
    values: list[int] = []
    for width, value in recorded:
        if signed and value >= 1 << (8 * width - 1):
            value -= 1 << (8 * width)
        if value not in values:
            values.append(value)
    lits = [f"{x}LL" if x < 0 else f"{x}ULL" for x in values]
    case.slot(v, SCALAR_BYTES.get(ctype), call, i, "int")
    member = " || ".join(f"(long long){v} == (long long){lit}" for lit in lits)
    case.decls.append(
        f"if (!({member})) {{ static const long long fc_r[{len(lits)}] = {{ {', '.join(f'(long long){lit}' for lit in lits)} }}; "
        f"{v} = ({ctype})fc_r[(unsigned long long){v} % {len(lits)}U]; }}"
    )
    case.note(
        call,
        i,
        f"trusted scalar parameter per threat model: one of the {len(lits)} values the target's tests pass "
        "there (recorded seed traces), picked by the input",
    )


def _trusted_string_arg(case: _Case, call: int, i: int, p: dict, name: str) -> str:
    """The argument of a trusted string parameter (`_is_trusted_cstring`): a string literal, no slot."""
    recorded = (case.api.trusted_strings.get(name) or {}).get(i)
    text = recorded if recorded is not None else TRUSTED_STRING_DEFAULT
    literal = c_string_literal(text.encode("ascii"))
    why = (
        "the value the target's tests pass most often (recorded seed traces)"
        if recorded is not None
        else "a fixed literal (no value recorded from the target's tests)"
    )
    case.note(
        call,
        i,
        f"trusted string parameter per threat model: the literal {literal}, {why}, a value the application "
        "could pass; not read from the input",
    )
    return f"({p['type']}){literal}"


def _strip_builder_pair_sizes(params: list[dict], formals: list[dict], rec: dict) -> dict:
    """
    Drop call-site `param_sizes` entries on an S2 builder's read-only `(buf, len)` / `(len, buf)`
    pairs so internal small-buffer call sites (e.g. nanopb's 10-byte `pb_istream_from_buffer`
    call site) do not pin the builder to a fixed stack buffer instead of feeding whole-input `rest`.
    """
    raw_sizes = rec.get("param_sizes")
    if not isinstance(raw_sizes, dict) or not raw_sizes:
        return rec
    drop: set[str] = set()
    n = len(params)
    for idx in range(n):
        if _is_pair(params, idx, formals) and _is_input(formals, idx):
            drop.add(str(idx))
        elif (
            idx + 1 < n
            and params[idx]["kind"] == "int"
            and (fname := _name(formals, idx))
            and _LEN_NAME_RE.search(fname)
            and is_length(params[idx], fname)
            and params[idx + 1]["kind"] == "ptr"
            and _charlike(params[idx + 1])
            and idx + 1 < len(formals)
            and isinstance(formals[idx + 1], dict)
            and formals[idx + 1].get("kind") == "const_pointer"
            and not _is_pair(params, idx + 1, formals)
        ):
            drop.add(str(idx + 1))
    if not drop:
        return rec
    return {**rec, "param_sizes": {k: v for k, v in raw_sizes.items() if k not in drop}}


def _struct_claims_rest(api: ApiInfo, lay: dict | None, seen: frozenset[str] = frozenset()) -> bool:
    """Whether `_fill_fields` would claim `case.rest` for a struct value or const struct pointer."""
    if not isinstance(lay, dict) or lay.get("what") != "struct" or _raw_ok(lay):
        return False
    if api.trust_schema and _bsd_queue_head_fields(lay) is not None:
        return False
    fields = list(lay.get("fields") or [])
    i = 0
    while i < len(fields):
        f = fields[i]
        nxt = fields[i + 1] if i + 1 < len(fields) else None
        pair: tuple[dict, dict] | None = None
        if f["kind"] == "ptr" and nxt is not None and _len_field(nxt):
            pair = (f, nxt)
        elif nxt is not None and _len_ptr_pair(fields, i):
            pair = (nxt, f)
        if pair is not None:
            if pair[0].get("const"):
                return True
            i += 2
            continue
        if f["kind"] == "record" and f.get("what") == "struct":
            sub_ctype = str(f.get("ctype") or "")
            if sub_ctype in api.structs and sub_ctype not in seen:
                if _struct_claims_rest(api, api.structs[sub_ctype], seen | {sub_ctype}):
                    return True
        i += 1
    return False


def _target_claims_rest(
    name: str,
    params: list[dict],
    formals: list[dict],
    rec: dict,
    api: ApiInfo,
    shared: dict[int, str],
    roles: list[str] | None,
    schema_bindings: dict[int, tuple[str, bool]],
    entry_trust: _EntryTrust | None = None,
) -> bool:
    """
    Whether any parameter of target function `name` itself (excluding S2 builder-initialized params
    and trusted params) would claim `case.rest`. When False, an S2 stream/buffer builder IS the
    whole-input consumer and feeds its read-only `(buf, len)` pair directly from `rest`.
    """
    varlen = _variable_length(params, formals, rec, shared, name=name, api=api, roles=roles, entry_trust=entry_trust)
    handles = api.handles.get(name) or {}
    outs = api.outs.get(name) or {}
    i = 0
    n = len(params)
    while i < n:
        p = params[i]
        nxt = params[i + 1] if i + 1 < n else None
        role = roles[i] if roles is not None else None
        if i in schema_bindings or role in ("trusted_scalar", "caller_storage_len"):
            i += 1
            continue
        if (
            api.trust_schema
            and role == "trusted"
            and p["kind"] == "ptr"
            and i not in shared
            and _is_nullable_allocator_param(_name(formals, i), p)
        ):
            i += 1
            continue
        htype = handles.get(i) if i not in shared and p["kind"] == "ptr" else None
        if htype is not None and _constructible(api, htype) and _releasable(api, htype):
            if sum(1 for t in handles.values() if t == htype) == 1:
                i += 1
                continue
        if i not in shared and p["kind"] == "ptr" and not _is_input(formals, i) and outs.get(i) is not None:
            i += 1
            continue
        if i in shared:
            if nxt is not None and (i + 1) not in shared and _is_pair(params, i, formals):
                i += 2
            else:
                i += 1
            continue
        if p["kind"] == "int" and (i + 1) not in shared and _len_ptr_params(params, i, formals, rec):
            return True
        if p["kind"] == "fnptr":
            i += 1
            continue
        if p["kind"] == "ptr":
            pointee = str(p.get("pointee") or "void")
            is_input = False if role in ("output", "caller_storage") else _is_input(formals, i)
            size = None if varlen and _lone_output(params, formals, i) else param_size(rec, i)
            own_init = (i == 0 and name in api.candidates.get(pointee, set())) or (
                api.trust_schema and name in api.candidates.get(pointee, set())
            )
            if pointee in api.inits and not own_init:
                i += 1
                continue
            if _table_type(api, p) is not None or role == "trusted":
                i += 1
                continue
            if role == "caller_storage":
                if _is_pair(params, i, formals) and nxt is not None and (i + 1) not in shared:
                    i += 2
                else:
                    i += 1
                continue
            j = _array_count(params, i, formals)
            if j is not None and not any(
                k in shared or k in handles or k in outs or str(params[k].get("pointee") or "") in api.inits
                for k in range(i, j + 1)
            ):
                i = j + 1
                continue
            if (
                _is_pair(params, i, formals)
                and nxt is not None
                and (i + 1) not in shared
                and (roles is None or roles[i + 1] != "trusted_scalar")
            ):
                nonconst_in = not is_input and _is_nonconst_input_buf(
                    name, params, i, formals, api, role=role, entry_trust=entry_trust
                )
                if (is_input or nonconst_in) and size is None:
                    return True
                i += 2
                continue
            if (
                _is_buf_len_ptr_pair(params, i, formals)
                and nxt is not None
                and (i + 1) not in shared
                and (roles is None or roles[i + 1] != "trusted_scalar")
            ):
                nonconst_in = not is_input and _is_nonconst_input_buf(
                    name, params, i, formals, api, role=role, entry_trust=entry_trust, is_len_ptr=True
                )
                if (is_input or nonconst_in) and size is None:
                    return True
                if is_input or nonconst_in:
                    i += 2
                    continue
            if _charlike(p):
                if size is None and is_input and pointee in ("char", "signed char"):
                    return True
                i += 1
                continue
            if is_input and _is_record(pointee) and _struct_claims_rest(api, api.structs.get(pointee)):
                return True
            i += 1
            continue
        if p["kind"] == "struct":
            ctype = str(p.get("ctype") or "")
            if api.trust_schema and ctype in api.inits and name not in api.candidates.get(ctype, set()):
                i += 1
                continue
            if role in ("trusted", "caller_storage"):
                i += 1
                continue
            if _struct_claims_rest(api, api.structs.get(ctype)):
                return True
            i += 1
            continue
        i += 1
    return False


def _opaque(htype: str) -> bool:
    """
    A handle type naming a pointer to a struct the headers only declare (`struct tag *`, as
    `handle_prototypes` names it): no object of the struct can be declared, only pointers to one. A
    typedef of `void *` (`scmp_filter_ctx`) is not: a zeroed buffer stands in for it and compiles.
    """
    return htype.endswith("*")


def _constructible(api: ApiInfo, htype: str) -> bool:
    return htype in api.ctors or htype in api.out_ctors


def _releasable(api: ApiInfo, htype: str) -> bool:
    """A destructor releases the handle, or it is a child its parent owns (no destructor, built from a parent)."""
    return htype in api.dtors or (htype not in api.ctors and htype in api.parents)


def _return_type(rec: dict) -> str:
    parts = split_signature(str(rec.get("signature") or ""))
    return " ".join(parts[0].split()) if parts else ""


def _probe_ret_kind(rec: dict) -> str:
    """Return telemetry kind ('ptr', 'i64', or 'void') for a function record's return type."""
    ret = _return_type(rec)
    if not ret:
        return "void"
    classified = classify_type(ret)
    kind = classified.get("kind")
    if kind == "ptr":
        return "ptr"
    if kind == "int":
        return "i64"
    return "void"


def _realloc_like(
    name: str, params: list[dict], formals: list[dict], rec: dict, api: ApiInfo
) -> tuple[list[int], list[int]] | None:
    """
    (used-size indices, new-size indices) of a realloc-like function (rule E), or None: named like
    `*_realloc`, a writable `void *` first, then only integers, at least one of them a new size, a
    pointer returned, and an allocator reached.
    """
    if not _REALLOC_NAME_RE.search(name) or name not in api.allocating or not params:
        return None
    p0 = params[0]
    if p0["kind"] != "ptr" or str(p0.get("pointee") or "") not in ("void", "") or _is_input(formals, 0):
        return None
    if not _return_type(rec).endswith("*"):
        return None
    used: list[int] = []
    new: list[int] = []
    for k in range(1, len(params)):
        if params[k]["kind"] != "int" or params[k].get("enum") or params[k].get("ctype") == "_Bool":
            return None
        (used if set(_words(_name(formals, k))) & _REALLOC_USED_WORDS else new).append(k)
    return (used, new) if new else None


def _free_byte_ptr_like(name: str, params: list[dict], formals: list[dict], api: ApiInfo) -> bool:
    """Whether `name` is a single-argument `*_free*(byte */void *)` helper reaching `free` (rule E)."""
    if len(params) != 1 or name not in api.freeing or not _FREEING_DTOR_RE.search(name):
        return False
    p0 = params[0]
    return p0["kind"] == "ptr" and _charlike(p0) and not _is_input(formals, 0)


def _owned_out_param(name: str, params: list[dict], formals: list[dict], i: int, api: ApiInfo) -> bool:
    """
    Whether parameter `i` is a writable `byte **` out-parameter through which an allocating
    function returns a caller-owned heap buffer (rule F): e.g. `mpack_writer_init_growable`,
    `crypto_deep_copy_string`, or `(uint8_t **out_buf, uint16_t *out_len)` allocating out-pairs
    such as `Crypto_TC_ApplySecurity` / `ares_dns_write`.
    """
    if name not in api.allocating or _is_input(formals, i) or i in (api.qual_ptrs.get(name) or {}):
        return False
    pointee = str(params[i].get("pointee") or "")
    if pointee not in ("char *", "void *", "unsigned char *"):
        return False
    if set(_words(_name(formals, i))) & _CURSOR_OUT_WORDS:
        return False
    fn_words = set(_words(name))
    if fn_words & _OWNED_OUT_WORDS:
        return True
    if fn_words & _BORROWED_OUT_WORDS:
        return False
    return i + 1 < len(params) and is_length_ptr(params[i + 1], _name(formals, i + 1))


def _owned_result(name: str, rec: dict, params: list[dict], formals: list[dict], api: ApiInfo) -> bool:
    """Whether the call returns a heap object its caller frees (rule F)."""
    ret = _return_type(rec)
    if name in api.const_returns or not ret.endswith("*"):
        return False
    fn_words = set(_words(name))
    if bool(fn_words & _OWNED_RESULT_WORDS) and name in api.allocating:
        return True
    # A producer/builder function returning a non-const byte/void pointer that directly calls an
    # allocator, writes no globals, and takes no writable pointer parameter (so it cannot alias an
    # input) returns a freshly allocated buffer the caller owns (e.g. `Crypto_Prepare_TC_AAD`).
    if ret not in _OWNED_BYTE_RET_TYPES:
        return False
    if (rec.get("writes") or {}).get("globals"):
        return False
    direct_alloc = any(isinstance(cs, dict) and cs.get("callee") in ALLOCATORS for cs in (rec.get("call_sites") or []))
    if not direct_alloc:
        return False
    ptr_indices = [k for k, p in enumerate(params) if p["kind"] == "ptr"]
    if not all(_is_input(formals, k) for k in ptr_indices):
        return False
    if fn_words & _OWNED_PRODUCER_WORDS:
        return True
    return not ptr_indices and not (fn_words & (_BORROWED_OUT_WORDS | {"error", "strerror", "name", "str"}))


def _vtable_layout(lay: dict | None) -> bool:
    """
    Whether a struct layout is a table of function pointers (rule G): at least one function pointer,
    and function pointers make at least half of its fields (protobuf-c's `ProtobufCAllocator {alloc,
    free, allocator_data}`, `ProtobufCBuffer {append}`). A struct with one callback among its data
    (`{flags, name, cb, data}`) is not one.
    """
    if not lay or lay.get("what") != "struct":
        return False
    fields = list(lay.get("fields") or [])
    fns = sum(1 for f in fields if f.get("kind") == "fnptr")
    return fns >= 1 and 2 * fns >= len(fields)


def _table_type(api: ApiInfo, p: dict) -> str | None:
    """The table-of-function-pointers struct parameter `p` points to (`_vtable_layout`), or None."""
    pointee = str(p.get("pointee") or "")
    if p["kind"] != "ptr" or not _is_record(pointee) or "*" in pointee:
        return None
    return pointee if _vtable_layout(api.structs.get(pointee)) else None


def _table_stub(stub: str, proto: dict[str, Any], field_name: str, allocator: bool) -> str:
    """
    The harness function for a function-pointer field `field_name` of a table (rule G), defined at
    file scope on one line: in an allocator (a table with an allocating field), a field named for
    allocating returns `malloc` of its last integer parameter (`calloc` of two, `realloc` of its last
    pointer and integer), and one named for freeing `free`s its last pointer parameter, so what the
    callee allocates through the table is real heap memory it can free through it. Any other field is
    a `callback_stub`: it writes nothing and returns zero.
    """
    params = list(proto["params"])
    ret = str(proto["ret"])
    ints = [k for k, t in enumerate(params) if "*" not in t and _SCALAR_SPELLING_RE.match(t) and not _is_record(t)]
    ptrs = [k for k, t in enumerate(params) if "*" in t]
    words = set(_words(field_name))
    body: str | None = None
    if ret.rstrip().endswith("*"):
        if words & _TABLE_CALLOC_WORDS and len(ints) >= 2:
            body = f"return ({ret})calloc((size_t)fc_p{ints[-2]}, (size_t)fc_p{ints[-1]});"
        elif words & _TABLE_REALLOC_WORDS and ints and ptrs:
            body = f"return ({ret})realloc((void *)fc_p{ptrs[-1]}, (size_t)fc_p{ints[-1]});"
        elif words & _TABLE_ALLOC_WORDS and ints:
            body = f"return ({ret})malloc((size_t)fc_p{ints[-1]});"
    elif allocator and _spelled(ret) == "void" and words & _TABLE_FREE_WORDS and ptrs:
        body = f"free((void *)fc_p{ptrs[-1]});"
    if body is None:
        return callback_stub(stub, proto)
    decl = ", ".join(f"{t} fc_p{k}" for k, t in enumerate(params)) or "void"
    uses = " ".join(f"(void)fc_p{k};" for k in range(len(params)))
    return f"static {ret} {stub}({decl}) {{ {uses} {body} }} /* {CALLBACK_STUB_MARKER} */"


def _allocating_field(f: dict) -> bool:
    return f.get("kind") == "fnptr" and bool(
        set(_words(f.get("name"))) & (_TABLE_ALLOC_WORDS | _TABLE_CALLOC_WORDS | _TABLE_REALLOC_WORDS)
    )


def _table_arg(case: _Case, call: int, i: int, p: dict, var: str, noted: bool = True) -> str:
    """
    The argument of a pointer to a table of function pointers (rule G, `_table_type`): NULL when the
    headers document NULL as the default for its type (`api.null_defaults`); else an object whose
    function pointers are harness functions (`_table_stub`), its data pointers spare buffers and its
    other fields zero (no input is read: the layout does not move); else the case is refused. A zeroed
    table is never passed: the callee would call a NULL function pointer, a crash only the harness made.
    `noted` False leaves the case's notes alone (a release's table, which the release's note covers).
    """
    api = case.api
    pointee = str(p.get("pointee") or "")
    if pointee in api.null_defaults:
        if noted:
            case.note(
                call, i, f"{pointee}: a table of function pointers the headers document as NULL for the default: NULL"
            )
        return f"({p['type']})0"
    fields = list((api.structs.get(pointee) or {}).get("fields") or [])
    fns = [f for f in fields if f.get("kind") == "fnptr"]
    unspelled = [str(f.get("name")) for f in fns if not f.get("proto")]
    if not api.table_stubs or unspelled:
        why = (
            "no harness function compiles for them (a stub failed)"
            if not api.table_stubs
            else f"the layout probe could not spell {', '.join(unspelled)}"
        )
        raise _CaseError(
            f"{pointee} is a table of function pointers the callee calls through: a zeroed one would be a NULL call "
            f"only the harness makes, no doc comment of the headers says NULL selects a default, and {why}"
        )
    allocator = any(_allocating_field(f) for f in fns)
    elem = p.get("decl") or _anon_record_spelling(api, pointee)
    case.decls.append(f"{elem} {case.declare(var)}; memset(&{var}, 0, sizeof({var}));")
    tag = re.sub(r"\W+", "_", pointee).strip("_")
    for k, f in enumerate(fields):
        if f.get("kind") == "fnptr":
            stub = f"framac_cb_vt_{tag}_{f['name']}"
            api.stubs.setdefault(stub, _table_stub(stub, f["proto"], str(f["name"]), allocator))
            case.decls.append(f"{var}.{f['name']} = {stub};")
        elif f.get("kind") == "ptr":
            buf = case.declare(f"{var}f{k}")
            case.decls.append(f"{_byte_buffer('static ', buf, case.spare)} {var}.{f['name']} = (void *){buf};")
    what = "malloc/free wrappers and no-op stubs" if allocator else "no-op stubs"
    if noted:
        case.note(call, i, f"{pointee}: a table of function pointers, filled with harness functions ({what})")
    return f"&{var}"


def _len_ptr_params(params: list[dict], i: int, formals: list[dict], rec: dict) -> bool:
    """
    Whether parameters `i`, `i + 1` are a length and the byte pointer it counts, in that order
    (protobuf-c's `X__unpack(allocator, size_t len, const uint8_t *data)`): an integer `is_length`
    accepts whose formal name says length (`_LEN_NAME_RE`), then a byte pointer the call only reads,
    with no length after it and no size its call sites give. Bound as a (pointer, length) pair is: a
    length read from the input on its own let the callee read past the harness's buffer.
    """
    if i + 1 >= len(params) or i + 1 >= len(formals):
        return False
    name = _name(formals, i)
    if not name or not _LEN_NAME_RE.search(name) or not is_length(params[i], name):
        return False
    q = params[i + 1]
    if q["kind"] != "ptr" or not _charlike(q) or not isinstance(formals[i + 1], dict):
        return False
    if formals[i + 1].get("kind") != "const_pointer":
        return False
    return param_size(rec, i + 1) is None and not _is_pair(params, i + 1, formals)


def _domain_rules(
    case: _Case,
    call: int,
    name: str,
    params: list[dict],
    formals: list[dict],
    scalars: dict[int, str],
    pairs: list[tuple[int, str, bool]],
) -> None:
    """
    Rules A-D (see `_RANGE_WORDS` and below) on the arguments of one call, once all of them are read:
    statements appended to the case's declarations (after every input slot, before the call), or to
    its `post` statements for a length that is the rest of the input. `scalars` maps a parameter read
    as one scalar to its variable; `pairs` lists each byte (pointer, length) pair as (pointer index,
    length expression, whether the length is the rest of the input).
    """

    def plain(k: int) -> bool:
        p = params[k]
        return p["kind"] in ("int", "float") and not p.get("enum") and p.get("ctype") != "_Bool"

    # A: ordered bounds.
    taken: set[int] = set()
    for i in sorted(scalars):
        for j in sorted(scalars):
            if j <= i or i in taken or j in taken or not (plain(i) and plain(j)):
                continue
            if params[i]["ctype"] != params[j]["ctype"] or not _range_partner(_name(formals, i), _name(formals, j)):
                continue
            a, b, ct = scalars[i], scalars[j], params[i]["ctype"]
            if params[i]["kind"] == "float":
                case.decls.append(f"if ({a} != {a}) {{ {a} = 0; }} if ({b} != {b}) {{ {b} = {a}; }}")
            case.decls.append(f"if ({b} < {a}) {{ {ct} fc_t = {a}; {a} = {b}; {b} = fc_t; }}")
            case.note(
                call,
                j,
                f"range bound: ordered after argument {i} (the API requires {_name(formals, i)} <= {_name(formals, j)})",
            )
            taken |= {i, j}
    # A': a lone bound forwarded to a range-like callee with a constant other bound (`bound_forwards`).
    for k, (op, const) in sorted((case.api.bounds.get(name) or {}).items()):
        if k not in scalars or k in taken or not plain(k):
            continue
        num = _number(const)
        if num is None or (str(params[k]["ctype"]).startswith("unsigned") and num <= 0):
            continue  # an unsigned value is never below 0, and a negative constant does not fit it
        v = scalars[k]
        if params[k]["kind"] == "float":
            case.decls.append(f"if ({v} != {v}) {{ {v} = {const}; }}")
        cmp = "<" if op == ">=" else ">"
        case.decls.append(f"if ({v} {cmp} {const}) {{ {v} = {const}; }}")
        side = "upper" if op == ">=" else "lower"
        case.note(
            call,
            k,
            f"range bound: forwarded as the {side} bound of a range whose other bound is {const}: kept {op} {const}",
        )
    lengths = {i + 1: (ln, rest) for i, ln, rest in pairs}
    # B: a NUL-terminated output's capacity; a limit of an initializer or a limit setter.
    if set(_words(name)) & _CSTR_WORDS:
        for i, ln, rest in pairs:
            if not rest and not _is_input(formals, i):
                case.decls.append(f"if ({ln} < 1) {{ {ln} = 1; }}")
                case.note(call, i + 1, "capacity of a NUL-terminated output: at least 1 (room for the terminator)")
    limits = case.api.limits.get(name) or set()
    if limits:
        ints = {**scalars, **{k: ln for k, (ln, rest) in lengths.items() if not rest}}
        for k in sorted(ints):
            if _name(formals, k) in limits and params[k]["kind"] == "int" and plain(k):
                case.decls.append(f"if ({ints[k]} < 1) {{ {ints[k]} = 1; }}")
                case.note(call, k, "limit of a limit setter: at least 1")
    # C: (buffer, size, count) of an initializer.
    for i, ln, rest in pairs if _INIT_NAME_RE.search(name) else []:
        c = i + 2
        if c not in scalars or not plain(c) or not is_length(params[c], _name(formals, c)):
            continue
        if not set(_words(_name(formals, i + 1))) & _TRIPLE_SIZE_WORDS:
            continue
        if not set(_words(_name(formals, c))) & _TRIPLE_COUNT_WORDS:
            continue
        v, ct = scalars[c], params[c]["ctype"]
        stmt = f"if ((unsigned long long){v} > (unsigned long long){ln}) {{ {v} = ({ct}){ln}; }}"
        (case.post if rest else case.decls).append(stmt)
        case.note(call, c, f"count of a (buffer, size, count) triple: at most argument {i + 1}")
    # D: an enum by value is one of its declared constants.
    for k in sorted(scalars):
        if not params[k].get("enum"):
            continue
        names = (case.api.enum_params.get(name) or {}).get(k)
        if not names:
            case.note(
                call,
                k,
                "enum: its declared constants are not known (no layout probe, a flag enum, or not in the headers): passed as read",
            )
            continue
        v, ct, n = scalars[k], params[k]["ctype"], len(names)
        # A plain disjunction, which Eva narrows the value by, unlike a loop over the table.
        member = " || ".join(f"(long long){v} == (long long){c}" for c in names)
        case.decls.append(
            f"if (!({member})) {{ static const long long fc_e[{n}] = {{ {', '.join(names)} }}; "
            f"{v} = ({ct})fc_e[(unsigned int){v} % {n}U]; }}"
        )
        case.note(call, k, f"enum: a value none of its {n} declared constants is mapped onto one")


def _realloc_rules(
    case: _Case, call: int, scalars: dict[int, str], params: list[dict], used: list[int], new: list[int]
) -> None:
    """Rule E's sizes: each new size in 1..spare, then each used size within the old allocation and every new size."""
    spare = case.spare
    new = [k for k in new if k in scalars]
    used = [k for k in used if k in scalars]
    for k in new:
        v, ct = scalars[k], params[k]["ctype"]
        case.decls.append(
            f"if ({v} < 1 || (unsigned long long){v} > {spare}ULL) {{ {v} = ({ct})(1ULL + (unsigned long long){v} % {spare}ULL); }}"
        )
        case.note(call, k, f"new size of a realloc-like call: in 1..{spare}")
    for k in used:
        v, ct = scalars[k], params[k]["ctype"]
        case.decls.append(f"if ((unsigned long long){v} > {REALLOC_OLD_BYTES}ULL) {{ {v} = {REALLOC_OLD_BYTES}; }}")
        for m in new:
            case.decls.append(
                f"if ((unsigned long long){v} > (unsigned long long){scalars[m]}) {{ {v} = ({ct}){scalars[m]}; }}"
            )
        case.note(
            call,
            k,
            f"used size of a realloc-like call: within the {REALLOC_OLD_BYTES}-byte old allocation and the new size",
        )


def _scalar_array(p: dict) -> bool:
    """A pointer to a non-byte arithmetic scalar (`uint16_t *`, `int *`, `float *`): no struct, enum, `_Bool` or pointer."""
    pointee = str(p.get("pointee") or "")
    return (
        p["kind"] == "ptr"
        and not _charlike(p)
        and pointee in SCALAR_BYTES
        and pointee != "_Bool"
        and not p.get("anon_enum")
    )


def _indexed_scalars(params: list[dict], formals: list[dict]) -> set[int]:
    """
    The integer parameters that index a buffer the call gets with no length beside it (libmodbus's
    `modbus_set_bits_from_bytes(uint8_t *dest, int idx, unsigned int nb_bits, const uint8_t *tab_byte)`,
    `modbus_read_bits(ctx, int addr, int nb, uint8_t *dest)`): named as an element count
    (`_ARRAY_COUNT_RE`) or an index (`_INDEX_WORDS`), at least two bytes wide, not an enum. None when
    the call takes a (buffer, length) pair or an array and its count: the callee can check an index
    against that length, and a missing check is its bug, not the harness's.
    """
    if any(_is_pair(params, i, formals) or _array_count(params, i, formals) is not None for i in range(len(params))):
        return set()
    out: set[int] = set()
    for i, p in enumerate(params):
        if p["kind"] != "int" or p.get("enum") or p.get("anon_enum") or SCALAR_BYTES.get(p.get("ctype") or "", 0) < 2:
            continue
        name = _name(formals, i)
        if name and (_ARRAY_COUNT_RE.search(name) or set(_words(name)) & _INDEX_WORDS):
            out.add(i)
    return out


def _index_rules(
    case: _Case, call: int, params: list[dict], scalars: dict[int, str], indexed: set[int], bare: list[str]
) -> None:
    """
    Keep each count or index of a call (`_indexed_scalars`) within half of the smallest buffer the
    harness made for it with no length (`bare`: element counts as C expressions), so an index plus a
    count stays inside every buffer. With no length the callee cannot check them: the caller's
    contract says they fit, and a value past the buffer is a crash only the harness makes (libmodbus
    run-1: `modbus_get_byte_from_bits(src, idx, nb_bits)` read `src[idx + i]` for any `idx`). A value
    within the bound is passed as read and a negative one becomes the bound; no slot moves.
    """
    if not bare:
        return
    m = bare[0]
    for x in bare[1:]:
        m = f"({m} < {x} ? {m} : {x})"
    limit = f"{m} / 2ULL"
    for k in sorted(indexed):
        v = scalars.get(k)
        if v is None:
            continue
        ct = params[k]["ctype"]
        case.decls.append(f"if ((unsigned long long){v} > {limit}) {{ {v} = ({ct})({limit}); }}")
        case.note(call, k, "count or index into a buffer of no length: within half of its elements")


def _match_tm_ref(ref: str, key: str, name: str) -> bool:
    if not ref:
        return False
    if "#" in ref:
        return ref == key or ref.endswith(f"#{name}") and key.endswith(f"#{name}") and ref == key
    return ref == name or ref == key


def _resolve_threat_model(
    dag: dict,
    model: dict,
    trust: dict[str, Any] | None = None,
    unit: str | None = None,
) -> tuple[bool, dict[str, _EntryTrust]]:
    """
    Resolve active threat-model status and per-entry trust roles (S1, FRAMAC_API_TRUST_SCHEMA).
    Reads per-function `trust.input_role` / `trust.attacker_params` / `trust.value` from DAG or
    model records first, and falls back to `trust["threat_model"]["input_sources"]` or the recorded
    `THREAT_MODEL.md` file when a pre-existing DAG does not carry per-function `input_role` yet.
    """
    explicit: dict[str, Any] = trust if isinstance(trust, dict) else {}
    raw_dag_trust = dag.get("trust")
    dag_trust: dict[str, Any] = raw_dag_trust if isinstance(raw_dag_trust, dict) else {}
    raw_model_trust = model.get("trust")
    model_trust: dict[str, Any] = raw_model_trust if isinstance(raw_model_trust, dict) else {}
    tm_info: dict[str, Any] = {}
    for src in (explicit, dag_trust, model_trust):
        cand = src.get("threat_model")
        if isinstance(cand, dict) and cand.get("status"):
            tm_info = cand
            break
    if tm_info.get("status") != "ok":
        return False, {}

    fallback_sources: list[dict[str, Any]] = []
    fallback_trusted: list[dict[str, Any]] = []
    if isinstance(tm_info.get("input_sources"), list):
        fallback_sources = [x for x in tm_info["input_sources"] if isinstance(x, dict)]
    elif isinstance(explicit.get("input_sources"), list):
        fallback_sources = [x for x in explicit["input_sources"] if isinstance(x, dict)]
    if isinstance(tm_info.get("trusted_callers"), list):
        fallback_trusted = [x for x in tm_info["trusted_callers"] if isinstance(x, dict)]
    elif isinstance(explicit.get("trusted_callers"), list):
        fallback_trusted = [x for x in explicit["trusted_callers"] if isinstance(x, dict)]

    if not fallback_sources and isinstance(tm_info.get("path"), str) and tm_info["path"]:
        tm_path = Path(tm_info["path"])
        if tm_path.is_file():
            try:
                import trust as trust_mod

                loaded = trust_mod.load_threat_model(tm_path)
                want_sha = tm_info.get("sha256")
                if loaded.get("status") == "ok" and (not want_sha or loaded.get("sha256") == want_sha):
                    block = loaded.get("block") or {}
                    if isinstance(block.get("input_sources"), list):
                        fallback_sources = [x for x in block["input_sources"] if isinstance(x, dict)]
                    if isinstance(block.get("trusted_callers"), list):
                        fallback_trusted = [x for x in block["trusted_callers"] if isinstance(x, dict)]
            except Exception:  # noqa: BLE001 - fall back to per-function trust records
                pass

    dag_fns = dag.get("functions") or {}
    raw_explicit_fns = explicit.get("functions")
    explicit_fns: dict[str, Any] = raw_explicit_fns if isinstance(raw_explicit_fns, dict) else {}

    def _is_in_fallback_trusted(key: str, name: str) -> bool:
        for item in fallback_trusted:
            if "functions" in item:
                if any(_match_tm_ref(str(r), key, name) for r in item.get("functions") or []):
                    return True
            elif "unit" in item and unit:
                u_ref = str(item.get("unit") or "")
                if u_ref == unit or Path(unit).name == u_ref:
                    exc = item.get("except") or []
                    if not any(_match_tm_ref(str(r), key, name) for r in exc):
                        return True
        return False

    def _fallback_source(key: str, name: str) -> dict[str, Any] | None:
        for item in fallback_sources:
            if _match_tm_ref(str(item.get("function") or ""), key, name):
                return item
        return None

    roles: dict[str, _EntryTrust] = {}
    for key, drec in dag_fns.items():
        if not isinstance(drec, dict):
            continue
        name = str(drec.get("name") or str(key).split("#")[-1])
        mrec = _model_record(model, drec, key)
        ftrust: dict[str, Any] = {}
        for cand_t in (
            drec.get("trust"),
            mrec.get("trust") if isinstance(mrec, dict) else None,
            explicit_fns.get(key),
            explicit_fns.get(name),
        ):
            if isinstance(cand_t, dict):
                ftrust = {**cand_t, **ftrust}
        trusted_caller = (
            ftrust.get("value") == "trusted" and ftrust.get("source") == "threat_model"
        ) or _is_in_fallback_trusted(key, name)
        input_role: str | None = str(ftrust["input_role"]) if ftrust.get("input_role") in ("entry", "reader") else None
        attacker_params: list[str] | None = (
            [str(p) for p in ftrust["attacker_params"]] if isinstance(ftrust.get("attacker_params"), list) else None
        )
        if input_role is None:
            fb = _fallback_source(key, name)
            if fb is not None and fb.get("role") in ("entry", "reader"):
                input_role = str(fb["role"])
                if attacker_params is None and isinstance(fb.get("params"), list):
                    attacker_params = [str(p) for p in fb["params"]]
        elif attacker_params is None:
            fb = _fallback_source(key, name)
            if fb is not None and isinstance(fb.get("params"), list):
                attacker_params = [str(p) for p in fb["params"]]
        roles[key] = _EntryTrust(
            input_role=input_role,
            attacker_params=attacker_params,
            trusted_caller=trusted_caller,
        )
    return True, roles


def _merge_global_variables(
    model: dict,
    dag: dict,
    explicit: dict[str, dict] | None = None,
) -> dict[str, dict[str, Any]]:
    """Merge global_variables from model, DAG, and explicit override, keeping richest fields."""
    merged: dict[str, dict[str, Any]] = {}
    for source in (dag.get("global_variables"), model.get("global_variables"), explicit):
        if not isinstance(source, dict):
            continue
        for gid, g in source.items():
            if not isinstance(g, dict):
                continue
            prev = merged.get(gid) or {}
            merged[gid] = {**prev, **{k: v for k, v in g.items() if v is not None}}
    return merged


def _schema_rank_key(g: dict[str, Any]) -> tuple[int, int, str]:
    size = int(g.get("size") or 0) if isinstance(g.get("size"), int) else 0
    raw_fields = g.get("field_count")
    if isinstance(raw_fields, int):
        richness = raw_fields
    else:
        richness = len(g.get("init_globals") or []) + len(g.get("init_functions") or [])
    return (-size, -richness, str(g.get("name") or ""))


def _schema_instances_index(
    global_variables: dict[str, dict[str, Any]],
    unit: str | None = None,
    unit_links: Collection[str] | None = None,
    anon_tags: dict[str, str] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """
    S3: index eligible const, initialized, non-static global schema instances by canonical and raw
    type name (`pb_msgdesc_t`, `struct pb_msgdesc_s`, `ProtobufCMessageDescriptor`, ...).
    Ranked by largest `size`, then most init/field references, then deterministically by name, and
    capped at `MAX_SCHEMA_INSTANCES`.
    """
    allowed_units = ({unit, *(unit_links or ())} - {None, ""}) if unit else set()
    typedef_to_tags: dict[str, list[str]] = {}
    for tag, tdef in (anon_tags or {}).items():
        typedef_to_tags.setdefault(_spelled(tdef), []).append(_spelled(tag))

    buckets: dict[str, dict[str, dict[str, Any]]] = {}
    for gid, g in sorted(global_variables.items()):
        if not isinstance(g, dict):
            continue
        if g.get("const") is not True or g.get("has_init") is not True or g.get("static"):
            continue
        name = str(g.get("name") or gid.split("#")[-1])
        if not _IDENT_RE.fullmatch(name):
            continue
        g_units = [str(u) for u in g.get("units") or [] if u]
        if allowed_units and g_units and not (set(g_units) & allowed_units):
            continue
        raw_t = " ".join(_strip_attributes(str(g.get("raw_type") or "")).split())
        canon_t = " ".join(_strip_attributes(str(g.get("type") or "")).split())
        if any("[" in t or "*" in t or "(" in t for t in (raw_t, canon_t) if t):
            continue
        keys: set[str] = set()
        for t in (canon_t, raw_t):
            norm = _spelled(t)
            if norm:
                keys.add(norm)
                for tag in typedef_to_tags.get(norm, []):
                    keys.add(tag)
        if not keys:
            continue
        rec = {**g, "name": name}
        for k in keys:
            buckets.setdefault(k, {})[name] = rec
    return {k: sorted(items.values(), key=_schema_rank_key)[:MAX_SCHEMA_INSTANCES] for k, items in buckets.items()}


def _lookup_schema_instances_raw(
    schema_globals: dict[str, list[dict[str, Any]]],
    pointee: str,
    decl: str | None = None,
    anon_tags: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    keys: list[str] = []
    for cand in (pointee, decl or "", (anon_tags or {}).get(pointee, "")):
        norm = _spelled(cand)
        if norm and norm not in keys:
            keys.append(norm)
    found: dict[str, dict[str, Any]] = {}
    for k in keys:
        for inst in schema_globals.get(k) or []:
            found.setdefault(str(inst["name"]), inst)
    return sorted(found.values(), key=_schema_rank_key)[:MAX_SCHEMA_INSTANCES]


def _lookup_schema_instances(api: ApiInfo, pointee: str, decl: str | None = None) -> list[dict[str, Any]]:
    return _lookup_schema_instances_raw(api.schema_globals, pointee, decl, api.anon_tags)


def _record_schema_extern(api: ApiInfo, inst: dict[str, Any], pointee: str, decl: str | None = None) -> None:
    """Record a file-scope `extern const <T> <name>;` declaration for a bound S3 schema global."""
    name = str(inst.get("name") or "")
    if not name or not _IDENT_RE.fullmatch(name) or name in api.schema_externs:
        return
    raw_t = " ".join(_strip_attributes(str(inst.get("raw_type") or "")).split())
    if raw_t and "__anon" not in raw_t and not any(c in raw_t for c in "[]()*"):
        if re.search(r"\bconst\b", raw_t):
            api.schema_externs[name] = f"extern {raw_t} {name};"
        else:
            api.schema_externs[name] = f"extern const {raw_t} {name};"
        return
    t = " ".join(_strip_attributes(str(decl or api.anon_tags.get(pointee) or pointee)).split())
    if t and "__anon" not in t and not any(c in t for c in "[]()*"):
        api.schema_externs[name] = f"extern const {t} {name};"


def _is_refcount_without_producer(name: str, params: list[dict], api: ApiInfo) -> bool:
    """
    Skip standalone single cases for refcount helpers (`*_addref`, `*_delref`, `*_unref`, `*_decref`)
    whose pointer parameter has no producer/initializer (`container_of` / refcounted string or struct).
    """
    if not api.trust_schema or not _REFCOUNT_NAME_RE.search(name):
        return False
    handles = api.handles.get(name) or {}
    for i, p in enumerate(params):
        if p["kind"] != "ptr":
            continue
        htype = handles.get(i)
        if htype is not None and _constructible(api, htype) and _releasable(api, htype):
            return False
        if _charlike(p):
            return True
        pointee = str(p.get("pointee") or "")
        if _is_record(pointee) and "*" not in pointee:
            if pointee in api.inits or bool(api.producers.get(pointee)):
                return False
            return True
        return False
    return False


def _param_roles(
    params: list[dict],
    formals: list[dict],
    rec: dict,
    api: ApiInfo,
    entry_trust: _EntryTrust,
) -> list[str]:
    """
    S1/S2 per-parameter roles when a threat model is active:
      - `attacker`: fuzzed as today (or built via an S2 byte-taking builder);
      - `caller_storage`: trusted caller-owned writable buffer struct (`{ptr, len}` / `{len, ptr}`
        with a single writable byte/void pointer and length) or writable `(void */byte *, size_t)`
        scratch pair -> backed by a fixed `_Alignas(16)` harness array;
      - `caller_storage_len`: trusted length integer paired with a `caller_storage` pointer -> set
        to `sizeof(<var>_buf)` (zeroed if standalone);
      - `trusted`: pointer/struct not in `attacker_params` -> ONLY S3 schema instance or S2 builder
        (a read-only NUL-terminated string: a fixed literal, `_is_trusted_cstring`), else skipped
        with `"trusted parameter <name> has no instance"`;
      - `output`: non-const writable buffer or scalar out-parameter -> clean zeroed buffer;
      - `trusted_scalar`: scalar not in `attacker_params` -> zeroed without fuzz slot.
    """
    n = len(params)
    if entry_trust.input_role == "entry":
        if entry_trust.attacker_params is None:
            return ["attacker"] * n
        att = set(entry_trust.attacker_params)
        roles: list[str] = []
        for i, p in enumerate(params):
            fname = _name(formals, i)
            is_in = _is_input(formals, i)
            if fname in att:
                roles.append("attacker")
            elif (
                i > 0
                and (_is_pair(params, i - 1, formals) or _is_buf_len_ptr_pair(params, i - 1, formals))
                and _name(formals, i - 1) in att
            ):
                roles.append("attacker")
            elif i + 1 < n and _len_ptr_params(params, i, formals, rec) and _name(formals, i + 1) in att:
                roles.append("attacker")
            elif (
                i > 0 and roles[i - 1] == "caller_storage" and _is_caller_storage_pair(params, i - 1, formals, rec, api)
            ):
                roles.append("caller_storage_len")
            elif p["kind"] == "struct":
                ctype = str(p.get("ctype") or "")
                if _writable_buffer_struct_fields(api.structs.get(ctype)) is not None:
                    roles.append("caller_storage")
                else:
                    roles.append("trusted")
            elif p["kind"] == "ptr":
                pointee = str(p.get("pointee") or "")
                if (_is_record(pointee) and "*" not in pointee) or is_in:
                    roles.append("trusted")
                elif _is_caller_storage_pair(params, i, formals, rec, api):
                    roles.append("caller_storage")
                else:
                    roles.append("output")
            elif p["kind"] == "fnptr":
                roles.append("trusted")
            else:
                roles.append("trusted_scalar")
        return roles
    if entry_trust.input_role == "reader":
        att = set(entry_trust.attacker_params) if entry_trust.attacker_params is not None else set()
        roles = []
        for i, p in enumerate(params):
            fname = _name(formals, i)
            is_in = _is_input(formals, i)
            if fname in att:
                roles.append("attacker")
            elif p["kind"] == "ptr" and str(p.get("pointee") or "") in api.inits:
                roles.append("attacker")
            elif p["kind"] == "struct" and str(p.get("ctype") or "") in api.inits:
                roles.append("attacker")
            elif (
                p["kind"] == "struct"
                and _writable_buffer_struct_fields(api.structs.get(str(p.get("ctype") or ""))) is not None
            ):
                roles.append("caller_storage")
            elif p["kind"] == "ptr" and not is_in:
                if _is_caller_storage_pair(params, i, formals, rec, api):
                    roles.append("caller_storage")
                else:
                    roles.append("output")
            elif p["kind"] == "ptr" and _is_record(str(p.get("pointee") or "")) and is_in:
                roles.append("trusted")
            else:
                roles.append("attacker")
        return roles
    return ["attacker"] * n


def plan_params(signature: str, formals: Sequence[Any] | None = None) -> tuple[list[dict] | None, str | None]:
    """
    The parameters of a model signature as the generator spells them, or why it cannot call it.
    `formals` are the model record's: a definition Frama-C translated shows it is variadic only by
    its last formal (`seed_harvest.is_variadic`), and the generator has no arguments for the rest.
    """
    parts = split_signature(signature)
    if parts is None:
        return None, f"signature {signature!r} not understood"
    _, params_s, _ = parts
    if is_variadic(signature, formals):
        return None, "variadic"
    return _spell_params(params_s)


def _spell_params(params_s: Sequence[str]) -> tuple[list[dict] | None, str | None]:
    """
    The parameter types of a model signature as the generator spells them, or why it cannot. A pointer
    to an anonymous enum (Frama-C's `enum __anonenum_cls_t_7 *` for a header's `cls_t *`) is accepted
    and flagged `anon_enum`: `_bind_call` spells it through the header's typedef, or skips the case.
    A pointer to an anonymous struct or union (`struct __anonstruct_ngx_str_t_13 *` for nginx's
    `ngx_str_t *`) is accepted and flagged `anon_record`: `_bind_call` declares its object through
    the header's typedef (`ApiInfo.anon_tags`), or skips the case when the headers name none.
    """
    params: list[dict] = []
    for t in params_s:
        c = classify_type(t)
        if c["kind"] in ("unsupported", "void"):
            return None, c.get("why") or "void parameter"
        if c["kind"] == "struct" and str(c.get("tag", "")).startswith("__anon"):
            return None, "anonymous struct by value"
        pointee = str(c.get("pointee") or "")
        if c["kind"] == "ptr" and "__anon" in pointee:
            if _ANON_ENUM_RE.fullmatch(pointee):
                c["anon_enum"] = True
            elif _ANON_RECORD_RE.search(pointee) and not _ANON_ENUM_RE.search(pointee):
                c["anon_record"] = True
            else:
                m = _ANON_TAG_RE.search(pointee)
                return None, f"pointer to an anonymous {m.group(1) if m else 'struct'}"
        # An array parameter is a pointer: cast to `void *`, which converts to it. An array of pointers
        # (`char *[]`) points to pointers, as `char **` does; any other array stays a byte buffer.
        if c["kind"] == "ptr" and "[" in t:
            elem = _norm_type(t[: t.index("[")])
            if elem.endswith("*"):
                c["pointee"] = elem
        c["type"] = "void *" if "[" in t else " ".join(t.split())
        params.append(c)
    return params, None


def _respell_enum_pointers(api: ApiInfo, name: str, params: list[dict]) -> list[dict]:
    """
    `params` with each pointer to an anonymous enum spelled as the header declares it (`cls_t *`,
    `ApiInfo.enum_ptrs`): its object is declared and cast through the typedef, never through Frama-C's
    generated tag, which no header defines. With no such spelling the case cannot be built: an integer
    stand-in would be a pointer of another type, and its size need not be the enum's.
    """
    if not any(p.get("anon_enum") for p in params):
        return params
    spelled = api.enum_ptrs.get(name) or {}
    out: list[dict] = []
    for i, p in enumerate(params):
        if p.get("anon_enum"):
            s = spelled.get(i)
            if s is None:
                why = "the headers name no typedef for it" if api.probed else "no layout probe to read its typedef"
                raise _Unbuildable(f"pointer to an anonymous enum {p.get('pointee')}: {why}")
            p = {**p, "pointee": s["pointee"], "type": s["type"]}
        out.append(p)
    return out


def _anon_record_spelling(api: ApiInfo, t: str) -> str:
    """
    `t`, a type of the model, with each anonymous struct or union tag Frama-C made up
    (`struct __anonstruct_ngx_str_t_13`) spelled by the header's typedef name (`ngx_str_t`,
    `ApiInfo.anon_tags`). A tag no typedef names cannot be declared: the case is skipped.
    """

    def spell(m: re.Match[str]) -> str:
        tag = " ".join(m.group(0).split())
        name = api.anon_tags.get(tag)
        if name is None:
            why = "the headers name no typedef for it" if api.probed else "no layout probe to read its typedef"
            raise _Unbuildable(f"pointer to an anonymous {m.group(1)} (`{tag}`): {why}")
        return name

    return _ANON_RECORD_RE.sub(spell, t)


def _respell_anon_records(api: ApiInfo, params: list[dict]) -> list[dict]:
    """
    `params` with each pointer to an anonymous struct or union spelled as the header declares it: the
    object behind it (`decl`, `ngx_str_t`) and the cast (`type`, `ngx_str_t *`). `pointee` stays the
    model's tag, so the object is classified (a record), laid out (`ApiInfo.structs` holds the
    typedef's layout under the tag too), initialized and released as a named struct of its shape.
    """
    if not any(p.get("anon_record") for p in params):
        return params
    out: list[dict] = []
    for p in params:
        if p.get("anon_record"):
            decl = _anon_record_spelling(api, str(p.get("pointee") or ""))
            p = {**p, "decl": decl, "type": _anon_record_spelling(api, str(p["type"]))}
        out.append(p)
    return out


def anon_record_tags(model_functions: dict, visible: set[str] | None) -> dict[str, str]:
    """
    Frama-C's tag of each anonymous struct or union a header names by a typedef: `struct
    __anonstruct_ngx_str_t_13` -> `ngx_str_t`. Read from the declarations the layout probe saw
    (`Declared.anon_record_pointers`): a parameter (or return) the model types as a pointer to the
    tag and the header writes as a pointer to the typedef. A tag two records claim is left out.
    """
    spelled = getattr(visible, "anon_record_pointers", None) or {}
    anon = getattr(visible, "anon_records", None) or {}
    seen: dict[str, set[str]] = {}
    for key, rec in model_functions.items():
        if not isinstance(rec, dict):
            continue
        written = spelled.get(str(rec.get("name") or str(key).split("#")[-1]))
        parts = split_signature(str(rec.get("signature") or "")) if written else None
        if not written or parts is None:
            continue
        for i, t in [(-1, parts[0]), *enumerate(parts[1])]:
            tags = {" ".join(m.group(0).split()): m.group(1) for m in _ANON_RECORD_RE.finditer(t)}
            tname = written.get(i)
            if len(tags) != 1 or tname not in anon:
                continue
            ((tag, what),) = tags.items()
            if anon[tname].get("what") == what:
                seen.setdefault(tag, set()).add(tname)
    out: dict[str, str] = {}
    for tag, names in seen.items():
        if len({anon[n].get("id") for n in names}) == 1:
            out[tag] = min(names)
    # Fallback for anonymous typedef structs/unions that appear only in undeclared functions (never
    # in a declared header prototype): CIL names them `struct __anonstruct_<Typedef>_<digits>` /
    # `union __anonunion_<Typedef>_<digits>`. Accept only when `<Typedef>` is an anonymous record
    # of the same kind (`struct`/`union`) observed by the layout probe in the included headers.
    if anon:
        for rec in model_functions.values():
            if not isinstance(rec, dict):
                continue
            sig = str(rec.get("signature") or "")
            for m in _ANON_RECORD_RE.finditer(sig):
                tag = " ".join(m.group(0).split())
                if tag in out:
                    continue
                what = m.group(1)
                prefix = f"__anon{what}_"
                raw_name = tag.split()[-1]
                if not raw_name.startswith(prefix):
                    continue
                tail = raw_name[len(prefix) :]
                head, sep, digits = tail.rpartition("_")
                if sep and digits.isdigit() and head in anon and anon[head].get("what") == what:
                    out[tag] = head
    return out


def _unspelled_anon_record(rec: dict, tags: dict[str, str]) -> bool:
    """
    Whether a parameter of a model record points to an anonymous struct or union no typedef spells
    (`anon_record_tags`). Such a function has no case, so it is no initializer, destructor or
    constructor either, as when `plan_params` refused every such pointer.
    """
    parts = split_signature(str(rec.get("signature") or ""))
    return parts is not None and any(
        " ".join(m.group(0).split()) not in tags for t in parts[1] for m in _ANON_RECORD_RE.finditer(t)
    )


def _respell_qualified_pointers(api: ApiInfo, name: str, params: list[dict]) -> list[dict]:
    """
    `params` with each pointer to a qualified pointer spelled as the header declares it
    (`ApiInfo.qual_ptrs`): the model's `char **` for c-ares's `const char **name` is cast to
    `const char **`, and the object behind it declared `const char *` (`decl`). Passing a `char **`
    there discards a `const` in a nested pointer: clang warns, gcc 14 refuses the call. Only the
    spelling changes: `pointee` stays the model's, so the object is classified (zeroed, filled, a
    record) as before. A spelling with another pointer depth than the model's type (a typedef hiding
    a pointer) is not used: the object would not be the model's.
    """
    spelled = api.qual_ptrs.get(name)
    if not spelled:
        return params
    out: list[dict] = []
    for i, p in enumerate(params):
        s = spelled.get(i)
        if s is not None and p["kind"] == "ptr" and not p.get("anon_enum"):
            if _spelled(s["type"]).count("*") == _spelled(str(p["type"])).count("*"):
                p = {**p, "decl": s["pointee"], "type": s["type"]}
        out.append(p)
    return out


def _model_record(model: dict, dag_rec: dict, key: str) -> dict:
    functions = model.get("functions") or {}
    name = str(dag_rec.get("name") or key.split("#")[-1])
    for cand in (f"{dag_rec.get('file')}#{name}", key):
        if isinstance(functions.get(cand), dict):
            return functions[cand]
    return {}


def path_parameter(rec: dict) -> str | None:
    """
    The name of the first byte-string parameter of a model record named like a file-system path
    (`filename`, `file_name`, `fname`, `path`, `filePath`, `dirname`), or None. Such a function opens,
    creates or lists what the string names (mpack's `mpack_writer_init_filename` fopen()s it for
    writing): fed input bytes, it would touch a file the fuzzer names on every execution.
    """
    params, _ = plan_params(str(rec.get("signature") or ""), rec.get("formals"))
    formals = list(rec.get("formals") or [])
    for i, p in enumerate(params or []):
        name = _name(formals, i)
        if name and p["kind"] == "ptr" and p.get("pointee") in ("char", "signed char", "unsigned char"):
            if _is_path_name(name):
                return name
    return None


def _flow_cluster_budget(dag: dict, module: str) -> _ClusterInitBudget | None:
    sub = (dag.get("submodules") or {}).get(module)
    if not isinstance(sub, dict) or sub.get("reach") != "address_flow" or "over_limit" in sub:
        return None
    return _ClusterInitBudget(dag, sub)


def struct_destructors(
    functions: dict[str, dict],
    visible: set[str] | None = None,
    *,
    cluster_budget: _ClusterInitBudget | None = None,
) -> tuple[dict[str, str], dict[str, set[str]]]:
    """
    Per struct type, the destructor that releases a struct object an initializer set up, and every
    function named like a destructor of it: named like a destructor (`*_destroy`, `*_free`, ...), one
    parameter, a non-const pointer to that struct (`mpack_error_t mpack_writer_destroy(mpack_writer_t
    *)`). `functions` are the model's records the harness links (the unit's); a header `static` one
    counts only when the layout probe saw it declared (`visible`), and with a probe every one must be.
    Several candidates: in-cluster first when `cluster_budget` is set (rejecting cross-cluster ones
    exceeding the cluster limit), else the first name.
    """
    names: dict[str, set[str]] = {}
    for key, rec in functions.items():
        if not isinstance(rec, dict):
            continue
        name = str(rec.get("name") or key.split("#")[-1])
        if not _DTOR_NAME_RE.search(name):
            continue
        if rec.get("static") and not rec.get("header"):
            continue
        if (rec.get("static") and visible is None) or (visible is not None and name not in visible):
            continue
        params, _ = plan_params(str(rec.get("signature") or ""), rec.get("formals"))
        if not params or len(params) != 1 or params[0]["kind"] != "ptr":
            continue
        if _is_input(list(rec.get("formals") or []), 0):
            continue
        pointee = str(params[0].get("pointee") or "")
        if _is_record(pointee) and "*" not in pointee:
            names.setdefault(pointee, set()).add(name)
    chosen: dict[str, str] = {}
    for t, ns in names.items():
        if cluster_budget is not None:
            fitting = [n for n in ns if cluster_budget.fits(n)]
            if fitting:
                chosen[t] = min(fitting, key=lambda n: (not cluster_budget.in_cluster(n), n))
        else:
            chosen[t] = min(ns)
    return chosen, names


def _byval_builder_target(rec: dict) -> str | None:
    """The struct type a by-value builder returns (`struct pb_istream_s`), or None."""
    ret = _norm_type(_return_type(rec))
    if not _is_record(ret) or "*" in ret or "(" in ret or "[" in ret:
        return None
    params, _ = plan_params(str(rec.get("signature") or ""), rec.get("formals"))
    if params is None:
        return None
    # A function taking the same struct (by value or pointer) is a transformer/copy, not a builder from scratch.
    for p in params:
        if p["kind"] == "struct" and str(p.get("ctype") or "") == ret:
            return None
        if p["kind"] == "ptr" and str(p.get("pointee") or "") == ret:
            return None
    return ret


def _schema_builder_param(rec: dict, target_struct: str, is_byval: bool) -> tuple[int, str] | None:
    """
    For a schema-taking builder (`pb_field_iter_begin(iter, desc, msg)`, `mbedtls_cipher_setup(ctx, info)`),
    return `(param_index, schema_pointee)` of its `const` struct-pointer parameter, or None.
    """
    params, _ = plan_params(str(rec.get("signature") or ""), rec.get("formals"))
    if not params:
        return None
    formals = list(rec.get("formals") or [])
    start = 0 if is_byval else 1
    for i in range(start, len(params)):
        p = params[i]
        if p["kind"] != "ptr" or not _is_input(formals, i):
            continue
        pointee = str(p.get("pointee") or "")
        if _is_record(pointee) and "*" not in pointee and pointee != target_struct:
            return i, pointee
    return None


def builder_metadata(
    chosen: dict[str, str],
    records: dict[str, dict],
) -> tuple[set[str], dict[str, tuple[int, str]]]:
    """
    Inspect `initializers(..., trust_schema=True)` outputs to identify:
      - `byval_inits`: builders returning their struct by value (`pb_istream_from_buffer`);
      - `schema_inits`: builders taking a trusted `const` struct schema pointer (`pb_field_iter_begin`).
    """
    byval: set[str] = set()
    schema_inits: dict[str, tuple[int, str]] = {}
    for target, fn in chosen.items():
        rec = records.get(fn)
        if not isinstance(rec, dict):
            continue
        is_byval = _byval_builder_target(rec) == target
        if is_byval:
            byval.add(fn)
        sp = _schema_builder_param(rec, target, is_byval)
        if sp is not None:
            schema_inits[fn] = sp
    return byval, schema_inits


def initializers(
    functions: dict[str, dict],
    traces: list[list[dict]] | None = None,
    visible: set[str] | None = None,
    *,
    cluster_budget: _ClusterInitBudget | None = None,
    skipped_notes: dict[str, list[str]] | None = None,
    trust_schema: bool = False,
    schema_globals: dict[str, list[dict[str, Any]]] | None = None,
    anon_tags: dict[str, str] | None = None,
) -> tuple[dict[str, str], dict[str, set[str]], dict[str, dict]]:
    """
    Per struct type, the initializer the harness calls on a pointer to it, and every candidate: a
    function named like an initializer whose first parameter is a non-const pointer to that struct.
    When `trust_schema=True` (`FRAMAC_API_TRUST_SCHEMA`, S2), also recognizes by-value struct
    builders (`*_from_*`, `*_init*`, `*_new*`, `*_create*`, `*_make*`, e.g. `pb_istream_from_buffer`)
    and schema-taking builders (`*_begin*`, `*_setup*`, e.g. `pb_field_iter_begin`).
    `functions` are the model's records (key -> record): `plan` passes the whole unit's, an
    initializer often lies in another cluster than the API it serves (mpack). A header `static`
    function counts only when the layout probe saw it declared in the harness (`visible`), every
    function then must be.

    An initializer that sets up a broken object is a candidate (its own case does not call another
    first) but never chosen (`_unusable_initializer`): one named for an error (`*_init_error`) or one
    taking a `FILE *`. When `cluster_budget` is set (a within-limit `address_flow` cluster),
    in-cluster candidates outrank cross-cluster ones, and cross-cluster candidates whose combined
    `flow_reach` exceeds the cluster limits are rejected (with notes recorded in `skipped_notes`).
    Among the others, the order is: a (buffer, length) pair the call only reads
    (`mpack_reader_init_data`: its bytes come from the input), then any (buffer, length) pair
    (`mpack_writer_init`: a spare buffer, rather than `*_init_growable`, whose buffer the caller must
    free), then the one the recorded traces call first, then the plainest name (`*_Init`/`*_init`),
    the fewest parameters, then the name.
    """
    cands: dict[str, set[str]] = {}
    records: dict[str, dict] = {}
    for key, rec in functions.items():
        if not isinstance(rec, dict):
            continue
        name = str(rec.get("name") or key.split("#")[-1])
        if rec.get("static") and not rec.get("header"):
            continue
        if (rec.get("static") and visible is None) or (visible is not None and name not in visible):
            continue
        if path_parameter(rec):
            continue  # it would open a file the input names (path_parameter)
        params, _ = plan_params(str(rec.get("signature") or ""), rec.get("formals"))
        formals = list(rec.get("formals") or [])
        matched_ptr = False
        if (
            (_SCHEMA_INIT_NAME_RE.search(name) if trust_schema else _INIT_NAME_RE.search(name))
            and not (trust_schema and _DTOR_NAME_RE.search(name))
            and params
            and params[0]["kind"] == "ptr"
            and not _is_input(formals, 0)
        ):
            pointee = str(params[0].get("pointee") or "")
            # A `struct tag **` first parameter is an out-parameter constructor (`outparam_constructors`),
            # not an initializer of a struct object.
            if _is_record(pointee) and "*" not in pointee:
                cands.setdefault(pointee, set()).add(name)
                records[name] = rec
                matched_ptr = True
        if (
            trust_schema
            and not matched_ptr
            and _BY_VAL_BUILDER_NAME_RE.search(name)
            and not _DTOR_NAME_RE.search(name)
            and params is not None
        ):
            target = _byval_builder_target(rec)
            if target is not None:
                cands.setdefault(target, set()).add(name)
                records[name] = rec
    traced: dict[str, int] = {}  # each function the traces call, by the order of its first call
    for trace in traces or []:
        for c in trace:
            fn = c.get("fn")
            if isinstance(fn, str):
                traced.setdefault(fn, len(traced))

    def rank(target: str, n: str) -> tuple[Any, ...]:
        rec = records[n]
        params, _ = plan_params(str(rec.get("signature") or ""), rec.get("formals"))
        formals = list(rec.get("formals") or [])
        is_byval = trust_schema and _byval_builder_target(rec) == target
        start = 0 if is_byval else 1
        pairs = [i for i in range(start, len(params or [])) if _is_pair(params or [], i, formals)]
        parts = split_signature(str(rec.get("signature") or ""))
        if not trust_schema:
            return (
                not cluster_budget.in_cluster(n) if cluster_budget is not None else False,
                not any(_is_input(formals, i) for i in pairs),
                not pairs,
                traced.get(n, len(traced)),
                not re.search(r"_[Ii]nit$", n),
                len(parts[1]) if parts else 99,
                n,
            )
        len_ptrs = [i for i in range(start, len(params or [])) if _len_ptr_params(params or [], i, formals, rec)]
        has_input_pair = any(_is_input(formals, i) for i in pairs) or bool(len_ptrs)
        has_any_pair = bool(pairs) or bool(len_ptrs)
        sp = _schema_builder_param(rec, target, is_byval)
        has_schema_inst = sp is not None and bool(
            _lookup_schema_instances_raw(schema_globals or {}, sp[1], None, anon_tags)
        )
        return (
            not cluster_budget.in_cluster(n) if cluster_budget is not None else False,
            not has_input_pair,
            not has_any_pair,
            not has_schema_inst,
            traced.get(n, len(traced)),
            not re.search(r"_(?:[Ii]nit|from_buffer|begin)$", n),
            len(parts[1]) if parts else 99,
            n,
        )

    chosen: dict[str, str] = {}
    for t, names in cands.items():
        usable = [n for n in names if not _unusable_initializer(n, records[n])]
        if cluster_budget is not None:
            fitting: list[str] = []
            for n in sorted(usable):
                if cluster_budget.fits(n):
                    fitting.append(n)
                elif skipped_notes is not None:
                    skipped_notes.setdefault(t, []).append(
                        f"initializer {n} skipped: cross-cluster reach exceeds cluster limit"
                    )
            usable = fitting
        if usable:
            chosen[t] = min(usable, key=lambda n: rank(t, n))  # noqa: B023
    return chosen, cands, records


def _unusable_initializer(name: str, rec: dict) -> bool:
    """
    An initializer that leaves its object unusable for the call under test: one named for an error
    (`mpack_writer_init_error` flags the writer as failed, so every later call returns at once) or
    one that takes a `FILE *` (`mpack_writer_init_stdfile`: the harness has no stream to give it).
    """
    if _ERROR_WORD_RE.search(name):
        return True
    params, _ = plan_params(str(rec.get("signature") or ""), rec.get("formals"))
    return any(_STDIO_FILE_RE.search(str(p.get("pointee") or p.get("type") or "")) for p in params or [])


def handle_functions(
    functions: dict[str, dict], visible: set[str] | None
) -> tuple[
    dict[str, dict[int, str]], dict[str, str], dict[str, str], dict[str, set[str]], dict[str, dict], dict[str, str]
]:
    """
    Opaque handles among `functions` (the model's records the harness may call): (per function, the
    parameters that are handles; per handle type its constructor, its destructor, every function named
    like a destructor of it; the records of the constructors; per function, the handle type it returns). The types come from the layout probe
    (`visible`, a `Declared`): the model's signatures have typedefs expanded, so `scmp_filter_ctx` and
    any other `void *` look alike there. Without a probe nothing is a handle.

    A constructor is named like an initializer (`_INIT_NAME_RE`: `*_new`, `*_new_<kind>`, `*_create`,
    `*_init`, ...), returns the handle type, takes no handle parameter and no file-system path
    (`path_parameter`); other parameters are allowed (the harness fills them from the input). The fewest
    parameters win, then the name. A destructor is named like one and takes the handle alone; one
    named for freeing (`_FREEING_DTOR_RE`: libmodbus's `modbus_free`) wins over `close`, `cleanup`,
    `deinit` or `fini` (`modbus_close` only closes the socket), then the name. A `close` of a handle
    whose destructor frees runs before it (`handle_closers`).
    """
    protos = getattr(visible, "prototypes", None) or {}
    by_name: dict[str, dict] = {}
    for key, rec in functions.items():
        if isinstance(rec, dict) and not (rec.get("static") and not rec.get("header")):
            by_name.setdefault(str(rec.get("name") or key.split("#")[-1]), rec)
    handles: dict[str, dict[int, str]] = {}
    ctor_cands: dict[str, list[str]] = {}
    dtor_cands: dict[str, set[str]] = {}
    returns: dict[str, str] = {}
    for name, rec in by_name.items():
        proto = protos.get(name)
        params, _ = plan_params(str(rec.get("signature") or ""), rec.get("formals"))
        # A variadic function has no case (plan_params refuses it), so it takes no part here: no
        # handle parameters, and it is no constructor or destructor. One the model does not show as
        # variadic (a record without its formals) still lists one parameter more than the header
        # declares, for the rest: its declared parameters keep their handle types.
        if not isinstance(proto, dict) or params is None or len(proto.get("params") or []) > len(params):
            continue
        mine = {i: t for i, t in enumerate(proto["params"]) if t and params[i]["kind"] == "ptr"}
        if mine:
            handles[name] = mine
        ret = proto.get("ret")
        if ret:
            returns[name] = ret
        if ret and not mine and _INIT_NAME_RE.search(name) and not path_parameter(rec):
            ctor_cands.setdefault(ret, []).append(name)
        if len(params) == 1 and mine and _DTOR_NAME_RE.search(name):
            dtor_cands.setdefault(mine[0], set()).add(name)
    ctors = {t: min(names, key=lambda n: (len(protos[n]["params"]), n)) for t, names in ctor_cands.items()}
    dtors = {t: min(names, key=_dtor_rank) for t, names in dtor_cands.items()}
    return handles, ctors, dtors, dtor_cands, {n: by_name[n] for n in ctors.values()}, returns


def handle_constructor_candidates(
    functions: dict[str, dict], visible: set[str] | None
) -> tuple[dict[str, list[str]], dict[str, dict]]:
    """
    All candidate handle constructors per handle type and their model records (for backend-matched
    constructor selection under `FRAMAC_API_TRUST_SCHEMA`, without altering `handle_functions`'s
    return tuple).
    """
    protos = getattr(visible, "prototypes", None) or {}
    by_name: dict[str, dict] = {}
    for key, rec in functions.items():
        if isinstance(rec, dict) and not (rec.get("static") and not rec.get("header")):
            by_name.setdefault(str(rec.get("name") or key.split("#")[-1]), rec)
    ctor_cands: dict[str, list[str]] = {}
    ctor_recs: dict[str, dict] = {}
    for name, rec in by_name.items():
        proto = protos.get(name)
        params, _ = plan_params(str(rec.get("signature") or ""), rec.get("formals"))
        if not isinstance(proto, dict) or params is None or len(proto.get("params") or []) > len(params):
            continue
        mine = {i: t for i, t in enumerate(proto["params"]) if t and params[i]["kind"] == "ptr"}
        ret = proto.get("ret")
        if ret and not mine and _INIT_NAME_RE.search(name) and not path_parameter(rec):
            ctor_cands.setdefault(ret, []).append(name)
            ctor_recs[name] = rec
    return {t: sorted(ns) for t, ns in ctor_cands.items()}, ctor_recs


def handle_closers(dtors: dict[str, str], dtor_names: dict[str, set[str]], model_functions: dict) -> dict[str, str]:
    """
    Per handle type whose destructor is named for freeing, the other destructor-named function named
    `close` that runs before it (libmodbus: `modbus_close(ctx); modbus_free(ctx);`, else the socket a
    connect or listen opened leaks once per execution). Name-only: one that reaches `free` through the
    model's direct call sites frees the handle itself and is no closer (a double free the harness
    would make); an indirect call (libmodbus's `ctx->backend->close`) is not followed.
    """
    freeing = _reaching(model_functions, frozenset({"free"}))
    out: dict[str, str] = {}
    for t, d in dtors.items():
        if not _FREEING_DTOR_RE.search(d):
            continue
        cands = sorted(
            n
            for n in dtor_names.get(t, set())
            if n != d and _CLOSE_DTOR_RE.search(n) and not _FREEING_DTOR_RE.search(n) and n not in freeing
        )
        if cands:
            out[t] = cands[0]
    return out


def struct_freers(struct_dtor_names: dict[str, set[str]]) -> dict[str, str]:
    """Per struct type, its destructor named for freeing (`modbus_mapping_free`), the first name; others have none."""
    out: dict[str, str] = {}
    for t, names in struct_dtor_names.items():
        freeing = sorted(n for n in names if _FREEING_DTOR_RE.search(n))
        if freeing:
            out[t] = freeing[0]
    return out


def _callable_records(functions: dict[str, dict], visible: set[str] | None) -> dict[str, dict]:
    """The records a case may call, by name: no file-local `static`, a header one only when the probe saw it declared."""
    out: dict[str, dict] = {}
    for key, rec in functions.items():
        if not isinstance(rec, dict):
            continue
        name = str(rec.get("name") or key.split("#")[-1])
        if rec.get("static") and not rec.get("header"):
            continue
        if (rec.get("static") and visible is None) or (visible is not None and name not in visible):
            continue
        out.setdefault(name, rec)
    return out


def struct_owners(
    functions: dict[str, dict], visible: set[str] | None, structs: dict[str, dict]
) -> tuple[dict[str, str], dict[str, set[str]], dict[str, set[str]]]:
    """
    Rule G: per struct type `S`, the destructors that free an object of it and also take tables of
    function pointers (`_vtable_layout`): named for freeing (`_FREEING_DTOR_RE`), a non-const `S *`
    first, then only pointers to such tables (protobuf-c's `void X__free_unpacked(X *message,
    ProtobufCAllocator *allocator)`). Returns (the chosen one per type, the first name; every one;
    the table types they take). A one-parameter destructor is `struct_destructors`' and
    `struct_freers`', as before.
    """
    names: dict[str, set[str]] = {}
    tables: dict[str, set[str]] = {}
    for name, rec in _callable_records(functions, visible).items():
        if not _FREEING_DTOR_RE.search(name):
            continue
        params, _ = plan_params(str(rec.get("signature") or ""), rec.get("formals"))
        if not params or len(params) < 2 or params[0]["kind"] != "ptr":
            continue
        if _is_input(list(rec.get("formals") or []), 0):
            continue
        made = str(params[0].get("pointee") or "")
        if not _is_record(made) or "*" in made:
            continue
        kinds = [str(p.get("pointee") or "") for p in params[1:]]
        if not all(
            p["kind"] == "ptr" and _vtable_layout(structs.get(t)) for p, t in zip(params[1:], kinds, strict=True)
        ):
            continue
        names.setdefault(made, set()).add(name)
        tables.setdefault(made, set()).update(kinds)
    return {t: min(ns) for t, ns in names.items()}, names, tables


def struct_producers(
    functions: dict[str, dict],
    visible: set[str] | None,
    owners: dict[str, str],
    owner_tables: dict[str, set[str]],
    structs: dict[str, dict],
    allocating: set[str],
    const_returns: set[str],
) -> dict[str, list[str]]:
    """
    Rule G: per struct type with a destructor that takes tables (`struct_owners`), the functions that
    make an object it may free, best first: returning `S *` (no `const` pointee in the header), taking
    no `S *`, no file-system path, named like a constructor, a parser or an unpacker
    (`_PRODUCER_NAME_RE`: `X__unpack`), and either reaching an allocator through the model's call
    sites or taking a table of a type the destructor takes (the allocation goes through it, an
    indirect call the model does not follow). The name that shares most words with the destructor's
    comes first (`alert_message__unpack` for `alert_message__free_unpacked`), then the fewest
    parameters, then the name.
    """
    out: dict[str, list[str]] = {}
    callable_recs = _callable_records(functions, visible)
    for name, rec in callable_recs.items():
        ret = _return_type(rec)
        if not ret.endswith("*"):
            continue
        made = ret[:-1].strip()
        if made not in owners or not _PRODUCER_NAME_RE.search(name) or name in const_returns or path_parameter(rec):
            continue
        params, _ = plan_params(str(rec.get("signature") or ""), rec.get("formals"))
        if params is None or any(p["kind"] == "ptr" and str(p.get("pointee") or "") == made for p in params):
            continue
        takes = {str(p.get("pointee") or "") for p in params if p["kind"] == "ptr"}
        if name not in allocating and not (takes & owner_tables.get(made, set())):
            continue
        out.setdefault(made, []).append(name)

    def rank(made: str, n: str) -> tuple[int, int, str]:
        common = 0
        for a, b in zip(_words(owners[made]), _words(n), strict=False):
            if a != b:
                break
            common += 1
        parts = split_signature(str(callable_recs[n].get("signature") or ""))
        return (-common, len(parts[1]) if parts else 99, n)

    return {made: sorted(ns, key=lambda n: rank(made, n)) for made, ns in out.items()}  # noqa: B023


def outparam_constructors(
    functions: dict[str, dict],
    visible: set[str] | None,
    handles: dict[str, dict[int, str]],
    traces: list[list[dict]] | None = None,
) -> OutParamConstructors:
    """
    Constructors that write an opaque handle through an out-parameter (`H **`, the layout probe's
    `outs`, written by the call: a non-const pointer in the model's formals), as c-ares builds its
    handles: `ares_dns_record_create(ares_dns_record_t **, ...)`, `ares_init(ares_channel_t **)`,
    `ares_dns_parse(buf, len, flags, ares_dns_record_t **)`. A candidate is named like an initializer,
    a creator, a parser or an adder (`_OUT_CTOR_NAME_RE`), writes one handle, and takes at most one
    other handle, never one of the type it builds: that other handle is its parent, which owns the
    child (`ares_dns_record_rr_add(ares_dns_rr_t **, ares_dns_record_t *, ...)`). Per handle type the
    recorded traces decide (the candidate called first), else a candidate without a parent, the
    plainest name (an initializer's), the fewest parameters, then the name.
    """
    protos = getattr(visible, "prototypes", None) or {}
    out = OutParamConstructors()
    by_name: dict[str, dict] = {}
    for key, rec in functions.items():
        if isinstance(rec, dict) and not (rec.get("static") and not rec.get("header")):
            by_name.setdefault(str(rec.get("name") or key.split("#")[-1]), rec)
    cands: dict[str, list[str]] = {}
    for name, rec in by_name.items():
        proto = protos.get(name)
        params, _ = plan_params(str(rec.get("signature") or ""), rec.get("formals"))
        if not isinstance(proto, dict) or params is None or len(proto.get("params") or []) > len(params):
            continue
        formals = list(rec.get("formals") or [])
        written = {
            int(i): str(t)
            for i, t in (proto.get("outs") or {}).items()
            if t and int(i) < len(params) and params[int(i)]["kind"] == "ptr" and not _is_input(formals, int(i))
        }
        if not written:
            continue
        out.outs[name] = written
        takes = handles.get(name) or {}
        if len(written) != 1 or len(takes) > 1 or not _OUT_CTOR_NAME_RE.search(name):
            continue
        if path_parameter(rec):
            continue  # it would open a file the input names (path_parameter)
        ((_, htype),) = written.items()
        if htype in takes.values():
            continue  # a copy (`*_dup(dest, src)`) needs a handle of the type first
        cands.setdefault(htype, []).append(name)
        out.records[name] = rec

    def plainest(n: str) -> tuple[bool, bool, int, str]:
        parts = split_signature(str(by_name[n].get("signature") or ""))
        return (bool(handles.get(n)), not _INIT_NAME_RE.search(n), len(parts[1]) if parts else 99, n)

    chosen: dict[str, str] = {}
    for trace in traces or []:
        for c in trace:
            for htype, names in cands.items():
                if c.get("fn") in names and htype not in chosen:
                    chosen[htype] = str(c["fn"])
    for htype, names in cands.items():
        fn = chosen.get(htype) or min(names, key=plainest)
        out.ctors[htype] = (fn, next(iter(out.outs[fn])))
        out.names[htype] = set(names)
        takes = handles.get(fn) or {}
        if takes:
            out.parents[htype] = next(iter(takes.items()))
    out.records = {fn: out.records[fn] for fn, _ in out.ctors.values()}
    return out


def load_traces(path: Path = TRACES_JSONL) -> list[list[dict]]:
    """Recorded call sequences (seed_harvest.py record) of more than one call: one list per traced process."""
    from seed_harvest import load_traces as load_recorded

    traces = [[c for c in t if isinstance(c.get("fn"), str)] for t in load_recorded(path.parent)]
    return [t for t in traces if len(t) > 1]


def chains(trace: list[dict]) -> list[list[int]]:
    """
    The calls of one trace grouped by data flow: two calls are in one chain when they pass the same
    pointer (by address). Chains of one call are left out; the single cases cover them.
    """
    parent = list(range(len(trace)))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    first_by_addr: dict[str, int] = {}
    for k, call in enumerate(trace):
        for addr in (call.get("addrs") or {}).values():
            if not isinstance(addr, str) or addr in ("0", "-"):
                continue
            if addr in first_by_addr:
                parent[find(k)] = find(first_by_addr[addr])
            else:
                first_by_addr[addr] = k
    groups: dict[int, list[int]] = {}
    for k in range(len(trace)):
        groups.setdefault(find(k), []).append(k)
    return [g for g in groups.values() if len(g) > 1]


def _shared_size(
    trace: list[dict],
    chain: list[int],
    records: dict[str, dict],
    addr: str,
    api: ApiInfo | None = None,
) -> int:
    """
    The size of a buffer shared by the calls of a chain: the largest the model gives any of its uses,
    0 (a spare buffer) when no use has one or a use is the lone output of a variable-length call. The
    bytes the trace recorded are not a size: they are what one run passed, often less than the object.
    """
    sizes: list[int] = []
    for j in chain:
        fn = trace[j]["fn"]
        rec = records.get(fn) or (api.records.get(fn) if api is not None and api.trust_schema else None) or {}
        params, _ = plan_params(str(rec.get("signature") or ""), rec.get("formals"))
        formals = list(rec.get("formals") or [])
        for i_s, a in (trace[j].get("addrs") or {}).items():
            if a != addr:
                continue
            i = int(i_s)
            if (
                params
                and i < len(params)
                and _lone_output(params, formals, i)
                and _variable_length(params, formals, rec, {})
            ):
                return 0
            sizes.append(param_size(rec, i) or 0)
    return max(sizes, default=0)
