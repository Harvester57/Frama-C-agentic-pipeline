#!/usr/bin/env python3
"""
A harness for a module's whole API, built from the Phase 0 model (scripts/generate_harness.py --api).

A pinned or hand-written harness drives the entry points someone chose; the rest of the API is never
fuzzed. This one gives every API entry point of the module's scope a dispatch case (the first input
byte selects it), with arguments built from the model's signature of each function:

  - a scalar, an enum, or a struct by value without pointers: read from the input
    (`memcpy(&a, FRAMAC_FUZZ_COPY(fuzz_buf, fuzz_off), sizeof a)`: the input, or in `eva_main` an
    initialized shadow of it, see templates/harness_dual.c.template);
  - a struct by value with pointers (a `{ptr, len}` slice such as QCBOR's `UsefulBufC`): never read
    from the input as a whole, so no input byte becomes a pointer. Its layout comes from the target's
    headers (`probe_layouts`: clang's AST of the harness). Each (pointer, length) field pair gets
    generator-owned storage: an input pair (`const` pointee) takes the rest of the input when it is
    still free, else a `PAIR_BYTES` buffer read from the input; an output pair a zeroed spare buffer;
    the length is read from the input and clamped to that storage. Another pointer field points to a
    zeroed spare buffer, a function pointer stays NULL (a table of function pointers is rule G's,
    below), every other field is read from the input. A struct whose layout is unknown is zeroed, and
    the case's `notes` say why;
  - a byte pointer followed by a length (a `(buf, len)` pair: an unsigned integer, or a signed one
    whose formal name says length, never an enum): the first input pair gets the rest of the input
    itself, so a read past it is caught; an output pair gets a spare buffer and a length read from
    the input, clamped to the buffer. A length-named integer before a `const` byte pointer it counts
    (`X__unpack(allocator, size_t len, const uint8_t *data)`, `_len_ptr_params`) is bound the same way;
  - pointers to non-byte elements followed by their count (`const char *strings[], size_t count`;
    `const char *keys[], bool found[], size_t count`; `mpack_node_data_t *node_pool, size_t
    node_pool_count`; `_array_count`: the count's formal name says count, or length or size when no
    array points to a struct): each array gets ARRAY_ELEMENTS valid elements (an array of byte
    strings distinct NUL-terminated strings, other pointers NULL, scalars and structs zeroed with
    element 0 read from the input as one object would be), and the count, still read from the input,
    is mapped into 1..ARRAY_ELEMENTS (never 0: mpack asserts `count != 0`). A single object passed
    for such an array was read past for any count above 1 (mpack run-3, `mpack_expect_enum`);
  - a byte pointer with a size the call sites in the code base agree on (`param_sizes` in the model,
    step "call-site sizes"): a buffer of exactly that size (the largest), read from the input when it
    is an input (a `const` pointee), else zeroed. An input byte array whose call sites pass several
    sizes, with no length after it, is ended by a terminator (QCBOR's `QCBOR_TYPE_NONE`-terminated
    type lists): its last byte is set to 0 after the input fills it. An array of wider scalars of that
    shape is left as read (its sentinel value is not known) and the case's `notes` say so;
  - a byte pointer without a known size: a zeroed spare buffer (`2 * MAX_INPUT_SIZE + 1024` bytes), so
    an unknown contract does not read as a target bug; a `const char *` alone takes the rest of the
    input as a NUL-terminated string;
  - a pointer to a non-byte scalar without a known size or count (`_scalar_array`): ARRAY_ELEMENTS
    zeroed elements, element 0 read from the input as one object would be (libmodbus run-1:
    `modbus_get_float_abcd(const uint16_t *src)` reads `src[0]` and `src[1]`). A call that also takes a
    count or an index of such buffers (`_indexed_scalars`: named like a count, `nb` included, or
    `idx`/`index`/`offset`/`pos`) and no (buffer, length) pair gets spare buffers' worth of elements,
    and each count or index is kept within half of the smallest such buffer (`_index_rules`:
    `modbus_set_bits_from_bytes(dest, idx, nb_bits, tab_byte)`, `modbus_read_bits(ctx, addr, nb, dest)`);
  - a pointer to a struct the unit has an initializer for (a function of the unit, also from another
    cluster than the module's, named like `*_Init`, `*_init`, `*Init*`, `*_new`, `*_create` whose
    first parameter is a non-const pointer to that struct; never an error or `FILE *` one, else first
    one reading a (buffer, length) pair, see `initializers`): one object, initialized by that call
    before the call under test (its own arguments built by the same rules; the case's `inits` name
    it). An initializer or destructor from outside the module's scope is in the sidecar's
    `api_helpers` (`case_helpers`), which the reach gate counts as no root of the module. The
    initializer's own case does not call it first. After the call under test the object is released
    with the struct's destructor when the unit has one (a function of the unit named like a
    destructor whose one parameter is a non-const pointer to that struct, `struct_destructors`):
    `mpack_writer_init_growable` mallocs and `mpack_writer_init_filename` opens a file, and a case run
    millions of times must not keep either. The initializer's own case releases its object the same
    way; the destructor's own case does not release twice. The release reads no input: the layout
    does not change;
  - a byte-string parameter named like a file-system path (`filename`, `file_name`, `fname`, `path`,
    `pathname`, `filePath`, `dirname`; `path_parameter`): the function is skipped with the reason,
    and is never chosen as an initializer or constructor. A path read from the input makes the
    target open or create a file the fuzzer names, anywhere the sandbox user can write (the run
    directory included), on every execution;
  - an opaque handle (a typedef of `void *`, or a pointer to a struct the headers only declare, as
    the layout probe saw the parameter written): the result of the API's constructor for that type
    (a function named like an initializer that returns it), released after the call under test with
    the API's destructor (a function of that one parameter named like `*_release`, `*_free`,
    `*_destroy`); a call under test that returns a handle has its result released the same way. A
    zeroed byte buffer is no such object: it is not aligned for the struct behind
    the handle and fails the target's own validity checks. Built only when the call takes one handle
    of the type and both functions are known; otherwise, and without a probe, the parameter is a
    byte pointer as below and the case's `notes` say why. When no constructor returns the handle, an
    out-parameter constructor builds it (`outparam_constructors`: `ares_dns_record_create(H **, ...)`
    writes `H *h = NULL` through `&h`; the call runs only on a non-NULL `h`), and a child handle with
    no destructor is added to a parent built first, which is released after the call
    (`ares_dns_record_rr_add(ares_dns_rr_t **, ares_dns_record_t *, ...)`). A pointer to a struct the
    headers only declare is never declared as an object (it would not compile): with no constructor,
    no destructor, or two such handles in one call the function is skipped with the reason;
  - a pointer to another scalar or struct: one object (an output, or read from the input when `const`
    and the struct has no pointers; zeroed otherwise). A pointer to an anonymous enum (the model's
    `enum __anonenum_ares_dns_class_t_7 *` for c-ares's `typedef enum { ... } ares_dns_class_t`)
    declares its object through the header's typedef, as the layout probe saw the parameter written
    (`enum_pointer_spellings`); with no typedef name the function is skipped. A pointer to an
    anonymous struct or union (the model's `struct __anonstruct_ngx_str_t_13 *` for nginx's
    `typedef struct { size_t len; u_char *data; } ngx_str_t`) declares and casts its object through
    the header's typedef (`anon_record_tags`, from the parameters the layout probe saw written
    through it) and is laid out, initialized, filled and released as a named struct of its shape;
    with no typedef name (a struct declared in a parameter list) the function is skipped, and so is a
    typedef the harness's headers do not declare. A length field before a byte pointer (`{len,
    data}`) is paired with it as a (pointer, length) pair is; one before a pointer to wider elements
    (GMP's `{_mp_alloc, _mp_size, _mp_d}`) stays 0. A pointer to a qualified pointer (c-ares's
    `const char **name`, which the model spells `char **`) is cast and its object declared as the
    header writes it (`qualified_pointer_spellings`: `const char *c0a2[1]`, `(const char **)c0a2`),
    so the call keeps the nested `const` the compiler checks;
  - a function pointer: a callback stub of its prototype (`callback_stub`, defined after the headers:
    it writes nothing and returns the zero value of its type), when the layout probe spelled the
    prototype from the headers' own typedefs (`callback_prototypes`); else NULL. Either way the case's
    `notes` say which. A function pointer inside a struct stays NULL, except in a table of them;
  - a pointer to a table of function pointers (rule G, `_vtable_layout`: function pointers make at
    least half of its fields, as protobuf-c's `ProtobufCAllocator` and `ProtobufCBuffer`): NULL when a
    doc comment of the headers says NULL selects a default for that type (`null_default_records`),
    else an object of harness functions (`_table_stub`: malloc/calloc/realloc/free wrappers in an
    allocator, no-op stubs otherwise), else the function is skipped with the reason. Never zeroed:
    the callee calls through it. A destructor named for freeing that also takes such tables
    (`struct_owners`: `X__free_unpacked(X *, ProtobufCAllocator *)`) gets only what its producer
    returned in the same case (`struct_producers`: `X *m = X__unpack(...)`, the call under test run
    when `m` is not NULL), and is skipped when no function of the unit produces one; the producer's
    own case frees its result with it;
  - argument domains (mpack run-4, `_domain_rules`, `_realloc_like`, `_owned_result`): a value read
    from the input that breaks a documented precondition is normalized after the read, and only
    then, so slots and seeds do not move: (min, max) bounds ordered, and a lone bound an inline
    wrapper forwards to such a range with a literal other bound kept past it (A, `bound_forwards`); a NUL-terminated output's
    capacity and a limit setter's `max_*` at least 1 (B); an initializer's (buffer, size, count)
    count at most the size (C); an enum by value one of its declared constants (D, from the probe);
    a realloc-like call given a harness malloc (E); a heap result or `char **` output the caller
    owns freed (F); tables of function pointers and the objects their destructors free (G, above).
    Each restriction is in the case's `notes`.

Recorded call sequences (seed_harvest.py traces) add sequence cases: the calls of one traced chain in
order, the buffers they share passed between them, so a later call sees what an earlier one produced
(a key pair before the box that uses it). A handle type with a constructor and a destructor gets one
synthesized lifecycle case (`lifecycle_case`; a recorded chain passes a shared handle as a zeroed
buffer, so it does not stand in for one): build the
handle, make up to LIFECYCLE_MAX_CALLS calls on it, each chosen by an input byte among the functions
taking it, then release it, so use after free, double free and call after error stay reachable. Both
kinds share the MAX_SEQUENCE_CASES cap, recorded chains first.

A variadic function (a signature ending in `...`, or a last formal named `__va_params`) has no
signature for the arguments after the fixed ones. It is called the way the target's own programs
call it (`variadic_case`; the call sites come from scripts/variadic_calls.py, which reads the tests
and examples with clang): one case, kind `variadic`, per distinct (format, objects) of its call
sites with a literal format, at most MAX_VARIADIC_CASES per function, after the single cases. The
format (the last fixed parameter, `const char *`) is that call site's literal, never input bytes;
each argument after it is a zeroed object of exactly the call site's type and size, on the stack
(`char value[80]` passed by name, `struct minmea_float` passed by address), so a write past it is
caught at its real size; the other fixed parameters follow the rules above, and the first `const`
byte pointer among them takes the rest of the input as a NUL-terminated string. A call site whose
case is left out (over the cap, a type the harness cannot name, a case the compiler refuses) goes to
the sidecar's `api_variadic_dropped` with the reason.

Hand-written cases (`--api --dispatch-case '<stmts>'`, for a function the generator skipped) come last,
in the same switch: their layout is `{kind: custom, calls: [], slots: [], rest: null}`, so the seed
writers make nothing for them, and a later `--api` run without the flag keeps them.

The layout of every case (which input bytes feed which argument) goes to the sidecar as `api_cases`,
which seed_harvest.py write reads to turn recorded calls (and, for a `variadic` case, the literal
data of its call sites) into seeds for each case. Functions the generator cannot call (static, a
variadic function with no usable call site, an anonymous struct by value, a pointer to an
anonymous struct, union or enum the headers name no typedef for, a case the compiler
refuses, with the compiler's first error) go to `api_skipped` with the reason, and the reach gate
reports an entry point the harness does not call directly as a gap. A variadic function leaves
`api_skipped` once one of its cases is in the harness.
"""

import copy  # noqa: F401
import json  # noqa: F401
import math  # noqa: F401
import re  # noqa: F401
import shutil  # noqa: F401
import struct  # noqa: F401
import subprocess  # noqa: F401
import sys
from collections.abc import Callable, Collection, Mapping, Sequence  # noqa: F401
from dataclasses import dataclass, field  # noqa: F401
from pathlib import Path, PurePosixPath  # noqa: F401
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from api_harness_analysis import (  # noqa: E402, F401
    _allocating_field,
    _anon_record_spelling,
    _array_count,
    _array_element,
    _byval_builder_target,
    _callable_records,
    _constructible,
    _domain_rules,
    _flow_cluster_budget,
    _free_byte_ptr_like,
    _index_rules,
    _indexed_scalars,
    _is_caller_storage_len_field,
    _is_caller_storage_pair,
    _is_nonconst_input_buf,
    _is_nullable_allocator_param,
    _is_record,
    _is_refcount_without_producer,
    _is_trusted_cstring,
    _is_writable_byte_ptr_field,
    _layout_why,
    _len_before_ptr,
    _len_field,
    _len_ptr_pair,
    _len_ptr_params,
    _lookup_schema_instances,
    _lookup_schema_instances_raw,
    _match_tm_ref,
    _merge_global_variables,
    _model_record,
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
    _resolve_threat_model,
    _respell_anon_records,
    _respell_enum_pointers,
    _respell_qualified_pointers,
    _return_type,
    _scalar_array,
    _schema_builder_param,
    _schema_instances_index,
    _schema_rank_key,
    _shared_size,
    _spell_params,
    _strip_builder_pair_sizes,
    _struct_claims_rest,
    _table_arg,
    _table_stub,
    _table_type,
    _target_claims_rest,
    _trusted_string_arg,
    _unspelled_anon_record,
    _unusable_initializer,
    _variable_length,
    _vtable_layout,
    _writable_buffer_struct_fields,
    anon_record_tags,
    builder_metadata,
    chains,
    handle_closers,
    handle_constructor_candidates,
    handle_functions,
    initializers,
    load_traces,
    outparam_constructors,
    path_parameter,
    plan_params,
    recorded_input_buffers,
    recorded_scalars,
    recorded_strings,
    struct_destructors,
    struct_freers,
    struct_owners,
    struct_producers,
)
from api_harness_bind import (  # noqa: E402, F401
    _array_args,
    _array_object,
    _bind_call,
    _bind_secondary_rest_buf,
    _choose_handle_ctor,
    _construct,
    _fill_fields,
    _handle_call,
    _handle_release,
    _init_bsd_queues,
    _init_call,
    _made_struct,
    _owner_release,
    _produced_object,
    _produced_struct,
    _single_cases_for_entry,
    _struct_release,
    _struct_value,
    single_case,
    variadic_case,
    variadic_cases,
)
from api_harness_probe import (  # noqa: E402, F401
    Declared,
    _anon_record_nodes,
    _apply_const_pointee,
    _callback_prototype,
    _callee_names,
    _comment_text,
    _decl_ref,
    _drop_trailing_qualifiers,
    _dropped_variadic,
    _enum_ref,
    _flag_enum,
    _HeadersBroken,
    _literal,
    _no_error_limit,
    _number,
    _param_ref,
    _pointed_record,
    _reaching,
    _says_null_default,
    _split_top,
    _strict_case_flags,
    _strip_expr,
    _stub_errors_only,
    _synth_proto_errors,
    _typedef_spellings,
    _walk_records,
    allocating_functions,
    anon_record_pointers,
    bound_forwards,
    callback_prototypes,
    callback_stub,
    capture_headers,
    case_helpers,
    const_returns,
    enum_pointer_spellings,
    handle_prototypes,
    header_attempts,
    header_declares,
    limit_parameters,
    no_header_warning,
    null_default_records,
    param_enums,
    previous_custom_cases,
    probe_cases,
    probe_layouts,
    qualified_pointer_spellings,
    record_layouts,
    schema_externs_used,
    stubs_used,
    synth_protos_used,
    synthesize_extern_prototype,
)
from api_harness_stateful import (  # noqa: E402, F401
    _best_opener,
    _bind_recorded_setup_call,
    _can_bind_recorded_setup_call,
    _closer_word,
    _compress_prefix,
    _context_segments,
    _context_type,
    _freeing_global_teardowns,
    _global_pointer_ownership,
    _global_setup_plan,
    _global_setup_prefix,
    _global_state_flow,
    _global_teardowns,
    _input_of,
    _is_global_additive_name,
    _is_global_init_name,
    _is_global_setup_name,
    _is_global_teardown_name,
    _is_opener,
    _is_pointer_free_setup_struct,
    _lifecycle_case,
    _reach,
    _recorded_arg_bytes,
    _scope_noun,
    _sequence_case,
    _sequence_configurator_records,
    _setup_call_arg_key,
    lifecycle_case,
    lifecycle_methods,
    sequence_case,
    stateful_prefixes,
)
from api_harness_types import (  # noqa: E402, F401
    _ALIAS_DEFINE_RE,
    _ANON_ENUM_RE,
    _ANON_RECORD_RE,
    _ANON_TAG_RE,
    _ARRAY_COUNT_RE,
    _ARRAY_LEN_RE,
    _ARRAY_RE,
    _BORROWED_OUT_WORDS,
    _BY_VAL_BUILDER_NAME_RE,
    _BYTE_POINTEES,
    _CANCEL_WORDS,
    _CASE_LINE_RE,
    _CLOSE_DTOR_RE,
    _CLOSER_WORDS,
    _CSTR_WORDS,
    _CTOR_BOILERPLATE_WORDS,
    _CURSOR_OUT_WORDS,
    _DEFAULT_WORD_RE,
    _DTOR_NAME_RE,
    _ERR_LINE_RE,
    _ERROR_OPTION_RE,
    _ERROR_WORD_RE,
    _FN_POINTER_TYPE_RE,
    _FN_TYPE_RE,
    _FREEING_DTOR_RE,
    _GLOBAL_ADDITIVE_WORDS,
    _GLOBAL_INIT_WORDS,
    _GLOBAL_SETUP_WORDS,
    _GLOBAL_TEARDOWN_WORDS,
    _HEAP_SIZE_PROBERS,
    _IDENT_RE,
    _IN_BUF_WORDS,
    _INDEX_WORDS,
    _INIT_NAME_RE,
    _LIMIT_SETTER_RE,
    _NAME_WORD_RE,
    _NOT_NULL_RE,
    _NULL_WORD_RE,
    _NULLABLE_ALLOCATOR_NAMES,
    _OBJECT_ARRAY_RE,
    _OBJECT_BASE_RE,
    _OPENER_WORDS,
    _OUT_BUF_WORDS,
    _OUT_CTOR_NAME_RE,
    _OWNED_BYTE_RET_TYPES,
    _OWNED_OUT_WORDS,
    _OWNED_PRODUCER_WORDS,
    _OWNED_RESULT_WORDS,
    _PATH_WORD_PAIRS,
    _PATH_WORDS,
    _PLAIN_TYPE_RE,
    _POINTER_RE,
    _PRODUCER_NAME_RE,
    _PROMOTED_WARNING,
    _RANGE_WORDS,
    _REALLOC_NAME_RE,
    _REALLOC_USED_WORDS,
    _RECORD_TYPE_RE,
    _REFCOUNT_NAME_RE,
    _RESERVED_REST,
    _SCALAR_MAX_POS,
    _SCALAR_SPELLING_RE,
    _SCHEMA_INIT_NAME_RE,
    _SCOPE_WORDS,
    _STDIO_FILE_RE,
    _STUB_NAME_RE,
    _SYNTH_PROTO_LINE_RE,
    _TABLE_ALLOC_WORDS,
    _TABLE_CALLOC_WORDS,
    _TABLE_FREE_WORDS,
    _TABLE_REALLOC_WORDS,
    _TAG_USE_RE,
    _TRAILING_QUALIFIER_RE,
    _TRANSPARENT_EXPRS,
    _TRIPLE_COUNT_WORDS,
    _TRIPLE_SIZE_WORDS,
    _UNDECLARED_FN_RE,
    _UNNAMED_RECORD_RE,
    _UNSUPPORTED_ATTRS,
    ALLOCATORS,
    ARRAY_ELEMENTS,
    ARRAY_STRING_BYTES,
    ARRAY_STRINGS,
    BYTE_BUFFER_ALIGN,
    CALLBACK_STUB_MARKER,
    CALLER_STORAGE_NOTE,
    CUSTOM_KIND,
    FUZZ_COPY,
    GLOBAL_SETUP_MAX_PREFIX,
    HEADER_NOT_VISIBLE,
    HEADER_VARIADIC,
    LIFECYCLE_MAX_CALLS,
    LIFECYCLE_MAX_METHODS,
    MAX_CASES,
    MAX_DIAGNOSTIC_CHARS,
    MAX_HANDLE_DEPTH,
    MAX_RECORDED_SCALARS,
    MAX_SCHEMA_INSTANCES,
    MAX_SEQUENCE_CASES,
    MAX_VARIADIC_CASES,
    MODEL_JSON,
    NO_ATTACKER_DATA_REASON,
    NO_VARIADIC_SITE,
    PAIR_BYTES,
    PATH_SKIP_REASON,
    POINTER_BYTES,
    REALLOC_OLD_BYTES,
    REFCOUNT_EXEMPT_REASON,
    SCALAR_BYTES,
    STATE_FEED_CALLS,
    STATE_MAX_CASES,
    STATE_MAX_PREFIX,
    STATE_REACH_DEPTH,
    STATIC_NOT_CALLABLE_REASON,
    STRING_SLOT_BYTES,
    SYNTH_PROTO_MARKER,
    TRACES_JSONL,
    TRUSTED_PARAM_NO_INSTANCE_FMT,
    TRUSTED_STRING_DEFAULT,
    TRUSTED_STRING_MAX_BYTES,
    VARIADIC_KIND,
    ApiHarnessError,
    ApiInfo,
    HeaderAttempt,
    OutParamConstructors,
    _AutoExempt,
    _bsd_queue_head_fields,
    _byte_buffer,
    _can_copy_sequence_rest,
    _Case,
    _CaseError,
    _charlike,
    _ClusterInitBudget,
    _DeclError,
    _dtor_rank,
    _EntryTrust,
    _is_buf_len_ptr_pair,
    _is_input,
    _is_pair,
    _is_path_name,
    _len_cap_expr,
    _lone_output,
    _name,
    _object_decl,
    _range_partner,
    _rest_len_post,
    _sentinel_sized,
    _single_record_pointee,
    _sizes_text,
    _spelled,
    _storage,
    _Unbuildable,
    _words,
    c_string_literal,
    param_size,
    spare_bytes,
    still_skipped,
)
from framac_common import load_json_optional  # noqa: E402, F401
from generate_harness import DISPATCH_MAX_CASES_WIDE  # noqa: E402, F401
from seed_harvest import (  # noqa: E402, F401
    _CHAR_POINTEES,
    _LEN_NAME_RE,
    _QUALIFIERS_RE,
    _norm_type,
    classify_type,
    is_length,
    is_length_ptr,
    is_variadic,
    split_signature,
)


def plan(
    dag: dict,
    model: dict,
    module: str,
    unit: str | None,
    max_input_size: int,
    traces: list[list[dict]] | None = None,
    scope_files: list[str] | None = None,
    struct_layouts: dict[str, dict] | None = None,
    visible: set[str] | None = None,
    reserve: int = 0,
    callback_stubs: bool = True,
    variadic: dict[str, list[dict]] | None = None,
    *,
    global_variables: dict[str, dict] | None = None,
    trust: dict[str, Any] | None = None,
    trust_schema: bool | None = None,
    probe_telemetry: bool | None = None,
) -> dict[str, Any]:
    """
    The cases of a module's API harness: {entries, cases, layouts, skipped, stubs, variadic_dropped}.
    `scope_files` (the sidecar's) give a sub-module that is neither a lexer module nor a cluster its
    scope. `struct_layouts` and `visible` come from `probe_layouts` (None: no probe ran). `reserve`
    selectors are left free for the hand-written cases `generate` appends. `stubs` maps each callback
    stub a case passes for a function pointer (`visible.callbacks`, unless `callback_stubs` is False)
    to its file-scope definition. `variadic` gives each variadic function's harvested call sites
    (`variadic_calls.load_cases`): its cases come after the single ones, and it is skipped only when
    it has none. `variadic_dropped` lists the call sites that made no case, with the reason.
    An entry point defined in a public header (`static`, `header`: the model's `header_api`) gets a
    single case when `visible` has it, after every other generated case but the stateful ones (so the
    cases of the global entry points keep their selectors, and these go over the case limit before
    them); without the probe it is skipped as `HEADER_NOT_VISIBLE`. The stateful cases
    (`stateful_prefixes`) come last and go over the case limit first: every entry point keeps its
    single case.
    """
    effective_trust_schema = True if trust_schema is None else bool(trust_schema)
    effective_probe_telemetry = True if probe_telemetry is None else bool(probe_telemetry)
    max_cases = max(0, MAX_CASES - reserve)
    from module_map import ModuleMap

    sidecar: dict[str, Any] = {
        **({"unit": unit} if unit else {}),
        **({"scope_files": scope_files} if scope_files else {}),
    }
    mm = ModuleMap(dag, {module: sidecar} if sidecar else {})
    entries = mm.scope_entry_points(module)
    if not entries:
        info = (dag.get("modules") or {}).get(module) or {}
        entries = [e for e in info.get("candidate_entry_points") or [] if isinstance(e, str)]
    functions = dag.get("functions") or {}
    spare = spare_bytes(max_input_size)
    cases: list[str] = []
    layouts: list[dict] = []
    skipped: dict[str, str] = {}
    auto_exempt: dict[str, str] = {}
    schema_sources: set[str] = set()
    records: dict[str, dict] = {}
    names: list[str] = []
    variadic_made: list[tuple[str, dict]] = []
    dropped: list[dict] = []
    # Anonymous structs and unions the headers name by a typedef (nginx's `ngx_str_t`): a function
    # pointing to one no typedef names has no case, so it builds no object for another case either.
    anon_tags = anon_record_tags(model.get("functions") or {}, visible)
    # Initializers: the module's callable entry points, and header functions the harness sees.
    entry_names = {str((functions.get(k) or {}).get("name") or k.split("#")[-1]) for k in entries}
    init_pool = {
        k: rec
        for k, rec in (model.get("functions") or {}).items()
        if isinstance(rec, dict)
        and (str(rec.get("name") or k.split("#")[-1]) in entry_names or (rec.get("static") and rec.get("header")))
        and not _unspelled_anon_record(rec, anon_tags)
    }
    handles, ctors, dtors, dtor_names, ctor_records, returns = handle_functions(init_pool, visible)
    ctor_cands: dict[str, list[str]] = {}
    all_ctor_records: dict[str, dict] = {}
    if effective_trust_schema:
        ctor_cands, all_ctor_records = handle_constructor_candidates(init_pool, visible)
    outp = outparam_constructors(init_pool, visible, handles, traces)
    # Initializers and destructors of struct objects may lie outside the scope: mpack's
    # mpack_writer_init and mpack_writer_destroy are in other clusters than most of the writer API
    # (mpack run-3: every mpack_writer_2 case passed an all-zero writer). Any function of the unit
    # counts; the harness's sources take in the unit of every function a case names
    # (generate_harness._merge_dag_harness_sources).
    unit_rec = mm.unit_record(module)
    unit_names = {
        str((functions.get(k) or {}).get("name") or str(k).split("#")[-1]) for k in unit_rec.get("functions") or []
    } | entry_names
    unit_pool = {
        k: rec
        for k, rec in (model.get("functions") or {}).items()
        if isinstance(rec, dict)
        and (str(rec.get("name") or k.split("#")[-1]) in unit_names or (rec.get("static") and rec.get("header")))
        and not _unspelled_anon_record(rec, anon_tags)
    }
    resolved_unit = unit or (unit_rec.get("unit") if isinstance(unit_rec.get("unit"), str) else None)
    unit_links: list[str] = []
    if resolved_unit:
        u_model = (model.get("units") or {}).get(resolved_unit) or {}
        if isinstance(u_model, dict):
            unit_links = [str(x) for x in u_model.get("links") or [] if x]
    tm_active = False
    entry_trust_map: dict[str, _EntryTrust] = {}
    schema_globals: dict[str, list[dict[str, Any]]] = {}
    merged_globals: dict[str, dict[str, Any]] = {}
    if effective_trust_schema:
        tm_active, entry_trust_map = _resolve_threat_model(dag, model, trust=trust, unit=resolved_unit)
        merged_globals = _merge_global_variables(model, dag, global_variables)
        schema_globals = _schema_instances_index(
            merged_globals, unit=resolved_unit, unit_links=unit_links, anon_tags=anon_tags
        )
    cluster_budget = _flow_cluster_budget(dag, module)
    init_skip_notes: dict[str, list[str]] = {}
    inits, candidates, init_records = initializers(
        unit_pool,
        traces,
        visible,
        cluster_budget=cluster_budget,
        skipped_notes=init_skip_notes,
        trust_schema=effective_trust_schema,
        schema_globals=schema_globals if effective_trust_schema else None,
        anon_tags=anon_tags if effective_trust_schema else None,
    )
    byval_inits: set[str] = set()
    schema_inits: dict[str, tuple[int, str]] = {}
    if effective_trust_schema:
        byval_inits, schema_inits = builder_metadata(inits, init_records)
    struct_dtors, struct_dtor_names = struct_destructors(unit_pool, visible, cluster_budget=cluster_budget)
    freers = struct_freers(struct_dtor_names)
    if cluster_budget is not None:
        freers = {t: fn for t, fn in freers.items() if cluster_budget.fits(fn)}
    helper_pool = (set(inits.values()) | set(struct_dtors.values()) | set(freers.values())) - entry_names
    # A constructor that returns the handle keeps its place; out-parameter ones fill the other types.
    out_ctors = {t: c for t, c in outp.ctors.items() if t not in ctors}
    structs = dict(struct_layouts or {})
    # The typedef's layout under the model's tag too: a case looks an object up by the model's type.
    structs.update({tag: structs[n] for tag, n in anon_tags.items() if n in structs})
    # Rule G: destructors that take tables of function pointers, and the producers of what they free.
    allocating = allocating_functions(model.get("functions") or {})
    const_rets: set[str] = set(getattr(visible, "const_returns", None) or ())
    owners, owner_names, owner_tables = struct_owners(unit_pool, visible, structs)
    producers = struct_producers(unit_pool, visible, owners, owner_tables, structs, allocating, const_rets)
    if cluster_budget is not None:
        # As the freers above: a helper from another cluster only within the cluster's limits. A
        # destructor whose producers all fall out is skipped; a producer whose destructor does is not freed.
        owners = {t: fn for t, fn in owners.items() if cluster_budget.fits(fn)}
        producers = {t: kept for t, ns in producers.items() if (kept := [n for n in ns if cluster_budget.fits(n)])}
    callable_recs = _callable_records(unit_pool, visible)
    g_names = set(owners.values()) | {ns[0] for ns in producers.values()}
    helper_pool |= g_names - entry_names
    model_fns = model.get("functions") or {}
    trans_writes: dict[str, set[str]] = {}
    trans_refs: dict[str, set[str]] = {}
    if effective_trust_schema and (traces or merged_globals):
        trans_writes, trans_refs = _global_state_flow(model_fns)
    global_td = (
        _global_teardowns(callable_recs, traces, trans_writes) if (effective_trust_schema and trans_writes) else {}
    )
    freeing_fns = _reaching(model_fns, frozenset({"free"}))
    if effective_trust_schema and trans_writes and merged_globals:
        for fn, td in _freeing_global_teardowns(callable_recs, merged_globals, trans_writes, freeing_fns).items():
            global_td.setdefault(fn, td)
    global_freed_ptrs, global_retained_ptrs, global_types_known = (
        _global_pointer_ownership(merged_globals, trans_writes, global_td, freeing_fns, anon_tags)
        if (effective_trust_schema and trans_writes)
        else ({}, {}, set())
    )
    helper_pool |= set(global_td.values()) - entry_names
    api = ApiInfo(
        structs=structs,
        probed=struct_layouts is not None,
        inits=inits,
        candidates=candidates,
        records={
            **{n: callable_recs[n] for n in g_names},
            **{n: callable_recs[n] for n in set(global_td.values()) if n in callable_recs},
            **init_records,
            **all_ctor_records,
            **ctor_records,
            **{c[0]: outp.records[c[0]] for c in out_ctors.values()},
        },
        handles=handles,
        ctors=ctors,
        dtors=dtors,
        dtor_names=dtor_names,
        closers=handle_closers(dtors, dtor_names, model_fns),
        returns=returns,
        outs=outp.outs,
        out_ctors=out_ctors,
        out_ctor_names=outp.names,
        parents={t: p for t, p in outp.parents.items() if t in out_ctors},
        callbacks=dict(getattr(visible, "callbacks", None) or {}) if callback_stubs else {},
        enum_ptrs=dict(getattr(visible, "enum_pointers", None) or {}),
        qual_ptrs=dict(getattr(visible, "qualified_pointers", None) or {}),
        anon_tags=anon_tags,
        struct_dtors=struct_dtors,
        struct_dtor_names=struct_dtor_names,
        struct_freers=freers,
        enum_params=dict(getattr(visible, "enum_params", None) or {}),
        const_returns=const_rets,
        allocating=allocating,
        limits=limit_parameters(model_fns),
        init_skip_notes=init_skip_notes,
        bounds=dict(getattr(visible, "bound_forwards", None) or {}),
        null_defaults=set(getattr(visible, "null_defaults", None) or ()),
        pointer_free_records=set(getattr(visible, "pointer_free_records", None) or ()),
        table_stubs=callback_stubs,
        owners=owners,
        owner_names=owner_names,
        owner_tables=owner_tables,
        producers=producers,
        trust_schema=effective_trust_schema,
        ctor_cands=ctor_cands,
        byval_inits=byval_inits,
        schema_inits=schema_inits,
        schema_globals=schema_globals,
        trusted_strings=recorded_strings(traces) if effective_trust_schema else {},
        trusted_scalars=recorded_scalars(traces) if effective_trust_schema else {},
        recorded_input_buffers=recorded_input_buffers(traces),
        heap_buffer_fns=_reaching(model_fns, _HEAP_SIZE_PROBERS),
        freeing=freeing_fns,
        global_teardown=global_td,
        global_freed_ptrs=global_freed_ptrs,
        global_retained_ptrs=global_retained_ptrs,
        global_types_known=global_types_known,
        probe_telemetry=effective_probe_telemetry,
    )
    # Each function's threat-model roles by name, for the sequence cases (bound as in its single case).
    trust_by_name: dict[str, _EntryTrust] = {}
    singles: dict[str, dict] = {}
    header_entries: list[tuple[str, str]] = []
    for key in entries:
        drec = functions.get(key) or {}
        name = str(drec.get("name") or key.split("#")[-1])
        if name == "main":
            continue
        if effective_trust_schema and tm_active:
            et = entry_trust_map.get(key) or _EntryTrust()
            if et.trusted_caller or et.input_role is None:
                skipped[key] = NO_ATTACKER_DATA_REASON
                auto_exempt[key] = NO_ATTACKER_DATA_REASON
                continue
        else:
            et = None
        if drec.get("is_static") and drec.get("header"):
            # Defined in a public header (`header_api`): callable once the layout probe saw the
            # harness declare it. Its case comes after every other generated one (HD4).
            if visible is not None and name in visible:
                header_entries.append((key, name))
            else:
                skipped[key] = HEADER_NOT_VISIBLE
            continue
        if drec.get("is_static"):
            skipped[key] = STATIC_NOT_CALLABLE_REASON
            if effective_trust_schema:
                auto_exempt[key] = STATIC_NOT_CALLABLE_REASON
            continue
        mrec = _model_record(model, drec, key)
        if not mrec:
            skipped[key] = "not in the Phase 0 model"
            continue
        path = path_parameter(mrec)
        if path:
            skipped[key] = PATH_SKIP_REASON.format(name=path)
            continue
        if is_variadic(str(mrec.get("signature") or ""), mrec.get("formals")):
            # Not in `records`: a sequence or a lifecycle case builds its calls from the signature.
            made, left_out = variadic_cases(key, name, mrec, (variadic or {}).get(name) or [], spare, api)
            dropped += left_out
            if made:
                names.append(key)
                variadic_made += made
            else:
                skipped[key] = f"{NO_VARIADIC_SITE} ({left_out[0]['why']})" if left_out else NO_VARIADIC_SITE
            continue
        made_cases, why, is_exempt, used_srcs = _single_cases_for_entry(name, mrec, spare, api, et)
        if not made_cases:
            skipped[key] = str(why)
            if is_exempt:
                auto_exempt[key] = str(why)
            continue
        schema_sources.update(used_srcs)
        records[name] = mrec
        names.append(key)
        if et is not None:
            trust_by_name[name] = et
        singles[name] = made_cases[0][1]
        for c_stmt, c_layout in made_cases:
            cases.append(c_stmt)
            layouts.append({**c_layout, "entry": key})
    for v_stmt, v_layout in variadic_made:
        cases.append(v_stmt)
        layouts.append(v_layout)
    configurators = _sequence_configurator_records(
        dag,
        model,
        module,
        mm,
        records,
        api,
        anon_tags,
        visible,
        tm_active,
        entry_trust_map,
        skipped,
        cluster_budget,
    )
    for cname, crec in configurators.items():
        api.records.setdefault(cname, crec)
    seq_allowed = set(records) | set(configurators)
    seq_seen: set[tuple[str, ...]] = set()
    # Calls into other modules (an entropy source filling a nonce) are not replayed: what they
    # produced comes from the input instead, and the rest of the chain stays.
    filtered_traces = [[c for c in full if c.get("fn") in seq_allowed] for full in traces or []]
    global_setups: list[dict[str, Any]] = []
    if effective_trust_schema and filtered_traces and trans_writes:
        global_setups = _global_setup_plan(filtered_traces, records, singles, api, trans_writes, trans_refs)

    def _fallback_teardown(trace: list[dict], prefix: list[int]) -> str | None:
        for k in reversed(prefix):
            gtd = api.global_teardown.get(str(trace[k]["fn"]))
            if gtd:
                return gtd
        return None

    def _emit_sequence(
        trace: list[dict],
        chain: list[int],
        setup_positions: Collection[int] | None = None,
        trailing_teardown: str | None = None,
    ) -> None:
        setup_pos = set(setup_positions or ())
        if not any(trace[k]["fn"] in records for pos, k in enumerate(chain) if pos not in setup_pos):
            return
        sig = tuple(trace[k]["fn"] for k in chain) + ((trailing_teardown,) if trailing_teardown else ())
        if sig in seq_seen or len(seq_seen) >= MAX_SEQUENCE_CASES:
            return
        seq_stmt, seq_layout, _why = sequence_case(
            trace,
            chain,
            records,
            spare,
            api,
            trust_by_name,
            setup_positions=setup_pos or None,
            trailing_teardown=trailing_teardown,
        )
        if seq_stmt is None or seq_layout is None:
            if not setup_pos and any(trace[k]["fn"] not in records for k in chain):
                rec_trace = [trace[k] for k in chain if trace[k]["fn"] in records]
                for sub_chain in chains(rec_trace):
                    sub_sig = tuple(rec_trace[k]["fn"] for k in sub_chain)
                    if sub_sig in seq_seen or len(seq_seen) >= MAX_SEQUENCE_CASES:
                        continue
                    sub_stmt, sub_layout, _ = sequence_case(rec_trace, sub_chain, records, spare, api, trust_by_name)
                    if sub_stmt is None or sub_layout is None:
                        continue
                    seq_seen.add(sub_sig)
                    cases.append(sub_stmt)
                    layouts.append(sub_layout)
            return
        seq_seen.add(sig)
        cases.append(seq_stmt)
        layouts.append(seq_layout)

    if not global_setups:
        for trace in filtered_traces:
            for chain in chains(trace):
                _emit_sequence(trace, chain)
    else:
        global_targets = {item["fn"] for item in global_setups}
        multi_fn_chains: list[tuple[list[dict], list[int], set[int], str | None]] = []
        same_fn_chains: list[tuple[list[dict], list[int], set[int], str | None]] = []
        for trace in filtered_traces:
            for chain in chains(trace):
                if not any(trace[k]["fn"] in records for k in chain):
                    continue
                prefix, td_idx = _global_setup_prefix(trace, chain, records, api, trans_writes, trans_refs)
                prefix = [k for k in prefix if k not in chain]
                if td_idx is not None and td_idx in chain:
                    td_idx = None
                full_chain: list[int] = [*prefix, *chain, *([td_idx] if td_idx is not None else [])]
                setup_pos = set(range(len(prefix))) | ({len(full_chain) - 1} if td_idx is not None else set())
                needs_setup = any(trace[k]["fn"] in global_targets for k in chain)
                if needs_setup and not prefix:
                    continue
                fb_td = _fallback_teardown(trace, prefix) if (prefix and td_idx is None) else None
                if len({trace[k]["fn"] for k in chain}) > 1:
                    multi_fn_chains.append((trace, full_chain, setup_pos, fb_td))
                else:
                    same_fn_chains.append((trace, full_chain, setup_pos, fb_td))
        for item in global_setups:
            prefix = [int(k) for k in item["prefix"]]
            item_td = item["teardown"]
            full_chain = [*prefix, int(item["target"]), *([int(item_td)] if item_td is not None else [])]
            setup_pos = set(range(len(prefix))) | ({len(full_chain) - 1} if item_td is not None else set())
            fb_td = _fallback_teardown(item["trace"], prefix) if item_td is None else None
            _emit_sequence(item["trace"], full_chain, setup_pos, trailing_teardown=fb_td)
        for trace, full_chain, setup_pos, fb_td in multi_fn_chains:
            _emit_sequence(trace, full_chain, setup_pos, trailing_teardown=fb_td)
        for trace, full_chain, setup_pos, fb_td in same_fn_chains:
            _emit_sequence(trace, full_chain, setup_pos, trailing_teardown=fb_td)
    # Every handle type with a constructor and a destructor gets one synthesized lifecycle case, within
    # the same cap as the recorded sequences (which come first). A recorded chain does not cover the
    # type: sequence_case passes a shared handle as a zeroed buffer (an incomplete struct does not
    # even compile), never the constructor's result, which the traces do not record.
    n_seq = len(seq_seen)
    for htype in sorted((set(api.ctors) | set(api.out_ctors)) & set(api.dtors)):
        if n_seq >= MAX_SEQUENCE_CASES:
            break
        methods = lifecycle_methods(htype, records, api)
        lc_stmt, lc_layout, _why = lifecycle_case(htype, methods, records, spare, api)
        if lc_stmt is None or lc_layout is None:
            continue
        n_seq += 1
        cases.append(lc_stmt)
        layouts.append(lc_layout)
    # The functions defined in a public header, after the cases above: those keep their selectors,
    # and these go over the case limit before them (only the stateful cases below go first). They
    # stay out of `records`, which builds the sequence and lifecycle cases above, so those are the
    # same with or without them.
    for key, name in header_entries:
        mrec = _model_record(model, functions.get(key) or {}, key)
        if not mrec:
            skipped[key] = "not in the Phase 0 model"
            continue
        if is_variadic(str(mrec.get("signature") or ""), mrec.get("formals")):
            skipped[key] = HEADER_VARIADIC
            continue
        et = entry_trust_map.get(key) if (effective_trust_schema and tm_active) else None
        made_cases, why, is_exempt, used_srcs = _single_cases_for_entry(name, mrec, spare, api, et)
        if not made_cases:
            skipped[key] = str(why)
            if is_exempt:
                auto_exempt[key] = str(why)
            continue
        schema_sources.update(used_srcs)
        names.append(key)
        for stmt, layout in made_cases:
            cases.append(stmt)
            layouts.append({**layout, "entry": key})
    # Stateful cases, last: an entry point that fails on a fresh context, after the calls that set up
    # the state it needs (`stateful_prefixes`), within their own cap. Its single case stays, and over
    # the case limit these go first, so no entry point loses its single case to them.
    header_keys = {k for k, _ in header_entries}
    key_of = {str((functions.get(k) or {}).get("name") or k.split("#")[-1]): k for k in names if k not in header_keys}
    n_state = 0
    for plan_st in stateful_prefixes(
        records, singles, api, model.get("functions") or {}, traces, configurators=configurators
    ):
        sig = tuple(plan_st["calls"])
        if n_state >= STATE_MAX_CASES or sig in seq_seen:
            continue
        ctx_trace = [{"fn": fn, "args": {}, "addrs": {"0": "fc_ctx"}} for fn in plan_st["calls"]]
        st_stmt, st_layout, _why = sequence_case(
            ctx_trace, list(range(len(ctx_trace))), records, spare, api, trust_by_name
        )
        if st_stmt is None or st_layout is None:
            if any(fn not in records for fn in plan_st["calls"]):
                rec_calls = [fn for fn in plan_st["calls"] if fn in records]
                rec_sig = tuple(rec_calls)
                if len(rec_calls) > 1 and rec_sig not in seq_seen:
                    rec_trace = [{"fn": fn, "args": {}, "addrs": {"0": "fc_ctx"}} for fn in rec_calls]
                    st_stmt, st_layout, _why = sequence_case(
                        rec_trace, list(range(len(rec_trace))), records, spare, api, trust_by_name
                    )
                    if st_stmt is not None and st_layout is not None:
                        sig = rec_sig
            if st_stmt is None or st_layout is None:
                continue
        seq_seen.add(sig)
        n_state += 1
        st_layout["notes"] = [
            *(st_layout.get("notes") or []),
            f"stateful case ({plan_st['state']}): {plan_st['entry']} {plan_st['why']}",
        ]
        cases.append(st_stmt)
        layouts.append({**st_layout, "entry": key_of[plan_st["entry"]], "state": plan_st["state"]})
    if len(cases) > max_cases:
        for lay in layouts[max_cases:]:
            if lay.get("entry"):
                skipped[lay["entry"]] = f"more than {MAX_CASES} cases"
            if lay.get("kind") == VARIADIC_KIND:
                dropped.append(_dropped_variadic(lay, f"more than {MAX_CASES} cases"))
        cases, layouts = cases[:max_cases], layouts[:max_cases]
        skipped = still_skipped(layouts, skipped)
    auto_exempt = still_skipped(layouts, auto_exempt)
    for sel, lay in enumerate(layouts):
        lay["selector"] = sel
    return {
        "entries": names,
        "cases": cases,
        "layouts": layouts,
        "skipped": skipped,
        "auto_exempt": auto_exempt,
        "stubs": dict(api.stubs),
        "schema_externs": dict(api.schema_externs),
        "schema_sources": sorted(schema_sources),
        "variadic_dropped": dropped,
        "helpers": case_helpers(cases, layouts, helper_pool),
        "helper_pool": sorted(helper_pool),
    }


def case_diagnostics(harness_c: Path, cppflags: str, clang: str | None = None) -> dict[int, str] | None:
    """The dispatch cases the compiler refuses with their first error (`probe_cases`), or None when none
    is refused or no compiler ran."""
    probed = probe_cases(harness_c, cppflags, clang)
    return probed[0] or None if probed is not None else None


def failing_cases(harness_c: Path, cppflags: str, clang: str | None = None) -> set[int] | None:
    """Selectors of the dispatch cases the compiler refuses (`case_diagnostics` without the messages)."""
    diags = case_diagnostics(harness_c, cppflags, clang)
    return None if diags is None else set(diags)


def generate(
    module: str,
    header: str | None,
    max_input_size: int,
    cppflags: str,
    out_dir: Path,
    unit: str | None = None,
    ldflags: str = "",
    extra_includes: list[str] | None = None,
    reachability: str | None = None,
    auto_prelude: bool = True,
    probe: bool = True,
    dag_path: Path | None = None,
    model_path: Path = MODEL_JSON,
    traces_path: Path = TRACES_JSONL,
    scope_files: list[str] | None = None,
    struct_layouts: dict[str, dict] | None = None,
    visible: set[str] | None = None,
    dispatch_cases: list[str] | None = None,
    variadic: dict[str, list[dict]] | None = None,
    *,
    global_variables: dict[str, dict] | None = None,
    trust: dict[str, Any] | None = None,
    trust_schema: bool | None = None,
    probe_telemetry: bool | None = None,
) -> dict[str, Any]:
    """
    Write harness_<module>.{c,json} for the module's whole API; the generate_harness result plus counts.
    `scope_files` (`--scope-file`) default to the previous sidecar's, and are kept in the new one.
    `struct_layouts`/`visible` replace the layout probe (`probe_layouts`), which runs with `probe`.

    `variadic` replaces the call sites of the variadic API (function -> cases). By default they are
    read from workspace/reports/variadic_calls.json next to the DAG, harvested first when that report
    is missing or was made from another model (`variadic_calls.ensure`). A call site whose case was
    left out (over a cap, or refused by the compiler) is listed in the sidecar's
    `api_variadic_dropped`; the function is in `api_skipped` only when none of its cases is left.

    `dispatch_cases` (`--dispatch-case`) are hand-written cases, for a function the generator cannot
    call: appended after the generated ones in the same switch (the next selectors), each with an
    `api_cases` layout of kind `custom` (no calls, no slots: the seed writers make nothing for it).
    None keeps the previous sidecar's custom cases; a list replaces them (an empty one drops them).
    One that does not compile fails the generation: it is never dropped silently.

    Without `header`, the headers come from the build capture (`header_attempts`): all chosen ones,
    then the public ones alone, then none (the harness as without a capture). An attempt whose
    harness does not compile outside its cases is abandoned for the next and recorded in the
    sidecar's `api_headers.fallbacks`; the automatic choice never fails the module. A given
    `header` fails it, as before.
    """
    from generate_harness import (
        _norm_scope_files,
        generate_module_harness,
        harness_files_kept_on_failure,
        previous_scope_files,
        write_sidecar,
    )

    dag_file = dag_path or (out_dir.parent / "reports" / "callgraph_dag.json")
    dag = load_json_optional(dag_file, None)
    if not isinstance(dag, dict):
        raise ApiHarnessError(f"--api needs the DAG ({dag_file})")
    model = load_json_optional(model_path, None)
    if not isinstance(model, dict) or model.get("status") != "ok":
        raise ApiHarnessError(f"--api needs the Phase 0 model ({model_path})")
    previous = load_json_optional(out_dir / f"harness_{module}.json", {})
    scope = (
        _norm_scope_files(scope_files)
        if scope_files is not None
        else previous_scope_files(previous if isinstance(previous, dict) else {})
    )
    custom = (
        previous_custom_cases(previous if isinstance(previous, dict) else {})
        if dispatch_cases is None
        else [c.strip() for c in dispatch_cases if isinstance(c, str) and c.strip()]
    )
    for n, text in enumerate(custom, start=1):
        if "\n" in text or "\r" in text:
            # The compile probe and the layout probe map a case to its one line of the harness.
            raise ApiHarnessError(f"module {module!r}: --dispatch-case {n} of {len(custom)} must be one line of C")
    if len(custom) >= MAX_CASES:
        raise ApiHarnessError(f"module {module!r}: {len(custom)} --dispatch-case cases, at most {MAX_CASES - 1}")

    def with_custom(planned: dict[str, Any]) -> tuple[list[str], list[dict], dict[str, str]]:
        """The planned cases followed by the hand-written ones, their layouts, and the skipped functions."""
        lays = [*planned["layouts"], *({"kind": CUSTOM_KIND, "calls": [], "slots": [], "rest": None} for _ in custom)]
        for sel, lay in enumerate(lays):
            lay["selector"] = sel
        return [*planned["cases"], *custom], lays, dict(planned["skipped"])

    warnings: list[str] = []
    capture_path = dag_file.parent / "build_capture.json"
    attempts = header_attempts(dag, module, unit, capture_path, scope, header, extra_includes)
    traces = load_traces(traces_path)
    if variadic is None:
        from variadic_calls import ensure

        reports = dag_file.parent
        variadic = ensure(reports / "variadic_calls.json", model_path, reports / "build_capture.json")
    effective_trust_schema = True if trust_schema is None else bool(trust_schema)
    effective_probe_telemetry = True if probe_telemetry is None else bool(probe_telemetry)
    p = plan(
        dag,
        model,
        module,
        unit,
        max_input_size,
        traces,
        scope,
        struct_layouts,
        visible,
        reserve=len(custom),
        variadic=variadic,
        global_variables=global_variables,
        trust=trust,
        trust_schema=effective_trust_schema,
        probe_telemetry=effective_probe_telemetry,
    )
    if not p["cases"]:
        raise ApiHarnessError(f"module {module!r}: no API entry point the generator can call: {p['skipped']}")
    functions = dag.get("functions") or {}
    dag_mod = (dag.get("modules") or {}).get(module) or {}
    req_sources = dag_mod.get("required_sources") or []
    # A `static` function defined in a public header (`header_api`) is compiled from the header the
    # harness includes, and fuzz_build names it for E-ACSL from the sidecar's cases
    # (`_harness_header_entries`): its file is no source. An exported function a header defines (mpack's
    # MPACK_INLINE) keeps its header here, where E-ACSL's function discovery and the module scope read
    # it; the clang builds leave it off their command line (framac_common.compile_inputs).
    sources = sorted(
        {
            str((functions.get(k) or {}).get("file"))
            for k in p["entries"]
            if (functions.get(k) or {}).get("file")
            and not ((functions.get(k) or {}).get("header") and (functions.get(k) or {}).get("is_static"))
        }
        | {str(s) for s in req_sources if s}
        | {str(s) for s in (p.get("schema_sources") or []) if s}
    )
    first = str((functions.get(p["entries"][0]) or {}).get("name") or p["entries"][0].split("#")[-1])
    planned = copy.deepcopy(p)  # header-free: every attempt at the headers starts from it
    exported_model_recs: dict[str, dict[str, Any]] = {}
    for _mk, _mrec in (model.get("functions") or {}).items():
        if not isinstance(_mrec, dict) or _mrec.get("static"):
            continue
        _mname = str(_mrec.get("name") or _mk.split("#")[-1])
        if _mname and _mname not in exported_model_recs:
            exported_model_recs[_mname] = _mrec

    def attempt(header: str | None, extra_includes: list[str] | None, more: bool) -> tuple[Any, ...]:
        """
        One harness with these headers: (p, cases, layouts, skipped, dropped, result, refused, synth_clean).
        With `more` (an automatic header choice that has a next step), a harness that does not compile
        outside its cases, or whose cases none compiles, raises `_HeadersBroken` instead of failing.
        """
        p = copy.deepcopy(planned)
        cases, layouts, skipped = with_custom(p)
        dropped: list[dict] = list(p["variadic_dropped"])
        # The sequence and lifecycle cases the compile probe refused: a stateful case's entry point keeps
        # its single case, and a recorded chain names none, so `api_skipped` would never show them.
        refused: list[dict[str, Any]] = []
        result: dict[str, Any] = {}
        # Synthesized `extern` prototypes for exported functions declared in no included header.
        synth_protos: dict[str, str] = {}
        synth_clean: dict[str, str] = {}
        synth_tried: set[str] = set()
        # Struct layouts come from the first harness written (its headers and prelude): the cases are
        # planned again with them before the compile probe. Each later round drops at least one case, so
        # the loop ends; the harness is written again after every drop, so the one left on disk is the one
        # whose cases the sidecar lists. Failed generation leaves the previous harness files as they were
        # (generate_harness.harness_files_kept_on_failure).
        need_layouts = probe and struct_layouts is None
        layouts_probed: tuple[dict[str, dict], set[str]] | None = (
            (struct_layouts, visible) if struct_layouts is not None and visible is not None else None
        )
        while True:
            # While the probe drops cases, a compile error is the probe's to judge; without the
            # probe, generate_module_harness fails on it itself.
            cur_sources = sorted(set(sources) | {str(s) for s in (p.get("schema_sources") or []) if s})
            file_scope_decls = [
                *synth_protos_used(cases, synth_protos),
                *schema_externs_used(cases, p.get("schema_externs") or {}),
                *stubs_used(cases, p.get("stubs") or {}),
            ]
            result = generate_module_harness(
                module_name=module,
                sources=cur_sources,
                header_include=header,
                entry_fn=first,
                max_input_size=max_input_size,
                cppflags=cppflags,
                out_dir=out_dir,
                reachability=reachability,
                entry_style="dispatch",
                dispatch_cases=cases,
                unit=unit,
                ldflags=ldflags,
                extra_includes=extra_includes,
                auto_prelude=auto_prelude,
                scope_files=scope,
                fail_on_compile_error=not probe,
                file_scope=file_scope_decls,
            )
            if not probe:
                break
            if need_layouts:
                need_layouts = False
                layouts_probed = probe_layouts(Path(result["harness_file"]), result["cppflags"])
                if layouts_probed is not None:
                    p = plan(
                        dag,
                        model,
                        module,
                        unit,
                        max_input_size,
                        traces,
                        scope,
                        *layouts_probed,
                        reserve=len(custom),
                        variadic=variadic,
                        global_variables=global_variables,
                        trust=trust,
                        trust_schema=effective_trust_schema,
                        probe_telemetry=effective_probe_telemetry,
                    )
                    if p["cases"]:
                        cases, layouts, skipped = with_custom(p)
                        dropped = list(p["variadic_dropped"])
                        continue
            probed = probe_cases(Path(result["harness_file"]), result["cppflags"])
            if probed is None:
                break  # no compiler: the cases stay unchecked
            bad, other = probed
            if other and synth_protos:
                bad_protos = _synth_proto_errors(Path(result["harness_file"]), other)
                if bad_protos:
                    for fn in bad_protos:
                        synth_protos.pop(fn, None)
                        synth_clean.pop(fn, None)
                    continue
            if other and layouts_probed is not None and _stub_errors_only(Path(result["harness_file"]), other):
                # A callback stub the headers cannot spell after all: plan again with NULL callbacks
                # (each case's notes say so), never fail the harness for a stub.
                p = plan(
                    dag,
                    model,
                    module,
                    unit,
                    max_input_size,
                    traces,
                    scope,
                    *layouts_probed,
                    reserve=len(custom),
                    variadic=variadic,
                    callback_stubs=False,
                    global_variables=global_variables,
                    trust=trust,
                    trust_schema=effective_trust_schema,
                    probe_telemetry=effective_probe_telemetry,
                )
                layouts_probed = None
                if p["cases"]:
                    cases, layouts, skipped = with_custom(p)
                    dropped = list(p["variadic_dropped"])
                    continue
            if other and more:
                raise _HeadersBroken(other[:3])
            if other:
                raise ApiHarnessError(
                    f"module {module!r}: the harness does not compile outside its cases: {'; '.join(other[:3])}"
                )
            if not bad:
                break
            added_proto = False
            cur_visible = layouts_probed[1] if layouts_probed is not None else visible
            cur_structs = layouts_probed[0] if layouts_probed is not None else (struct_layouts or {})
            cur_anon_tags: dict[str, str] | None = None
            for i, diag in sorted(bad.items()):
                if layouts[i]["kind"] == CUSTOM_KIND:
                    continue
                um = _UNDECLARED_FN_RE.search(diag)
                if not um:
                    continue
                ufn = um.group(1)
                if ufn in synth_tried or ufn not in exported_model_recs:
                    continue
                synth_tried.add(ufn)
                if cur_anon_tags is None:
                    cur_anon_tags = anon_record_tags(model.get("functions") or {}, cur_visible)
                built = synthesize_extern_prototype(
                    ufn, exported_model_recs[ufn], cur_anon_tags, known_structs=cur_structs
                )
                if built is not None:
                    synth_protos[ufn], synth_clean[ufn] = built
                    added_proto = True
            if added_proto:
                continue
            keep = [i for i in range(len(cases)) if i not in bad]
            for i, diag in sorted(bad.items()):
                if layouts[i]["kind"] == CUSTOM_KIND:
                    n = sum(1 for lay in layouts[: i + 1] if lay["kind"] == CUSTOM_KIND)
                    raise ApiHarnessError(
                        f"module {module!r}: --dispatch-case {n} of {len(custom)} does not compile "
                        f"with the target's headers: {diag}"
                    )
                if layouts[i].get("entry"):
                    skipped[layouts[i]["entry"]] = f"the case does not compile with the target's headers: {diag}"
                if layouts[i]["kind"] == VARIADIC_KIND:
                    why = f"the case does not compile with the target's headers: {diag}"
                    dropped.append(_dropped_variadic(layouts[i], why))
                if layouts[i]["kind"] in ("sequence", "lifecycle"):
                    gone = {"kind": layouts[i]["kind"], "calls": list(layouts[i].get("calls") or [])}
                    if layouts[i].get("entry"):
                        gone["entry"] = layouts[i]["entry"]
                    refused.append({**gone, "why": f"the case does not compile with the target's headers: {diag}"})
                    print(
                        f"api_harness: warning: dropped a {gone['kind']} case ({' -> '.join(gone['calls'][:4])}"
                        f"{' ...' if len(gone['calls']) > 4 else ''}): {diag}",
                        file=sys.stderr,
                    )
            if not keep and more:
                raise _HeadersBroken([bad[i] for i in sorted(bad)][:3])
            if not keep:
                raise ApiHarnessError(f"module {module!r}: no API case compiles: {sorted(skipped.items())}")
            cases = [cases[i] for i in keep]
            layouts = [layouts[i] for i in keep]
            for sel, lay in enumerate(layouts):
                lay["selector"] = sel
        used_synth = {
            fn: synth_clean[fn]
            for fn in sorted(synth_clean)
            if any(re.search(rf"\b{re.escape(fn)}\s*\(", c) for c in cases)
        }
        return p, cases, layouts, skipped, dropped, result, refused, used_synth

    # An automatic header choice degrades in steps and never fails the module for its own headers:
    # each abandoned attempt leaves the harness files as they were before it, and is recorded.
    fallbacks: list[dict[str, list[str]]] = []
    synthesized_protos: dict[str, str] = {}
    with harness_files_kept_on_failure(out_dir, module):
        for n, (hdr, extra, _, included) in enumerate(attempts):
            if hdr is None:
                # c-ares run-1: 18 of 19 cases dropped as `call to undeclared function`. Not a failure: a
                # header given through --extra-include, or a module of one function, still works.
                warnings.append(no_header_warning(capture_path))
                print(f"api_harness: warning: {warnings[-1]}", file=sys.stderr)
            try:
                with harness_files_kept_on_failure(out_dir, module):
                    p, cases, layouts, skipped, dropped, result, refused, synthesized_protos = attempt(
                        hdr, extra, n + 1 < len(attempts)
                    )
                api_headers = attempts[n][2]
                break
            except _HeadersBroken as exc:
                left = attempts[n + 1][3]
                fallbacks.append({"dropped": [h for h in included if h not in left], "errors": exc.errors})
                print(
                    f"api_harness: warning: the build capture's headers do not compile in the harness, "
                    f"dropping {', '.join(fallbacks[-1]['dropped'])}: {'; '.join(exc.errors)}",
                    file=sys.stderr,
                )
        else:
            raise ApiHarnessError(f"module {module!r}: no header attempt succeeded")
        if fallbacks:
            api_headers = {**api_headers, "fallbacks": fallbacks}
        if synthesized_protos:
            api_headers = {**api_headers, "synthesized_prototypes": synthesized_protos}
        sidecar_path = Path(result["harness_meta"])
        sidecar = load_json_optional(sidecar_path, {}) or {}
        sidecar["api_harness"] = True
        sidecar["dispatch_case_count"] = len(layouts)
        # A variadic function has one case per call site: it is skipped only when none is left.
        skipped = still_skipped(layouts, skipped)
        auto_exempt = still_skipped(layouts, dict(p.get("auto_exempt") or {}))
        sidecar["api_cases"] = layouts
        sidecar["api_skipped"] = skipped
        sidecar.pop("api_auto_exempt", None)
        if effective_trust_schema and auto_exempt:
            sidecar["api_auto_exempt"] = dict(sorted(auto_exempt.items()))
        sidecar["api_helpers"] = case_helpers(cases, layouts, p.get("helper_pool") or [])
        sidecar["api_headers"] = api_headers
        sidecar.pop("api_variadic_dropped", None)
        if dropped:
            sidecar["api_variadic_dropped"] = dropped
        write_sidecar(sidecar_path, sidecar)
    result.update(
        api_cases=len(layouts),
        api_entries=len({lay["entry"] for lay in layouts if lay.get("entry")}),
        api_variadic=sum(1 for lay in layouts if lay["kind"] == VARIADIC_KIND),
        api_variadic_dropped=dropped,
        api_sequences=sum(1 for lay in layouts if lay["kind"] == "sequence"),
        api_lifecycles=sum(1 for lay in layouts if lay["kind"] == "lifecycle"),
        api_custom=sum(1 for lay in layouts if lay["kind"] == CUSTOM_KIND),
        api_stateful=sum(1 for lay in layouts if lay.get("state")),
        api_dropped_cases=refused,
        api_skipped=skipped,
    )
    if effective_trust_schema and auto_exempt:
        result["api_auto_exempt"] = dict(sorted(auto_exempt.items()))
    if warnings:
        result["api_warnings"] = warnings
    return result
