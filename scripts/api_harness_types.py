"""
Core constants, exceptions, data structures, and pure helpers for api_harness.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from generate_harness import DISPATCH_MAX_CASES_WIDE
from seed_harvest import _CHAR_POINTEES, _QUALIFIERS_RE, is_length, is_length_ptr

MODEL_JSON = Path("workspace/reports/phase0_model.json")

TRACES_JSONL = Path("workspace/seed_records/traces.jsonl")

MAX_SEQUENCE_CASES = 16  # recorded chains first, then synthesized lifecycle cases (H2)

GLOBAL_SETUP_MAX_PREFIX = 12  # max global-state setup calls prepended to one recorded sequence case

_GLOBAL_ADDITIVE_WORDS = frozenset({"add", "register", "append", "insert", "push", "put"})

_GLOBAL_SETUP_WORDS = frozenset(
    {
        "init",
        "initialize",
        "initialise",
        "config",
        "configure",
        "setup",
        "register",
        "set",
        "add",
        "enable",
        "start",
        "open",
        "create",
        "new",
    }
)

_GLOBAL_INIT_WORDS = frozenset({"init", "initialize", "initialise", "setup"})

_GLOBAL_TEARDOWN_WORDS = frozenset(
    {
        "shutdown",
        "cleanup",
        "deinit",
        "uninit",
        "fini",
        "finalize",
        "finalise",
        "destroy",
        "free",
        "teardown",
        "reset",
        "close",
        "stop",
        "release",
    }
)

# Words on a non-`const` byte buffer or its paired length parameter that positively indicate an
# input / in-out buffer (e.g. `p_ingest`, `len_ingest`, `in_buf`, `src`), vs unambiguous output words
# (`out`, `dst`, `reply`, `result`) that must stay zeroed unless explicitly marked by a threat model.
_IN_BUF_WORDS = frozenset({"in", "input", "inbuf", "ingest", "src", "source"})

_OUT_BUF_WORDS = frozenset({"out", "output", "dst", "dest", "destination", "result", "reply", "resp", "response"})

# Upper bound of positive values for narrow length types when clamping `rest_n` into a length scalar.
_SCALAR_MAX_POS: dict[str, int] = {
    "signed char": 127,
    "unsigned char": 255,
    "short": 32767,
    "unsigned short": 65535,
}

# Functions that query heap allocation metadata on a caller-supplied buffer (`Crypto_check_buffer_size`
# calling `malloc_usable_size(pTfBuffer)`): passing a static or stack array triggers ASan
# `bad-malloc_usable_size` and glibc UB, so writable byte buffers for callers reaching these use `calloc`+`free`.
_HEAP_SIZE_PROBERS = frozenset({"malloc_usable_size", "malloc_size", "_msize"})

LIFECYCLE_MAX_CALLS = 8  # calls on the handle per run of a lifecycle case, each picked by one input byte

MAX_VARIADIC_CASES = 32  # per variadic function: one case per harvested (format, objects)

# Two selector bytes above 256 cases (generate_harness.DISPATCH_SELECTOR_IDENTITY16, D7).
MAX_CASES = DISPATCH_MAX_CASES_WIDE - 1

# One input byte picks a lifecycle case's method (`fc_op % <n>U`): more methods would never be called.
LIFECYCLE_MAX_METHODS = 255

VARIADIC_KIND = "variadic"  # the layout kind of a case built from a call site (scripts/variadic_calls.py)

NO_VARIADIC_SITE = "variadic: no call site with a literal format and sized objects in the target's own sources"

CUSTOM_KIND = "custom"  # the layout kind of a hand-written case (`--api --dispatch-case`)

PAIR_BYTES = 256  # an input (pointer, length) field pair that does not get the rest of the input

# A pointer to non-byte elements followed by their count (`mpack_expect_enum(reader, const char
# *strings[], size_t count)`): an array of ARRAY_ELEMENTS elements, the count mapped into
# 1..ARRAY_ELEMENTS. Never 0: `mpack_expect_enum_optional` asserts `count != 0`, which a release build
# turns into `__builtin_unreachable()`, a crash only the harness would make.
ARRAY_ELEMENTS = 4

# The elements of an array of byte strings: distinct, NUL-terminated, the empty string included.
ARRAY_STRINGS = ("", "a", "bc", "def")

ARRAY_STRING_BYTES = 16  # the storage of each element of an array of `const` strings

# An input string of no known size whose call may not take the rest of the input (a constructor
# that builds a handle: libmodbus's `modbus_new_tcp(const char *ip, int port)`): a slot of this many
# input bytes, its last byte 0. Small, since the slot is read whole or not at all; room for a dotted
# IPv4 address or `/dev/ttyUSB0` and its NUL.
STRING_SLOT_BYTES = 16

# Under FRAMAC_API_TRUST_SCHEMA, a trusted NUL-terminated string (`const char *szLabel` the threat
# model does not list as attacker data; QCBOR run-1's map labels) is bound to a fixed literal, a value
# the application could pass: the one the target's tests pass most often (recorded seed traces), else
# this one. Recorded strings longer than TRUSTED_STRING_MAX_BYTES, empty or not printable ASCII are
# never taken.
TRUSTED_STRING_DEFAULT = "a"

TRUSTED_STRING_MAX_BYTES = 64

MAX_RECORDED_SCALARS = 8  # values a trusted scalar of a sequence case keeps, of those the tests passed

# The formal name of an element count: `count`, `cnt`, `n`, `nItems`, `num_pts`, `nmemb`, `nelem`,
# and `nb` as a word (libmodbus's `nb`, `nb_bits`, `write_nb`, `read_nb`).
_ARRAY_COUNT_RE = re.compile(
    r"[Cc]ount|[Cc]nt|^n(?:[A-Z_0-9]|$)|^num|^N$|[Nn]memb|[Nn]elem|[Nn]items|(?:^|_)nb(?:[A-Z_0-9]|$)"
)

# The formal name of an index into a buffer: libmodbus's `modbus_set_bits_from_bytes(dest, idx, ...)`.
_INDEX_WORDS = frozenset({"idx", "index", "offset", "pos", "position"})

# `len` and `size` count elements too, except after a struct pointer: `(struct ctx *c, size_t size)`
# is far more often a context and some size than an array of contexts.
_ARRAY_LEN_RE = re.compile(r"[Ll]en|[Ss]ize")

MAX_DIAGNOSTIC_CHARS = 300

POINTER_BYTES = 8  # x86_64, as SCALAR_BYTES

# The source of a copy the harness makes itself: the input, or in eva_main an initialized shadow of it
# (templates/harness_dual.c.template defines the macro for both entries).
FUZZ_COPY = "FRAMAC_FUZZ_COPY(fuzz_buf, fuzz_off)"

# Initializer names: QCBORDecode_Init, UsefulOutBuf_Init, ctx_init, foo_new, bar_create, and
# `<lib>_new_<kind>` (libmodbus's modbus_new_tcp, modbus_new_rtu): `new`/`create` as a whole word.
_INIT_NAME_RE = re.compile(r"(?:^|(?<=[a-z0-9_]))Init(?=[A-Z0-9_]|$)|(?:^|_)(?:init|new|create)(?:$|_)")

# Out-parameter constructor names (`H **` written by the call): the initializer names, and parsers and
# adders (c-ares's ares_dns_record_create, ares_init, ares_dns_parse, ares_dns_record_rr_add).
_OUT_CTOR_NAME_RE = re.compile(rf"{_INIT_NAME_RE.pattern}|(?:^|_)(?:create|new|alloc|parse|add)(?:$|_)")

MAX_HANDLE_DEPTH = 3  # parents built for a child handle (a record set needs its record)

# Destructor names: seccomp_release, foo_free, bar_destroy, ctx_close, FooFree.
_DTOR_NAME_RE = re.compile(
    r"(?:^|_)(?:release|free|destroy|delete|close|cleanup|deinit|fini|unref)(?:$|_)|"
    r"(?:^|(?<=[a-z0-9_]))(?:Free|Destroy|Release)(?=[A-Z0-9_]|$)"
)

# Destructor names that release memory, chosen over the others (`close`, `cleanup`, `deinit`, `fini`):
# libmodbus's `modbus_close` only closes the socket, `modbus_free` frees the context (run-1 leaked
# one context per execution while `modbus_close` was the destructor).
_FREEING_DTOR_RE = re.compile(
    r"(?:^|_)(?:release|free|destroy|delete|unref)(?:$|_)|"
    r"(?:^|(?<=[a-z0-9_]))(?:Free|Destroy|Release)(?=[A-Z0-9_]|$)"
)

# A destructor-named function that closes the handle (`modbus_close`): run before the freeing one.
_CLOSE_DTOR_RE = re.compile(r"(?:^|_)close(?:$|_)|(?:^|(?<=[a-z0-9_]))Close(?=[A-Z0-9_]|$)")

# File-system path parameter names, as words of the formal's name (`filename`, `file_name`, `filePath`).
_PATH_WORDS = frozenset({"filename", "fname", "path", "pathname", "filepath", "dirname", "dirpath"})

_PATH_WORD_PAIRS = frozenset({("file", "name"), ("file", "path"), ("dir", "name"), ("dir", "path"), ("path", "name")})

_NAME_WORD_RE = re.compile(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])")

PATH_SKIP_REASON = (
    "takes a file-system path (parameter `{name}`): the harness never passes input bytes as a path, "
    "which would open or create a file the fuzzer names on every execution"
)

# --- argument domains (mpack run-4) ------------------------------------------------------------------
# Each rule below normalizes an argument after it is read from the input, and only when the value is
# outside the domain the API documents: a value inside it is passed as read, so recorded seeds keep
# their meaning and no slot moves. A rule never widens what reaches the call; each one is a documented
# precondition whose violation the Crash Verifier rejects as `harness_induced`, never a library bug.
#
# A. The bounds of a range (`min_value`/`max_value`, `lo`/`hi`, `low`/`high`, `lower`/`upper`,
#    `minimum`/`maximum`: the same name but for that one word, the same scalar type) are ordered, and a
#    NaN bound of a floating range replaced (MPack: `mpack_assert(min_value <= max_value)`).
#    A lone bound whose function forwards it to such a range with a literal other bound (an inline
#    function of the headers, read from the probe's AST: `bound_forwards`) is kept on its side of
#    that literal (mpack run-4: `mpack_expect_i8_max(reader, -1)` reached the same assert).
_RANGE_WORDS = frozenset({("min", "max"), ("lo", "hi"), ("low", "high"), ("lower", "upper"), ("minimum", "maximum")})

# B. The capacity of a writable NUL-terminated output (a byte pair of a function named with the word
#    `cstr`) is at least 1: room for the terminator (`mpack_node_copy_cstr`: "you must have room for
#    at least a null-terminator"; `mpack_node_copy_data` takes 0 and is left alone). A `max_*` limit
#    of a limit setter (`mpack_tree_set_limits`), or forwarded under the same formal name to one by a
#    function that calls it (`mpack_tree_init_stream`), is at least 1 too (MPack asserts
#    `max_message_size > 0`, `max_message_nodes > 0`; `limit_parameters`). A `max_*` of any other
#    function is left alone: `mpack_tree_init_stdfile(tree, file, max_bytes, ...)` reads 0 as
#    "unlimited size".
_CSTR_WORDS = frozenset({"cstr"})

_LIMIT_SETTER_RE = re.compile(r"(?:^|_)set_limits?$|[a-z0-9]SetLimits?$")

# C. In a (buffer, size, count) triple an initializer records, the count of bytes already in the
#    buffer is at most its size (`mpack_reader_init(reader, buffer, size, count)`: "count: the number
#    of bytes already in the buffer"). The size's name says size or capacity, the count's says count,
#    used, fill or length. Only an initializer: it stores the triple and cannot reject it, while an
#    operation given a byte count larger than its buffer must check it (`mpack_read_cstr` flags
#    `mpack_error_too_big`), which is a check the fuzzer is there to exercise.
_TRIPLE_SIZE_WORDS = frozenset({"size", "cap", "capacity", "bufsize"})

_TRIPLE_COUNT_WORDS = frozenset({"count", "used", "fill", "filled", "len", "length", "avail"})

# E. A realloc-like function (named `*_realloc`/`*Realloc`, first parameter a writable `void *`, the
#    rest sizes, reaching an allocator) gets a pointer the harness allocated (REALLOC_OLD_BYTES), never
#    a static buffer (ASan: "attempting free on address which was not malloc-ed"). The used size stays
#    within that allocation and the new size; the new size is in 1..spare: 0 frees the old pointer
#    (C23 makes `realloc(p, 0)` undefined), and a size above libFuzzer's malloc limit is an OOM report
#    the harness made. The result is freed, or the old pointer when the call failed.
_REALLOC_NAME_RE = re.compile(r"(?:^|_)realloc$|[a-z0-9]Realloc$")

_REALLOC_USED_WORDS = frozenset({"used", "old", "cur", "current"})

REALLOC_OLD_BYTES = 64

# F. A result the caller owns is freed after the call: a pointer returned by a function named with
#    the word `alloc` or `dup` (`mpack_expect_cstr_alloc`, `mpack_read_bytes_alloc_impl`, `*_strdup`)
#    that reaches an allocator (`ALLOCATORS`, through the model's call sites) and whose header does
#    not return a `const` pointee (the model drops that `const`: `mpack_type_to_string` is `char *`
#    there). The same goes for a writable `char **`/`void **` output of such a function, or of one
#    named `*growable*` (`mpack_writer_init_growable`'s `*target_data`), freed after the object's
#    destructor. A pool or arena slot named `*_alloc` reaches no allocator and is never freed.
_OWNED_RESULT_WORDS = frozenset({"alloc", "dup", "strdup", "strndup"})

_OWNED_OUT_WORDS = _OWNED_RESULT_WORDS | {"growable", "copy", "clone"}

_OWNED_PRODUCER_WORDS = frozenset(
    {
        "prepare",
        "make",
        "build",
        "create",
        "new",
        "copy",
        "clone",
        "encode",
        "decode",
        "format",
        "serialize",
        "pack",
        "unpack",
        "render",
        "generate",
        "concat",
        "join",
    }
)

_BORROWED_OUT_WORDS = frozenset({"get", "peek", "find", "lookup", "search", "query", "view", "slice", "borrow", "ref"})

_CURSOR_OUT_WORDS = frozenset(
    {"end", "endptr", "next", "cur", "cursor", "pos", "tail", "rest", "err", "error", "msg", "errmsg"}
)

_OWNED_BYTE_RET_TYPES = frozenset({"char *", "unsigned char *", "signed char *", "void *"})

ALLOCATORS = frozenset({"malloc", "calloc", "realloc", "reallocarray", "strdup", "strndup", "aligned_alloc"})

# G (sudo run-1, protobuf-c's `liblogsrv_a`). A table of function pointers (`_vtable_layout`: an
#    allocator `{alloc, free, allocator_data}`, an ops table, a sink `{append}`) is never passed zeroed:
#    the callee calls through it (`do_alloc` called a NULL `alloc`). NULL when a doc comment of the
#    headers says a NULL pointer of that type selects a default (`null_default_records`: protobuf-c's
#    "May be NULL to specify the default allocator"), else an object whose function pointers are
#    harness functions (`_table_stub`: malloc/calloc/realloc/free wrappers in an allocator, no-op
#    stubs otherwise), else the case is skipped. A destructor named for freeing that also takes such
#    tables (`X__free_unpacked(X *, ProtobufCAllocator *)`, `struct_owners`) frees what its producer
#    returned (`struct_producers`: `X__unpack`), never a stack object: its case calls the producer
#    first and frees the result only when it is not NULL; the producer's own case frees its result.
_PRODUCER_NAME_RE = re.compile(
    rf"{_OUT_CTOR_NAME_RE.pattern}|(?:^|_)(?:unpack|decode|deserialize|dup|clone|copy|load|from)(?:$|_)"
)

_TABLE_ALLOC_WORDS = frozenset({"alloc", "malloc", "allocate"})

_TABLE_CALLOC_WORDS = frozenset({"calloc"})

_TABLE_REALLOC_WORDS = frozenset({"realloc", "reallocate"})

_TABLE_FREE_WORDS = frozenset({"free", "dealloc", "deallocate"})

_NULL_WORD_RE = re.compile(r"\bNULL\b")

# "must not be NULL", "cannot be NULL", "never NULL", "non-NULL": the opposite of a NULL default.
_NOT_NULL_RE = re.compile(r"\b(?:not|never|cannot|can't|mustn't|non)\b[\s-]+(?:be\s+)?(?:a\s+)?NULL\b", re.IGNORECASE)

_DEFAULT_WORD_RE = re.compile(r"\b(?:default|system|standard|built-?in)\b", re.IGNORECASE)

# --- P2A schema/trust-driven API harness -------------------------------------------------------------
MAX_SCHEMA_INSTANCES = 4

NO_ATTACKER_DATA_REASON = "no attacker data per the threat model"

TRUSTED_PARAM_NO_INSTANCE_FMT = "trusted parameter {name} has no instance"

CALLER_STORAGE_NOTE = "trusted caller-storage buffer: backed by fixed harness array"

REFCOUNT_EXEMPT_REASON = "refcount helper requires producer-allocated object"

STATIC_NOT_CALLABLE_REASON = "static: not callable from the harness"

_NULLABLE_ALLOCATOR_NAMES = frozenset({"allocator", "alloc", "mem_alloc"})

# S2 widened builder names (by-value builders like `pb_istream_from_buffer`, schema-taking builders like
# `pb_field_iter_begin`, `mbedtls_cipher_setup`, `foo_make_*`).
_BY_VAL_BUILDER_NAME_RE = re.compile(
    rf"{_INIT_NAME_RE.pattern}|(?:^|_)(?:from|make|begin)(?:$|_)|(?:^|(?<=[a-z0-9_]))(?:From|Make|Begin)(?=[A-Z0-9_]|$)"
)

_SCHEMA_INIT_NAME_RE = re.compile(
    rf"{_INIT_NAME_RE.pattern}|(?:^|_)(?:begin|setup|make|from)(?:$|_)|"
    r"(?:^|(?<=[a-z0-9_]))(?:Begin|Setup|Make|From)(?=[A-Z0-9_]|$)"
)

# Refcount helpers (`sudo_rcstr_addref`, `sudo_rcstr_delref`, `foo_unref`, `bar_decref`): their parameter
# carries a producer-allocated header (often via `container_of`), never a stack object or plain byte buffer.
_REFCOUNT_NAME_RE = re.compile(
    r"(?:^|_)(?:addref|delref|unref|decref)(?:$|_)|(?:^|(?<=[a-z0-9_]))(?:AddRef|DelRef|Unref|DecRef)(?=[A-Z0-9_]|$)"
)

_CTOR_BOILERPLATE_WORDS = frozenset({"new", "init", "create", "alloc", "make", "open", "from"})


def _words(name: str | None) -> list[str]:
    """The lowercase words of an identifier (`max_message_nodes`, `maxNodes`, `mpack_expect_cstr`)."""
    return [w.lower() for w in _NAME_WORD_RE.findall(name or "")]


# Byte size of the scalars a slot can hold (x86_64): a seed needs it to lay out the input.
SCALAR_BYTES = {
    "_Bool": 1,
    "char": 1,
    "signed char": 1,
    "unsigned char": 1,
    "short": 2,
    "unsigned short": 2,
    "int": 4,
    "unsigned int": 4,
    "long": 8,
    "unsigned long": 8,
    "long long": 8,
    "unsigned long long": 8,
    "float": 4,
    "double": 8,
    "long double": 16,
}


class ApiHarnessError(ValueError):
    pass


class _CaseError(Exception):
    """A case the generator cannot build: it is skipped with the exception's text as the reason."""


class _DeclError(_CaseError):
    """A case would declare a variable twice, or under a name that is not an identifier: the case is skipped."""


class _Unbuildable(_CaseError):
    """
    A case needs an object the generator cannot make: an opaque handle (a pointer to a struct the headers
    only declare) with no constructor or destructor known. A stack object of that struct would not compile.
    """


class _AutoExempt(_CaseError):
    """
    A case skipped under `FRAMAC_API_TRUST_SCHEMA` with an automatic reach-gate exemption reason
    (trusted parameter without a schema instance, or refcount helper without a producer).
    """


_IDENT_RE = re.compile(r"[A-Za-z_]\w*")


def spare_bytes(max_input_size: int) -> int:
    """The size of a buffer whose contract the model does not give: room for any length the input holds."""
    return 2 * max_input_size + 1024


def param_size(rec: dict, index: int) -> int | None:
    """The byte size the call sites agree a pointer parameter points to (largest seen), if the model has one."""
    sizes = (rec.get("param_sizes") or {}).get(str(index))
    if isinstance(sizes, dict):
        try:
            n = int(sizes.get("max") or 0)
        except (TypeError, ValueError):
            return None
        return n if n > 0 else None
    return None


def _sentinel_sized(rec: dict, index: int) -> bool:
    """
    Whether a pointer parameter's call sites pass arrays of different sizes (`param_sizes` min < max).
    The generator calls this only for a pointer with no length parameter after it, so the callee can
    only find the end by a terminator. A buffer every call site passes at one size (a key, a digest)
    is not one.
    """
    sizes = (rec.get("param_sizes") or {}).get(str(index))
    if not isinstance(sizes, dict):
        return False
    try:
        lo, hi = int(sizes.get("min") or 0), int(sizes.get("max") or 0)
    except (TypeError, ValueError):
        return False
    return 0 < lo < hi


def _sizes_text(rec: dict, index: int) -> str:
    sizes = (rec.get("param_sizes") or {}).get(str(index)) or {}
    return f"{sizes.get('min')}..{sizes.get('max')}"


def _storage(size: int | None) -> str:
    """
    Spare buffers (no known size) are `static`, zeroed on every call: a case may hold several and a
    harness many cases. A buffer of a known size stays on the stack, where an overflow is caught exactly.
    """
    return "" if size else "static "


# The alignment of every byte buffer a case declares: `alignof(max_align_t)` on x86_64, the
# strictest of any object Frama-C accepts (its machdep refuses `_Alignas(32)`: "exceeds
# alignof(max_align_t): 16, and machdep does not allow extended alignment"). Spelled as a number:
# `max_align_t` is missing from C99 headers, and E-ACSL builds compile with -std=c99. A buffer backs
# typed objects (`node.data = (void *)c0a0f0`, a struct shared by a sequence): a plain
# `unsigned char[]` left `\aligned(node.data, 8)` Unknown for Eva (mpack run-3). `_Alignas` is what
# Eva reads; it does not use a trailing `__attribute__((aligned(16)))` on such an array.
BYTE_BUFFER_ALIGN = 16


def _byte_buffer(storage: str, var: str, n: int | str) -> str:
    """The zeroed declaration of byte buffer `var[n]`, aligned for any object (`BYTE_BUFFER_ALIGN`)."""
    return f"{storage}_Alignas({BYTE_BUFFER_ALIGN}) unsigned char {var}[{n}]; memset({var}, 0, sizeof({var}));"


def _is_input(formals: list[dict], index: int) -> bool:
    """A pointer the function only reads (`const` pointee), per the model; unknown counts as input."""
    if index < len(formals) and isinstance(formals[index], dict):
        return formals[index].get("kind") != "pointer"
    return True


@dataclass
class ApiInfo:
    """
    What the generator knows of the module's API beyond each signature: the layouts of the structs the
    target's headers define (`probe_layouts`; `probed` says whether a probe ran), and per struct type
    (`struct tag`) the initializer to call on a pointer to it and every initializer candidate.
    """

    structs: dict[str, dict] = field(default_factory=dict)
    pointer_free_records: set[str] = field(default_factory=set)
    probed: bool = False
    inits: dict[str, str] = field(default_factory=dict)
    candidates: dict[str, set[str]] = field(default_factory=dict)
    records: dict[str, dict] = field(default_factory=dict)
    # Opaque handles (`handle_functions`): per function, parameter index -> handle type; per handle
    # type, its constructor, its destructor and every function named like a destructor of it.
    handles: dict[str, dict[int, str]] = field(default_factory=dict)
    ctors: dict[str, str] = field(default_factory=dict)
    dtors: dict[str, str] = field(default_factory=dict)
    dtor_names: dict[str, set[str]] = field(default_factory=dict)
    # Per handle type whose destructor frees it, the destructor-named `close` that runs first
    # (`handle_closers`: libmodbus's `modbus_close(ctx); modbus_free(ctx);`).
    closers: dict[str, str] = field(default_factory=dict)
    returns: dict[str, str] = field(default_factory=dict)  # function -> the handle type it returns
    # Out-parameter handles (`outparam_constructors`): per function, parameter index -> the handle type
    # it writes through `H **`; per handle type, the out-parameter constructor chosen (when no
    # constructor returns it) with its out index, every candidate, and the parent handle the chosen
    # one takes (parameter index, type): a child handle the parent owns.
    outs: dict[str, dict[int, str]] = field(default_factory=dict)
    out_ctors: dict[str, tuple[str, int]] = field(default_factory=dict)
    out_ctor_names: dict[str, set[str]] = field(default_factory=dict)
    parents: dict[str, tuple[int, str]] = field(default_factory=dict)
    # Function-pointer parameters whose prototype the layout probe spelled (`callback_prototypes`), and
    # the callback stubs the cases use (stub name -> its file-scope definition, `callback_stub`).
    callbacks: dict[str, dict[int, dict[str, Any]]] = field(default_factory=dict)
    stubs: dict[str, str] = field(default_factory=dict)
    # Pointers to an enum the headers name by a typedef (`enum_pointer_spellings`): per function,
    # parameter index -> {type, pointee} as the declaration writes them (`cls_t *`, `cls_t`). A pointer
    # to an anonymous enum (`enum __anonenum_cls_t_7 *` in the model) is spelled only through these.
    enum_ptrs: dict[str, dict[int, dict[str, str]]] = field(default_factory=dict)
    # Pointers to a qualified pointer (`qualified_pointer_spellings`): per function, parameter index ->
    # {type, pointee} as the declaration writes them (`const char **`, `const char *`). The model drops
    # the nested `const` (`char **`), which a compiler refuses to pass (gcc 14) or warns about (clang).
    qual_ptrs: dict[str, dict[int, dict[str, str]]] = field(default_factory=dict)
    # Anonymous structs and unions a header names by a typedef (`anon_record_tags`): the model's tag
    # -> the typedef name (`struct __anonstruct_ngx_str_t_13` -> `ngx_str_t`). An object of such a
    # type is declared, cast and sized only through these; `structs` holds its layout under both.
    anon_tags: dict[str, str] = field(default_factory=dict)
    # Struct objects (`struct_destructors`): per struct type, the destructor that releases what an
    # initializer set up in it, and every function named like a destructor of it.
    struct_dtors: dict[str, str] = field(default_factory=dict)
    struct_dtor_names: dict[str, set[str]] = field(default_factory=dict)
    # Per struct type, the destructor that frees an object a constructor returned (`struct_freers`:
    # libmodbus's `modbus_mapping_free` for `modbus_mapping_new*`).
    struct_freers: dict[str, str] = field(default_factory=dict)
    # Argument domains (`_domain_rules`): per function, enum parameter index -> the enum's declared
    # constants (`param_enums`); the functions whose header returns a `const` pointee
    # (`const_returns`); the functions that reach an allocator through the model's call sites
    # (`allocating_functions`); per function, the formal names of its limits (`limit_parameters`).
    enum_params: dict[str, dict[int, list[str]]] = field(default_factory=dict)
    const_returns: set[str] = field(default_factory=set)
    allocating: set[str] = field(default_factory=set)
    limits: dict[str, set[str]] = field(default_factory=dict)
    # Per struct type, notes explaining cross-cluster initializers skipped for exceeding cluster limits.
    init_skip_notes: dict[str, list[str]] = field(default_factory=dict)
    # Per function, parameter index -> (">=" or "<=", constant) of a lone range bound (`bound_forwards`).
    bounds: dict[str, dict[int, tuple[str, str]]] = field(default_factory=dict)
    # Rule G: the struct types a doc comment documents as NULL for a default (`null_default_records`);
    # whether a table of function pointers may get harness functions (False after a stub failed to
    # compile, as for callback parameters); per struct type, its destructor that also takes tables
    # (`struct_owners`: the chosen one, every one, and the table types they take) and its producers,
    # best first (`struct_producers`).
    null_defaults: set[str] = field(default_factory=set)
    table_stubs: bool = True
    owners: dict[str, str] = field(default_factory=dict)
    owner_names: dict[str, set[str]] = field(default_factory=dict)
    owner_tables: dict[str, set[str]] = field(default_factory=dict)
    producers: dict[str, list[str]] = field(default_factory=dict)
    # P2A (FRAMAC_API_TRUST_SCHEMA): gated schema/trust/builder/hygiene metadata.
    trust_schema: bool = False
    ctor_cands: dict[str, list[str]] = field(default_factory=dict)
    byval_inits: set[str] = field(default_factory=set)
    schema_inits: dict[str, tuple[int, str]] = field(default_factory=dict)
    schema_globals: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    schema_externs: dict[str, str] = field(default_factory=dict)
    # Per function, per argument index: the string the recorded traces pass most often there
    # (`recorded_strings`), the literal of a trusted string parameter (`_trusted_string_arg`).
    trusted_strings: dict[str, dict[int, str]] = field(default_factory=dict)
    # Per function, per argument index: the integers the recorded traces pass there, (byte width,
    # unsigned value), most frequent first (`recorded_scalars`): what a trusted scalar takes in a
    # sequence case.
    trusted_scalars: dict[str, dict[int, list[tuple[int, int]]]] = field(default_factory=dict)
    # Per function: argument indices where recorded seed traces observed a non-empty, non-zero byte
    # buffer (`b` record) on entry (`recorded_input_buffers`), evidencing that a non-`const` byte
    # pointer pair carries input data (including in-place read/write buffers).
    recorded_input_buffers: dict[str, set[int]] = field(default_factory=dict)
    # Functions that transitively call `_HEAP_SIZE_PROBERS` (`malloc_usable_size` etc.): their
    # writable byte buffers are heap-allocated (`calloc`/`free`) rather than `static` arrays.
    heap_buffer_fns: set[str] = field(default_factory=set)
    # Functions that transitively call `free` (used to give `*_free*(byte *)` helpers heap memory).
    freeing: set[str] = field(default_factory=set)
    # Per global-state setup function, the trace-observed 0-arg global teardown function (`Crypto_Shutdown`)
    # that releases its global allocations/state after a single case or teardown-less sequence.
    global_teardown: dict[str, str] = field(default_factory=dict)
    # Per function, canonical/raw record pointee types whose non-const pointer parameter may be
    # stored in a non-const global pointer that its global teardown frees (allocate with calloc)
    # vs retains without a freeing teardown (allocate static so it never dangles past return).
    global_freed_ptrs: dict[str, set[str]] = field(default_factory=dict)
    global_retained_ptrs: dict[str, set[str]] = field(default_factory=dict)
    # Functions whose global_variables type metadata is known, allowing safe single-case global
    # teardown even when the function takes non-const record pointer parameters.
    global_types_known: set[str] = field(default_factory=set)
    # Fuzz-only per-case probe telemetry (FRAMAC_HARNESS_PROBE, default on; =off disables).
    probe_telemetry: bool = False


class _Case:
    """One dispatch case under construction: its statements, input slots and the rest-of-input binding."""

    def __init__(
        self,
        spare: int,
        api: ApiInfo | None = None,
        calls: int = 1,
        *,
        probe_telemetry: bool | None = None,
        probe_selector: str = "harness_selector",
    ) -> None:
        self.spare = spare
        self.api = api or ApiInfo()
        self.ncalls = calls
        self.probe_telemetry: bool = True if probe_telemetry is None else bool(probe_telemetry)
        self.probe_selector: str = probe_selector
        self.decls: list[str] = []
        self.post: list[str] = []
        self.slots: list[dict[str, Any]] = []
        self.rest: dict[str, Any] | None = None
        self.inits: list[dict[str, Any]] = []
        self.notes: list[str] = []
        self.declared: set[str] = set()
        # Frees of heap outputs of an initializer or constructor call (rule F), placed after the
        # releases of the call they were built for.
        self.owned_frees: list[str] = []
        self.schema_instance: str | None = None
        self.builder: str | None = None
        # A sequence case replays calls the target's tests made: a trusted scalar takes one of the
        # values they passed there (`ApiInfo.trusted_scalars`) instead of 0.
        self.recorded_scalars = False

    def declare(self, name: str) -> str:
        """
        `name`, recorded as a variable this case declares. Every declaration the generator emits goes
        through here: a name that is not a C identifier, or one the case already declared, would be a
        compile error blamed on the target's headers, so the case is refused instead (`_DeclError`).
        """
        if not _IDENT_RE.fullmatch(name):
            raise _DeclError(f"generator defect: variable name {name!r} is not a C identifier")
        if name in self.declared:
            raise _DeclError(f"generator defect: variable {name!r} would be declared twice in the case")
        self.declared.add(name)
        return name

    def slot(
        self, var: str, size: int | None, call: int, param: int, kind: str, addr: bool = True, **extra: Any
    ) -> None:
        ref = f"&{var}" if addr else var
        self.decls.append(
            f"if (fuzz_len >= fuzz_off + sizeof({var})) {{ memcpy({ref}, {FUZZ_COPY}, sizeof({var}));"
            f" fuzz_off += sizeof({var}); }}"
        )
        self.slots.append({"call": call, "param": param, "size": size, "kind": kind, **extra})

    def bool_slot(self, var: str, call: int, param: int, kind: str, **extra: Any) -> None:
        """
        A `_Bool` read from the input: only 0 and 1 are values of the type (any other byte is undefined
        behavior in the harness itself, which UBSan reports at the first load), so the byte's low bit.
        """
        self.slot(var, 1, call, param, kind, **extra)
        self.decls.append(f"{{ unsigned char fc_b; memcpy(&fc_b, &{var}, 1); {var} = (fc_b & 1U) != 0; }}")

    def note(self, call: int, param: int, why: str) -> None:
        self.notes.append(f"call {call} argument {param}: {why}")

    def layout(self, kind: str, calls: list[str]) -> dict[str, Any]:
        out: dict[str, Any] = {"kind": kind, "calls": calls, "slots": self.slots, "rest": self.rest}
        if self.inits:
            out["inits"] = self.inits
        if self.notes:
            out["notes"] = self.notes
        if self.schema_instance:
            out["schema_instance"] = self.schema_instance
        if self.builder:
            out["builder"] = self.builder
        return out

    def statements(self, calls: list[str]) -> str:
        prefix = [f"FRAMAC_PROBE_CASE_START({self.probe_selector});"] if self.probe_telemetry else []
        body = [*prefix, "size_t fuzz_off = 0;", *self.decls, *self.post, *calls, "(void)fuzz_off;"]
        return " ".join(body)


def _name(formals: list[dict], i: int) -> str | None:
    if i < len(formals) and isinstance(formals[i], dict) and isinstance(formals[i].get("name"), str):
        return formals[i]["name"]
    return None


def _charlike(p: dict) -> bool:
    return p.get("pointee") in _CHAR_POINTEES or p.get("pointee") == ""


def _is_pair(params: list[dict], i: int, formals: list[dict] | None = None) -> bool:
    """A byte pointer followed by a length (never an enum): a (buffer, length) pair."""
    p = params[i]
    nxt = params[i + 1] if i + 1 < len(params) else None
    return p["kind"] == "ptr" and _charlike(p) and nxt is not None and is_length(nxt, _name(formals or [], i + 1))


def _is_buf_len_ptr_pair(params: list[dict], i: int, formals: list[dict] | None = None) -> bool:
    """
    A byte pointer followed by a pointer to a length-named integer (`uint8_t *ingest, int *len_ingest`):
    a (buffer, length *) pair where the length is passed by pointer (often in-out).
    """
    p = params[i]
    nxt = params[i + 1] if i + 1 < len(params) else None
    return p["kind"] == "ptr" and _charlike(p) and nxt is not None and is_length_ptr(nxt, _name(formals or [], i + 1))


def _len_cap_expr(ctype: str, buf_expr: str) -> str:
    """Upper bound expression for `rest_n` so casting to `ctype` never truncates or overflows."""
    limit = _SCALAR_MAX_POS.get(ctype)
    if limit is None:
        return buf_expr
    return f"({buf_expr} < {limit}U ? {buf_expr} : {limit}U)"


def _rest_len_post(ln: str, ctype: str) -> str:
    """Statement setting `ln` to remaining input bytes, clamped to `ctype`'s positive range if narrow."""
    limit = _SCALAR_MAX_POS.get(ctype)
    clamp = f"if (rest_n > {limit}U) {{ rest_n = {limit}U; }} " if limit is not None else ""
    return f"{{ size_t rest_n = (fuzz_len > fuzz_off) ? (fuzz_len - fuzz_off) : 0U; {clamp}{ln} = ({ctype})rest_n; }}"


def _can_copy_sequence_rest(case: _Case, call: int) -> bool:
    """Whether an earlier call in this sequence already claimed `case.rest` as bytes."""
    return (
        isinstance(case.rest, dict)
        and case.rest is not _RESERVED_REST
        and case.rest.get("kind") == "bytes"
        and case.rest.get("call") != call
    )


def _lone_output(params: list[dict], formals: list[dict], i: int) -> bool:
    return (
        params[i]["kind"] == "ptr"
        and not str(params[i].get("pointee") or "").endswith("*")
        and not _is_pair(params, i, formals)
        and not _is_buf_len_ptr_pair(params, i, formals)
        and not _is_input(formals, i)
    )


_BYTE_POINTEES = frozenset({"char", "signed char", "unsigned char", "void"})


def _bsd_queue_head_fields(lay: dict | None) -> tuple[str, str] | None:
    """
    BSD `TAILQ_HEAD` / `STAILQ_HEAD` layout: a 2-pointer struct whose fields match
    `(tqh_first, tqh_last)` or `(stqh_first, stqh_last)`. Leaving `tqh_last == NULL` crashes
    `TAILQ_INSERT_TAIL` (`*head->tqh_last = elm`) immediately.
    """
    if not isinstance(lay, dict) or lay.get("what") != "struct":
        return None
    fields = list(lay.get("fields") or [])
    if len(fields) != 2 or not all(isinstance(f, dict) and f.get("kind") == "ptr" for f in fields):
        return None
    pair = (str(fields[0].get("name") or ""), str(fields[1].get("name") or ""))
    if pair in (("tqh_first", "tqh_last"), ("stqh_first", "stqh_last")):
        return pair
    return None


_RESERVED_REST: dict[str, Any] = {"reserved": True}

_SCALAR_SPELLING_RE = re.compile(r"^[A-Za-z_][\w ]*$")


def _range_partner(a: str | None, b: str | None) -> bool:
    """Whether formals `a` and `b` are the bounds of one range, `a` the lower (rule A)."""
    wa, wb = _words(a), _words(b)
    if not wa or len(wa) != len(wb):
        return False
    diff = [(x, y) for x, y in zip(wa, wb, strict=True) if x != y]
    return len(diff) == 1 and diff[0] in _RANGE_WORDS


@dataclass
class _EntryTrust:
    """Resolved per-function threat-model metadata (S1, FRAMAC_API_TRUST_SCHEMA)."""

    input_role: str | None = None
    attacker_params: list[str] | None = None
    trusted_caller: bool = False


_ANON_TAG_RE = re.compile(r"\b(struct|union|enum)\s+__anon\w*")

_ANON_ENUM_RE = re.compile(r"enum\s+__anon\w*")

_ANON_RECORD_RE = re.compile(r"\b(struct|union)\s+__anon\w*")

_OBJECT_ARRAY_RE = re.compile(r"^(?P<elem>[^\[\]]+?)\s*(?P<dims>(?:\[\d+\])+)$")

_OBJECT_BASE_RE = re.compile(r"[A-Za-z_]\w*(?: [A-Za-z_]\w*)*")


def c_string_literal(data: bytes) -> str:
    """
    `data` as one C string literal on one line: printable ASCII as it is, every other byte, the
    quote, the backslash and `?` (no trigraph) as a three-digit octal escape, which never runs into
    the character after it.
    """
    out = ['"']
    for b in data:
        out.append(chr(b) if 0x20 <= b < 0x7F and chr(b) not in '"\\?' else f"\\{b:03o}")
    return "".join(out) + '"'


def _object_decl(ctype: str, var: str) -> tuple[str, bool] | None:
    """(`<type> var` for an object type of a call site (`struct tag`, `char[80]`), whether it is an array)."""
    t = " ".join(ctype.split())
    m = _OBJECT_ARRAY_RE.match(t)
    elem = m.group("elem").strip() if m else t
    if not _OBJECT_BASE_RE.fullmatch(elem):
        return None
    return f"{elem} {var}{m.group('dims') if m else ''}", m is not None


def still_skipped(layouts: Sequence[dict], skipped: dict[str, str]) -> dict[str, str]:
    """`skipped` without the entry points a case still calls (a variadic function has several cases)."""
    alive = {lay.get("entry") for lay in layouts if lay.get("entry")}
    return {k: v for k, v in skipped.items() if k not in alive}


def _is_path_name(name: str) -> bool:
    words = [w.lower() for w in _NAME_WORD_RE.findall(name)]
    pairs = zip(words, words[1:], strict=False)
    return any(w in _PATH_WORDS for w in words) or any(p in _PATH_WORD_PAIRS for p in pairs)


class _ClusterInitBudget:
    """
    Size budget for selecting cross-cluster struct initializers/destructors on a within-limit
    `address_flow` cluster (decision D2 / B7): prefer in-cluster candidates and reject any
    cross-cluster helper whose combined `flow_reach(anchors + [cand])` exceeds the split limits.
    """

    def __init__(self, dag: dict, sub: dict) -> None:
        import unit_split

        self._unit_split = unit_split
        self.dag_fns: dict[str, dict] = dag.get("functions") or {}
        self.dag_gvars: dict[str, dict] = dag.get("global_variables") or {}
        self.anchors: list[str] = list(sub.get("anchors") or [])
        self.sub_fns: set[str] = set(sub.get("functions") or [])
        self.sub_names: set[str] = {
            str((self.dag_fns.get(k) or {}).get("name") or k.split("#")[-1]) for k in self.sub_fns
        }
        own_keys, all_keys = unit_split.unit_closure_keys(dag, str(sub.get("unit") or ""))
        self.own_set: set[str] = set(own_keys)
        self.within_all: set[str] = set(all_keys)
        limits = dag.get("unit_split") or {}
        self.max_functions: int = int(limits.get("max_functions") or unit_split.MAX_FUNCTIONS)
        self.max_lines: int = int(limits.get("max_lines") or unit_split.MAX_LINES)
        self._keys_by_name: dict[str, list[str]] = {}
        for k in all_keys:
            rec = self.dag_fns.get(k) or {}
            if rec.get("is_static"):
                continue
            fn_name = str(rec.get("name") or k.split("#")[-1])
            self._keys_by_name.setdefault(fn_name, []).append(k)
        self._fits_cache: dict[str, bool] = {}

    def in_cluster(self, name: str) -> bool:
        return name in self.sub_names

    def fits(self, name: str) -> bool:
        if name in self.sub_names:
            return True
        if name in self._fits_cache:
            return self._fits_cache[name]
        cand_keys = self._keys_by_name.get(name) or []
        if not cand_keys:
            self._fits_cache[name] = True
            return True
        reached_all, _ = self._unit_split.flow_reach(
            self.dag_fns, self.dag_gvars, [*self.anchors, *cand_keys], self.within_all
        )
        n_fns, n_lines = self._unit_split.unit_size(self.dag_fns, reached_all & self.own_set)
        ok = n_fns <= self.max_functions and n_lines <= self.max_lines
        self._fits_cache[name] = ok
        return ok


_ERROR_WORD_RE = re.compile(r"(?:^|_)error(?:$|_)|Error(?=[A-Z0-9_]|$)")

_STDIO_FILE_RE = re.compile(r"\b(?:FILE|struct _IO_FILE)\b")


def _dtor_rank(name: str) -> tuple[bool, str]:
    """A destructor named for freeing first (`modbus_free` over `modbus_close`), then the name."""
    return (not _FREEING_DTOR_RE.search(name), name)


@dataclass
class OutParamConstructors:
    """`outparam_constructors`: what `ApiInfo` takes (`outs`, `out_ctors`, `out_ctor_names`, `parents`) and the records."""

    outs: dict[str, dict[int, str]] = field(default_factory=dict)
    ctors: dict[str, tuple[str, int]] = field(default_factory=dict)
    names: dict[str, set[str]] = field(default_factory=dict)
    parents: dict[str, tuple[int, str]] = field(default_factory=dict)
    records: dict[str, dict] = field(default_factory=dict)


def _single_record_pointee(ctype: str) -> str | None:
    """For a single-level pointer-to-record type (`T *`, not `T **` / array / fn-ptr), return normalized `T`."""
    s = _spelled(ctype)
    if not s or "[" in s or "(" in s or s.count("*") != 1 or not s.endswith("*"):
        return None
    inner = _spelled(s[:-1])
    if not inner:
        return None
    # Reject primitive/void pointers; accept named `struct`/`union` tags and record typedefs.
    if inner in SCALAR_BYTES or inner in ("void", "char", "signed char", "unsigned char", "_Bool"):
        return None
    return inner


STATE_MAX_CASES = 96  # stateful cases per harness, after the recorded sequences and lifecycle cases

STATE_MAX_PREFIX = 6  # calls before the entry point in a stateful case (its initializer not counted)

STATE_FEED_CALLS = 4  # data calls a model-built case makes on a context whose initializer reads no data

STATE_REACH_DEPTH = 8  # call-graph depth of `_reach`

_OPENER_WORDS = frozenset({"open", "enter", "begin", "start", "push"})

_CLOSER_WORDS = {"close": "open", "exit": "enter", "leave": "enter", "end": "begin", "stop": "start", "pop": "push"}

_CANCEL_WORDS = frozenset({"cancel", "abort"})  # undo an opener: a closer without a paired name

_SCOPE_WORDS = frozenset({"in", "from", "inside", "within"})

# A function defined in a public header (static) has no symbol to link: a case calls the copy the
# harness compiles from the header, which the layout probe must have seen declared.
HEADER_NOT_VISIBLE = "static header function: the layout probe did not see the harness declare it"

HEADER_VARIADIC = "static header function, variadic: the generator takes no call site for it"

_STUB_NAME_RE = re.compile(r"\bframac_cb_\w+")

SYNTH_PROTO_MARKER = "framac-api-synth-proto:"

_SYNTH_PROTO_LINE_RE = re.compile(r"/\*\s*framac-api-synth-proto:\s*([A-Za-z_]\w*)\s*\*/")

_UNDECLARED_FN_RE = re.compile(
    r"(?:call to undeclared function|implicit declaration of function)\s+['`\u2018]([A-Za-z_]\w*)['`\u2019]"
)

_TAG_USE_RE = re.compile(r"\b(struct|union)\s+([A-Za-z_]\w*)\b")

_CASE_LINE_RE = re.compile(r"\s*case (\d+)U: \{")

_ARRAY_RE = re.compile(r"^(?P<elem>.*\S)\s*\[(?P<n>\d+)\]$")

_POINTER_RE = re.compile(r"\*\s*(?:const|volatile|restrict|__restrict)?\s*$")

_RECORD_TYPE_RE = re.compile(r"^(struct|union|enum)\s+([A-Za-z_]\w*)$")

_UNSUPPORTED_ATTRS = {"PackedAttr", "AlignedAttr", "MaxFieldAlignmentAttr"}

# The spelling older clangs give an anonymous record (`struct (unnamed struct at x.h:2:9)`, `(anonymous
# union at ...)`); clang 19 spells a typedef's anonymous record by the typedef's name (`struct str_t`).
_UNNAMED_RECORD_RE = re.compile(r"\((?:unnamed|anonymous)\b[^()]*\)")


def _spelled(t: str) -> str:
    return " ".join(_QUALIFIERS_RE.sub(" ", t).split())


_FN_POINTER_TYPE_RE = re.compile(r"^(?P<ret>[^()]+?)\s*\(\s*\*\s*\)\s*\((?P<params>.*)\)$")

_FN_TYPE_RE = re.compile(r"^(?P<ret>[^()]+?)\s*\((?P<params>.*)\)$")

_TRAILING_QUALIFIER_RE = re.compile(r"\s*\b(?:const|volatile|restrict|__restrict)\s*$")

_PLAIN_TYPE_RE = re.compile(r"[\w\s*]+")

_TRANSPARENT_EXPRS = frozenset({"ImplicitCastExpr", "ParenExpr", "ConstantExpr"})

CALLBACK_STUB_MARKER = "framac callback stub"

_ERR_LINE_RE = re.compile(
    r"^(?P<file>(?:[A-Za-z]:)?[^:\n]+):(?P<line>\d+):(?P<col>\d+):\s+(?:fatal\s+)?error:\s*(?P<msg>[^\n]*)$",
    re.MULTILINE,
)

_ERROR_OPTION_RE = re.compile(r"-Werror(?:=|$)|-pedantic-errors$")

# The tag clang puts on the warning `_strict_case_flags` makes an error.
_PROMOTED_WARNING = "-Werror,-Wincompatible-pointer-types-discards-qualifiers]"

_ALIAS_DEFINE_RE = re.compile(r"(?m)^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)[ \t]+([A-Za-z_]\w*)[ \t]*$")

HeaderAttempt = tuple[str | None, list[str], dict[str, Any], list[str]]
