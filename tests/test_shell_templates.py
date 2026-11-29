from __future__ import annotations

import shlex
from pathlib import PurePosixPath
from typing import Any

import pytest

import pipeline_make
from shell_templates import RawMake, RawSh, make_var_assign, mk_quote, render_sh

pytestmark = pytest.mark.unit


# ---------------------------------------------------------------------------
# render_sh: happy paths
# ---------------------------------------------------------------------------


def test_render_sh_default_quotes_metacharacters() -> None:
    payload = "a b; $(id) `uname` $HOME 'single' \"double\"\nnext"
    out = render_sh(t"echo {payload}")
    assert out == "echo 'a b; $(id) `uname` $HOME '\"'\"'single'\"'\"' \"double\"\nnext'"


def test_render_sh_default_plain_empty_and_path() -> None:
    empty = ""
    path = PurePosixPath("/tmp/my dir/file.c")
    assert render_sh(t"ls {empty} {path}") == "ls '' '/tmp/my dir/file.c'"


def test_render_sh_argv_format_spec() -> None:
    args = ["gcc", "-DFOO=bar baz", "-O2", "$(id)"]
    assert render_sh(t"exec {args:argv}") == "exec gcc '-DFOO=bar baz' -O2 '$(id)'"
    empty: tuple[str, ...] = ()
    assert render_sh(t"cmd {empty:argv}") == "cmd "


def test_render_sh_int_format_spec() -> None:
    timeout = 30
    neg = -5
    zero = 0
    assert render_sh(t"timeout {timeout:int} {neg:int} {zero:int}") == "timeout 30 -5 0"


def test_render_sh_raw_sh_and_multiple_interpolations() -> None:
    preamble = RawSh("set -eu")
    tag = "my:tag"
    jobs = 4
    out = render_sh(t"#!/bin/sh\n{preamble}\nIMAGE_TAG={tag}\nJOBS={jobs:int}\n")
    assert out == "#!/bin/sh\nset -eu\nIMAGE_TAG=my:tag\nJOBS=4\n"


def test_render_sh_allows_closed_quotes_and_escaped_quotes() -> None:
    x = "hello world"
    assert render_sh(t"echo 'ok' {x}") == "echo 'ok' 'hello world'"
    assert render_sh(t'echo "ok" {x}') == "echo \"ok\" 'hello world'"
    assert render_sh(t"echo 'it'\\''s' {x}") == "echo 'it'\\''s' 'hello world'"
    assert render_sh(t'echo \\"literal\\" {x}') == "echo \\\"literal\\\" 'hello world'"


def test_render_sh_allows_closed_heredocs() -> None:
    x = "after"
    s1 = render_sh(t"cat <<EOF\nhello 'unclosed\nEOF\necho {x}\n")
    assert s1.endswith("echo after\n")

    s2 = render_sh(t"cat <<'EOF'\nbody\nEOF\necho {x}\n")
    assert s2.endswith("echo after\n")

    s3 = render_sh(t'cat <<"EOF"\nbody\nEOF\necho {x}\n')
    assert s3.endswith("echo after\n")

    s4 = render_sh(t"cat <<-EOF\n\tindented\n\t\tEOF\necho {x}\n")
    assert s4.endswith("echo after\n")

    s5 = render_sh(t"cmd <<EOF1 <<EOF2\nfirst\nEOF1\nsecond\nEOF2\necho {x}\n")
    assert s5.endswith("echo after\n")


def test_render_sh_allows_here_string_and_preceding_comment() -> None:
    x = "a b"
    assert render_sh(t"cat <<< {x}") == "cat <<< 'a b'"
    assert render_sh(t"# don't break on apostrophe\necho {x}\n") == "# don't break on apostrophe\necho 'a b'\n"


# ---------------------------------------------------------------------------
# render_sh: rejections
# ---------------------------------------------------------------------------


def test_render_sh_rejects_non_template() -> None:
    not_a_template: Any = "echo hello"
    with pytest.raises(TypeError):
        render_sh(not_a_template)


@pytest.mark.parametrize(
    "make_tpl",
    [
        lambda x: t"echo '{x}'",
        lambda x: t'echo "{x}"',
        lambda x: t'echo "hello \\" {x}"',
        lambda x: t"echo 'a' 'b {x}'",
        lambda x: t"echo \\{x}",
        lambda x: t"echo ok # comment {x}",
    ],
)
def test_render_sh_rejects_quoting_and_comment_context_bugs(make_tpl: Any) -> None:
    with pytest.raises(ValueError):
        render_sh(make_tpl("payload"))


@pytest.mark.parametrize(
    "make_tpl",
    [
        lambda x: t"cat <<EOF\n{x}\nEOF\n",
        lambda x: t"cat <<'EOF'\n{x}\nEOF\n",
        lambda x: t'cat <<"EOF"\n{x}\nEOF\n',
        lambda x: t"cat <<-EOF\n\t{x}\n\tEOF\n",
        lambda x: t"cat <<EOF {x}\nbody\nEOF\n",
        lambda x: t"cat <<{x}\nbody\nEOF\n",
        lambda x: t"cmd <<EOF1 <<EOF2\nfirst\nEOF1\n{x}\nEOF2\n",
    ],
)
def test_render_sh_rejects_unclosed_heredoc(make_tpl: Any) -> None:
    with pytest.raises(ValueError):
        render_sh(make_tpl("payload"))


def test_render_sh_rejects_nul_and_cr() -> None:
    bad_nul = "abc\0def"
    with pytest.raises(ValueError):
        render_sh(t"echo {bad_nul}")

    bad_argv = ["ok", "has\0nul"]
    with pytest.raises(ValueError):
        render_sh(t"exec {bad_argv:argv}")

    with pytest.raises(ValueError):
        render_sh(t"echo ok\r\n")

    with pytest.raises(ValueError):
        render_sh(t"echo ok\0")


def test_render_sh_raw_sh_guardrails() -> None:
    with pytest.raises(ValueError):
        RawSh("echo a\0b")
    with pytest.raises(ValueError):
        RawSh("echo a\rb")
    bad_type: Any = 123
    with pytest.raises(TypeError):
        RawSh(bad_type)

    raw = RawSh("echo 1")
    with pytest.raises(ValueError):
        render_sh(t"{raw:int}")
    with pytest.raises(ValueError):
        render_sh(t"{raw:argv}")
    with pytest.raises(ValueError):
        render_sh(t"{raw:raw}")

    raw_make = RawMake("$(error nope)")
    with pytest.raises(TypeError):
        render_sh(t"echo {raw_make}")


def test_render_sh_rejects_bool_as_int_and_invalid_int() -> None:
    flag = True
    with pytest.raises(TypeError):
        render_sh(t"echo {flag:int}")
    flag_false = False
    with pytest.raises(TypeError):
        render_sh(t"echo {flag_false:int}")
    not_int: Any = "42"
    with pytest.raises(TypeError):
        render_sh(t"echo {not_int:int}")


def test_render_sh_rejects_bare_str_bytes_and_non_str_in_argv() -> None:
    bare_str: Any = "echo hi"
    with pytest.raises(TypeError):
        render_sh(t"exec {bare_str:argv}")
    bare_bytes: Any = b"echo hi"
    with pytest.raises(TypeError):
        render_sh(t"exec {bare_bytes:argv}")
    mixed: Any = ["ok", 42]
    with pytest.raises(TypeError):
        render_sh(t"exec {mixed:argv}")


def test_render_sh_rejects_conversions_and_unknown_specs() -> None:
    x = "abc"
    with pytest.raises(ValueError):
        render_sh(t"echo {x!r}")
    with pytest.raises(ValueError):
        render_sh(t"echo {x!s}")
    with pytest.raises(ValueError):
        render_sh(t"echo {x!a}")
    with pytest.raises(ValueError):
        render_sh(t"echo {x:unknown}")


# ---------------------------------------------------------------------------
# mk_quote
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sample",
    [
        "",
        "plain",
        "with spaces",
        "$VAR",
        "$(shell id)",
        "a#b",
        r"a\#b",
        r"a\\#b",
        "a'b$c#d",
        "-I/path with spaces/inc",
        "--eva-option=-eva-slevel=100",
    ],
)
def test_mk_quote_matches_pipeline_make(sample: str) -> None:
    assert mk_quote(sample) == pipeline_make.mk_quote(sample)


def test_mk_quote_specific_escapes_and_rejections() -> None:
    assert mk_quote("$HOME") == "'$$HOME'"
    assert mk_quote("a#b") == r"'a\#b'"
    assert mk_quote(r"a\#b") == r"'a\\\#b'"
    assert mk_quote(r"a\\#b") == r"'a\\\\\#b'"

    for bad in ("a\nb", "a\rb", "a\0b"):
        with pytest.raises(ValueError):
            mk_quote(bad)

    non_str: Any = 123
    with pytest.raises(TypeError):
        mk_quote(non_str)


# ---------------------------------------------------------------------------
# make_var_assign: happy paths
# ---------------------------------------------------------------------------


def test_make_var_assign_all_format_specs_and_operators() -> None:
    mod = "mod_a-1.2+x"
    rung = "r1"
    sources = ["src/a.c", "src/my file.c"]
    cppflags = ["-I/dir with spaces", "-DFOO=$BAR", "-D#HASH"]
    modules = ["mod_a", "mod_b"]

    assert (
        make_var_assign(t"SOURCES_{mod:ident} := {sources:words}") == "SOURCES_mod_a-1.2+x := src/a.c 'src/my file.c'"
    )
    assert make_var_assign(t"CPPFLAGS_{mod:ident} := {cppflags:shjoin}") == (
        f"CPPFLAGS_mod_a-1.2+x := {mk_quote(shlex.join(cppflags))}"
    )
    assert make_var_assign(t"MODULES := {modules:ident}") == "MODULES := mod_a mod_b"
    assert make_var_assign(t"PROFILE ?= {'standard':word}") == "PROFILE ?= standard"
    assert make_var_assign(t"FLAGS += {'-O2':word}") == "FLAGS += -O2"
    assert make_var_assign(t"EVA_RUNG_{mod:ident}__{rung:ident} = {'1':word}") == "EVA_RUNG_mod_a-1.2+x__r1 = 1"
    assert make_var_assign(t"EMPTY_{mod:ident} :=") == "EMPTY_mod_a-1.2+x :="


def test_make_var_assign_empty_sequences_and_raw_make() -> None:
    empty: list[str] = []
    assert make_var_assign(t"CPPFLAGS_M := {empty:shjoin}") == "CPPFLAGS_M := ''"
    assert make_var_assign(t"SOURCES_M := {empty:words}") == "SOURCES_M := "
    assert make_var_assign(t"MODULES := {empty:ident}") == "MODULES := "

    err_expr = RawMake("$(error scope_paths cannot be passed through make)")
    assert (
        make_var_assign(t"SEED_SCOPE_ARGS = {err_expr}")
        == "SEED_SCOPE_ARGS = $(error scope_paths cannot be passed through make)"
    )


# ---------------------------------------------------------------------------
# make_var_assign: rejections
# ---------------------------------------------------------------------------


def test_make_var_assign_rejects_non_template_and_invalid_lhs() -> None:
    not_tpl: Any = "FOO := bar"
    with pytest.raises(TypeError):
        make_var_assign(not_tpl)

    mod = "m1"
    with pytest.raises(ValueError):
        make_var_assign(t"FOO_{mod:word} := {'1':word}")
    with pytest.raises(ValueError):
        make_var_assign(t"FOO_{mod} := {'1':word}")
    with pytest.raises(ValueError):
        make_var_assign(t"FOO_{[mod]:words} := {'1':word}")
    with pytest.raises(ValueError):
        make_var_assign(t"FOO_{[mod]:shjoin} := {'1':word}")
    with pytest.raises(TypeError):
        make_var_assign(t"FOO_{[mod]:ident} := {'1':word}")

    # Lowercase LHS, missing operator, missing space before RHS
    with pytest.raises(ValueError):
        make_var_assign(t"lower := {'1':word}")
    with pytest.raises(ValueError):
        make_var_assign(t"NO_OP {'1':word}")
    with pytest.raises(ValueError):
        make_var_assign(t"NO_SPACE:={'1':word}")


def test_make_var_assign_rejects_quoting_context_and_raw_misuse() -> None:
    val = "hello"
    with pytest.raises(ValueError):
        make_var_assign(t"FOO := '{val:word}'")
    with pytest.raises(ValueError):
        make_var_assign(t'FOO := "{val:word}"')
    with pytest.raises(ValueError):
        make_var_assign(t"FOO := \\{val:word}")

    raw_make = RawMake("$(error fail)")
    with pytest.raises(ValueError):
        make_var_assign(t"FOO_{raw_make} := {'1':word}")
    with pytest.raises(ValueError):
        make_var_assign(t"FOO := {raw_make:word}")
    with pytest.raises(ValueError):
        RawMake("line1\nline2")
    with pytest.raises(ValueError):
        RawMake("line1\rline2")
    with pytest.raises(ValueError):
        RawMake("line1\0line2")
    bad_raw: Any = 99
    with pytest.raises(TypeError):
        RawMake(bad_raw)

    raw_sh = RawSh("echo 1")
    with pytest.raises(TypeError):
        make_var_assign(t"FOO := {raw_sh}")


def test_make_var_assign_rejects_bad_types_and_idents() -> None:
    bare_str: Any = "a b"
    bare_bytes: Any = b"abc"
    with pytest.raises(TypeError):
        make_var_assign(t"FOO := {bare_str:words}")
    with pytest.raises(TypeError):
        make_var_assign(t"FOO := {bare_bytes:words}")
    with pytest.raises(TypeError):
        make_var_assign(t"FOO := {bare_str:shjoin}")
    with pytest.raises(TypeError):
        make_var_assign(t"FOO := {bare_bytes:shjoin}")
    with pytest.raises(TypeError):
        make_var_assign(t"FOO := {bare_bytes:ident}")
    non_str_word: Any = 42
    with pytest.raises(TypeError):
        make_var_assign(t"FOO := {non_str_word:word}")
    mixed_seq: Any = ["ok", 123]
    with pytest.raises(TypeError):
        make_var_assign(t"FOO := {mixed_seq:words}")
    with pytest.raises(TypeError):
        make_var_assign(t"FOO := {mixed_seq:shjoin}")
    with pytest.raises(TypeError):
        make_var_assign(t"FOO := {mixed_seq:ident}")

    for bad_ident in ("", "-bad", ".bad", "has space", "a$b", "a#b", "a;b", "a" * 129, "caf\u00e9", "ok\n"):
        with pytest.raises(ValueError):
            make_var_assign(t"MODS := {bad_ident:ident}")
        with pytest.raises(ValueError):
            make_var_assign(t"MODS := {[bad_ident]:ident}")


def test_make_var_assign_rejects_cr_lf_nul_conversions_and_bad_specs() -> None:
    for bad in ("a\nb", "a\rb", "a\0b"):
        with pytest.raises(ValueError):
            make_var_assign(t"FOO := {bad:word}")
        with pytest.raises(ValueError):
            make_var_assign(t"FOO := {[bad]:words}")
        with pytest.raises(ValueError):
            make_var_assign(t"FOO := {[bad]:shjoin}")

    with pytest.raises(ValueError):
        make_var_assign(t"FOO := {'a':word}\r")
    with pytest.raises(ValueError):
        make_var_assign(t"FOO := {'a':word}\nBAR := 1")
    with pytest.raises(ValueError):
        make_var_assign(t"FOO := {'a':word}\0")

    x = "abc"
    with pytest.raises(ValueError):
        make_var_assign(t"FOO := {x}")
    with pytest.raises(ValueError):
        make_var_assign(t"FOO := {x:argv}")
    with pytest.raises(ValueError):
        make_var_assign(t"FOO := {x!r:word}")
    with pytest.raises(ValueError):
        make_var_assign(t"FOO := {x!s:word}")
    with pytest.raises(ValueError):
        make_var_assign(t"FOO := {x!a:word}")
