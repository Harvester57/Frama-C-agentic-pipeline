"""Unit tests for scripts/flag_validation.py."""

from __future__ import annotations

import shlex

import pytest

from flag_validation import (
    serialize_shell_flags,
    validate_c_ident,
    validate_machdep,
    validate_path_arg,
    validate_wl_value,
)

pytestmark = pytest.mark.unit


class TestValidatePathArg:
    @pytest.mark.parametrize(
        "path",
        [
            "foo.c",
            "/usr/include/stdio.h",
            "./-leading-dash.c",
            "dir/sub-dir/file_1.c",
            "dir/path with spaces/file.h",
            "dir/user@host/file.c",
            "C:/work/file.c",
        ],
    )
    def test_accepts_valid_paths(self, path: str) -> None:
        assert validate_path_arg(path) == path

    def test_rejects_empty_string(self) -> None:
        with pytest.raises(ValueError, match="empty"):
            validate_path_arg("")

    @pytest.mark.parametrize("bad", ["@file", "@/tmp/response.rsp", "@", "@-flag"])
    def test_rejects_response_file_prefix(self, bad: str) -> None:
        with pytest.raises(ValueError, match="@"):
            validate_path_arg(bad)
        with pytest.raises(ValueError, match="@"):
            validate_path_arg(bad, allow_leading_dash=True)

    @pytest.mark.parametrize("flag_like", ["-fplugin=/tmp/evil.so", "-o", "--help", "-"])
    def test_rejects_leading_dash_by_default(self, flag_like: str) -> None:
        with pytest.raises(ValueError, match="-"):
            validate_path_arg(flag_like)

    @pytest.mark.parametrize("flag_like", ["-fplugin=/tmp/ok.so", "-I/usr/include", "-"])
    def test_allows_leading_dash_when_opted_in(self, flag_like: str) -> None:
        assert validate_path_arg(flag_like, allow_leading_dash=True) == flag_like

    @pytest.mark.parametrize(
        "bad",
        [
            "foo\nbar.c",
            "foo.c\n",
            "\nfoo.c",
            "foo\rbar.c",
            "foo.c\r\n",
            "foo\x00bar.c",
            "\x00",
        ],
    )
    def test_rejects_control_chars(self, bad: str) -> None:
        with pytest.raises(ValueError):
            validate_path_arg(bad)
        with pytest.raises(ValueError):
            validate_path_arg(bad, allow_leading_dash=True)

    def test_rejects_non_str(self) -> None:
        with pytest.raises(TypeError):
            validate_path_arg(b"foo.c")  # type: ignore[arg-type]


class TestValidateWlValue:
    @pytest.mark.parametrize(
        "value",
        [
            "/usr/lib/x86_64-linux-gnu",
            "/opt/target/lib",
            "$ORIGIN/../lib",
            "rel/path/lib_1.0",
            "-rpath-target",
        ],
    )
    def test_accepts_valid_wl_values(self, value: str) -> None:
        assert validate_wl_value(value) == value

    def test_rejects_empty_string(self) -> None:
        with pytest.raises(ValueError, match="empty"):
            validate_wl_value("")

    @pytest.mark.parametrize(
        "bad",
        [
            "/usr/lib,--dynamic-linker=/tmp/evil",
            ",",
            "a,b",
            "/a/b,",
        ],
    )
    def test_rejects_comma_option_splitting(self, bad: str) -> None:
        with pytest.raises(ValueError, match=","):
            validate_wl_value(bad)

    @pytest.mark.parametrize(
        "bad",
        [
            "/tmp/my lib",
            "/tmp/lib\tdir",
            "/tmp/lib\ndir",
            "/tmp/lib\rdir",
            "/tmp/lib\vdir",
            "/tmp/lib\fdir",
            "/tmp/lib\u00a0dir",
            " ",
        ],
    )
    def test_rejects_whitespace(self, bad: str) -> None:
        with pytest.raises(ValueError):
            validate_wl_value(bad)

    @pytest.mark.parametrize("bad", ["/tmp/lib\x00evil", "\x00"])
    def test_rejects_nul(self, bad: str) -> None:
        with pytest.raises(ValueError):
            validate_wl_value(bad)

    def test_rejects_non_str(self) -> None:
        with pytest.raises(TypeError):
            validate_wl_value(123)  # type: ignore[arg-type]


class TestValidateCIdent:
    @pytest.mark.parametrize(
        "ident",
        [
            "main",
            "eva_main",
            "_private",
            "__fc_entry_1",
            "A",
            "_",
            "parse_packet_v2",
        ],
    )
    def test_accepts_valid_c_idents(self, ident: str) -> None:
        assert validate_c_ident(ident) == ident

    @pytest.mark.parametrize(
        "bad",
        [
            "",
            "1abc",
            "0",
            "foo-bar",
            "foo.bar",
            "foo bar",
            "foo;bar",
            "@foo",
            "-foo",
            "foo\n",
            "foo\r",
            "foo\x00",
            "caf\u00e9",
            "\u03b1\u03b2",
            "foo_\u0662",
            "a\u200bb",
        ],
    )
    def test_rejects_invalid_c_idents(self, bad: str) -> None:
        with pytest.raises(ValueError):
            validate_c_ident(bad)

    def test_rejects_non_str(self) -> None:
        with pytest.raises(TypeError):
            validate_c_ident(None)  # type: ignore[arg-type]


class TestValidateMachdep:
    @pytest.mark.parametrize(
        "machdep",
        [
            "gcc_x86_64",
            "x86_64",
            "x86_32",
            "msvc_x86_64",
            "arm-linux.32",
            "custom_1.0",
        ],
    )
    def test_accepts_valid_machdeps(self, machdep: str) -> None:
        assert validate_machdep(machdep) == machdep

    @pytest.mark.parametrize(
        "bad",
        [
            "",
            "-gcc_x86_64",
            "-wp",
            "--help",
            "-",
            "gcc x86_64",
            "gcc_x86_64;id",
            "gcc_x86_64\n",
            "gcc_x86_64\r",
            "gcc_x86_64\x00",
            "@machdep",
            "dir/machdep",
            "a,b",
            "gcc_x86_64\u00e9",
            "x86_\uff16\uff14",
        ],
    )
    def test_rejects_invalid_machdeps(self, bad: str) -> None:
        with pytest.raises(ValueError):
            validate_machdep(bad)

    def test_rejects_non_str(self) -> None:
        with pytest.raises(TypeError):
            validate_machdep(b"gcc_x86_64")  # type: ignore[arg-type]


class TestSerializeShellFlags:
    def test_empty_sequence(self) -> None:
        assert serialize_shell_flags([]) == ""
        assert serialize_shell_flags(()) == ""

    def test_simple_flags(self) -> None:
        tokens = ["-I/usr/include", "-DFOO=1", "-O2"]
        result = serialize_shell_flags(tokens)
        assert result == "-I/usr/include -DFOO=1 -O2"
        assert shlex.split(result) == tokens

    def test_quotes_spaces_and_metacharacters(self) -> None:
        tokens = [
            "-I/tmp/my dir",
            "-DMSG=a;b $(id)",
            "-include",
            "a'b.h",
            "",
        ]
        result = serialize_shell_flags(tokens)
        assert shlex.split(result) == tokens

    def test_accepts_tuple_sequence(self) -> None:
        tokens = ("-DFOO=bar baz", "-Wall")
        assert shlex.split(serialize_shell_flags(tokens)) == list(tokens)

    @pytest.mark.parametrize("bad", ["-I/usr/include", b"-I/usr/include", bytearray(b"-I/usr/include")])
    def test_rejects_bare_str_or_bytes(self, bad: object) -> None:
        with pytest.raises(TypeError):
            serialize_shell_flags(bad)  # type: ignore[arg-type]

    @pytest.mark.parametrize("bad_tokens", [[123], ["-Wall", None], [b"-O2"]])
    def test_rejects_non_str_elements(self, bad_tokens: list[object]) -> None:
        with pytest.raises(TypeError):
            serialize_shell_flags(bad_tokens)  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        "bad_token",
        [
            "-DFOO=a\nb",
            "-DFOO=a\rb",
            "-DFOO=a\x00b",
            "\n",
            "\r",
            "\x00",
        ],
    )
    def test_rejects_control_chars_in_tokens(self, bad_token: str) -> None:
        with pytest.raises(ValueError):
            serialize_shell_flags(["-Wall", bad_token])
