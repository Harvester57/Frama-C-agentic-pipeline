"""Regression tests for multi-line Frama-C `-report-csv` continuation rows.

Frama-C's `-report-csv` emits `complete behaviors` / `disjoint behaviors` (and
other wrapped annotations) across multiple physical lines without CSV quoting,
e.g. `...\\tcomplete behaviors\\tValid\\tcomplete\\n fits, too_big`.
"""

from pathlib import Path

from framac_common import STATUS_UNKNOWN, STATUS_VALID, read_report_csv
from run_wp_function import _tally_wp_report_csv

_USEFULBUF_COPYOFFSET_CSV = (
    "directory\tfile\tline\tfunction\tproperty kind\tstatus\tproperty\n"
    "agents/negotiate-usefulbuf_copyoffset/scratch/work/inc/qcbor\tUsefulBuf.h\t605\t"
    "UsefulBuf_CopyOffset\tassigns clause\tValid\t"
    "assigns *((uint8_t *)Dest.ptr + (uOffset .. (uOffset + Src.len) - 1));\n"
    "agents/negotiate-usefulbuf_copyoffset/scratch/work/src\tUsefulBuf.c\t93\t"
    "UsefulBuf_CopyOffset\tcomplete behaviors\tValid\tcomplete\n"
    " fits, too_big\n"
    "agents/negotiate-usefulbuf_copyoffset/scratch/work/src\tUsefulBuf.c\t93\t"
    "UsefulBuf_CopyOffset\tdisjoint behaviors\tValid\tdisjoint\n"
    " fits, too_big\n"
    "agents/negotiate-usefulbuf_copyoffset/scratch/work/src\tUsefulBuf.c\t99\t"
    "UsefulBuf_CopyOffset\tunsigned_overflow\tValid\t0 <= Dest.len - uOffset\n"
)


def test_read_report_csv_joins_complete_and_disjoint_behavior_continuations(tmp_path: Path) -> None:
    csv_path = tmp_path / "wp_UsefulBuf_CopyOffset_bytes.csv"
    csv_path.write_text(_USEFULBUF_COPYOFFSET_CSV, encoding="utf-8", newline="\n")

    rows = read_report_csv(csv_path)

    assert len(rows) == 4
    assert all(r["line"] > 0 and r["kind"] and r["status_raw"] for r in rows)

    by_kind = {r["kind"]: r for r in rows}
    assert by_kind["complete behaviors"]["status"] == STATUS_VALID
    assert by_kind["complete behaviors"]["line"] == 93
    assert by_kind["complete behaviors"]["function"] == "UsefulBuf_CopyOffset"
    assert by_kind["complete behaviors"]["property"] == "complete fits, too_big"

    assert by_kind["disjoint behaviors"]["status"] == STATUS_VALID
    assert by_kind["disjoint behaviors"]["line"] == 93
    assert by_kind["disjoint behaviors"]["function"] == "UsefulBuf_CopyOffset"
    assert by_kind["disjoint behaviors"]["property"] == "disjoint fits, too_big"


def test_read_report_csv_preserves_unproven_multiline_behavior_rows(tmp_path: Path) -> None:
    csv_path = tmp_path / "unproven_behaviors.csv"
    csv_path.write_text(
        "directory\tfile\tline\tfunction\tproperty kind\tstatus\tproperty\n"
        "src\tfoo.c\t12\tfoo\tcomplete behaviors\tUnknown\tcomplete\n"
        " b1, b2\n"
        "src\tfoo.c\t12\tfoo\tdisjoint behaviors\tValid\tdisjoint\n"
        " b1, b2\n",
        encoding="utf-8",
        newline="\n",
    )

    rows = read_report_csv(csv_path)

    assert len(rows) == 2
    assert rows[0]["kind"] == "complete behaviors"
    assert rows[0]["status"] == STATUS_UNKNOWN
    assert rows[0]["status_raw"] == "Unknown"
    assert rows[0]["line"] == 12
    assert rows[0]["property"] == "complete b1, b2"

    assert rows[1]["kind"] == "disjoint behaviors"
    assert rows[1]["status"] == STATUS_VALID
    assert rows[1]["property"] == "disjoint b1, b2"


def test_read_report_csv_handles_multiple_continuations_tabs_crlf_and_legacy_header(tmp_path: Path) -> None:
    csv_path = tmp_path / "multiline_crlf.csv"
    csv_path.write_bytes(
        b"directory\tfile\tline\tfunction\tproperty kind\tstatus\tproperty\r\n"
        b"src\tbar.c\t20\tbar\tpostcondition\tValid\tx >= 0\r\n"
        b"\t&& y >= 0\r\n"
        b"  && z >= 0\r\n"
        b"src\tbar.c\t21\tbar\tcomplete behaviors\tValid\t\r\n"
        b" a, b\r\n"
    )

    rows = read_report_csv(csv_path)
    assert len(rows) == 2
    assert rows[0]["property"] == "x >= 0 && y >= 0 && z >= 0"
    assert rows[1]["property"] == "a, b"
    assert rows[1]["status"] == STATUS_VALID

    legacy_path = tmp_path / "legacy_multiline.csv"
    legacy_path.write_text(
        "file\tline\tfunction\tkind\tstatus\tannotation\n"
        "bar.c\t10\tbar\tcomplete behaviors\tValid\tcomplete\n"
        " ok, err\n",
        encoding="utf-8",
        newline="\n",
    )
    legacy_rows = read_report_csv(legacy_path)
    assert len(legacy_rows) == 1
    assert legacy_rows[0]["property"] == "complete ok, err"
    assert legacy_rows[0]["status"] == STATUS_VALID


def test_tally_wp_report_csv_has_no_phantom_unproven_goals_on_multiline_behaviors(tmp_path: Path) -> None:
    csv_path = tmp_path / "wp_UsefulBuf_CopyOffset_bytes.csv"
    csv_path.write_text(_USEFULBUF_COPYOFFSET_CSV, encoding="utf-8", newline="\n")

    soundness = {
        "ok": True,
        "tier_a_aborts": [],
        "tier_b_unsound": [],
        "assumed_function_pointer_goals": [],
    }
    tally = _tally_wp_report_csv(
        csv_path,
        c_file=Path("src/UsefulBuf.c"),
        fn_name="UsefulBuf_CopyOffset",
        combined_log="",
        soundness=soundness,
        security_meta=None,
    )

    assert tally["unproven_goals"] == []
    assert soundness["ok"] is True
    assert soundness["tier_b_unsound"] == []
    assert len(tally["proven_goals"]) == 4
    annotations = {g["kind"]: g["annotation"] for g in tally["proven_goals"]}
    assert annotations["complete behaviors"] == "complete fits, too_big"
    assert annotations["disjoint behaviors"] == "disjoint fits, too_big"
