"""Tests for the file-free row -> DuckDB handoff and the silver writer's temp hygiene.

The silver writers used to stage rows in a temp NDJSON file. That file is data on disk in a
format on-access virus scanners inspect as script, and a scanner quarantining it between the
write and DuckDB's open failed the run outright — observed on a June 2026 partition whose CVE
descriptions quote an XSS proof-of-concept. Rows now travel as a bound JSON payload instead.

These tests pin the two properties that keeps: the handoff preserves types and NULLs exactly
(so it is a real substitute for the file path), and the writer creates no intermediate file
and leaves no orphaned temp behind even when the write fails. No network.
"""

import os

import duckdb
import pytest

from src.silver import json_bind
from src.silver.bulk_insert import bulk_insert
from src.silver.transform import SilverRecords
from src.silver.writer import _TABLE_SCHEMA, _write_partition, partition_path, write_silver

_SCHEMA = [("cve_id", "VARCHAR"), ("update", "VARCHAR"), ("tags", "VARCHAR[]"),
           ("is_vulnerable", "BOOLEAN"), ("base_score", "DOUBLE")]


def _expand(rows, schema=_SCHEMA):
    """Round-trip ``rows`` through the bound-payload SELECT and return what DuckDB yields."""
    con = duckdb.connect()
    try:
        return con.execute(json_bind.select_sql(schema),
                           [json_bind.payload(schema, rows)]).fetchall()
    finally:
        con.close()


def test_every_schema_type_round_trips_including_nulls_and_lists():
    rows = [
        {"cve_id": "CVE-1", "update": "sp1", "tags": ["Vendor Advisory", "Patch"],
         "is_vulnerable": True, "base_score": 7.5},
        {"cve_id": "CVE-2", "update": None, "tags": None,
         "is_vulnerable": False, "base_score": None},
        {"cve_id": "CVE-3", "update": "", "tags": [],
         "is_vulnerable": None, "base_score": 0.0},
    ]
    assert _expand(rows) == [
        ("CVE-1", "sp1", ["Vendor Advisory", "Patch"], True, 7.5),
        ("CVE-2", None, None, False, None),
        ("CVE-3", "", [], None, 0.0),
    ]


def test_empty_string_stays_distinct_from_null():
    """The *null, not sentinel* rule: '' must not collapse into NULL, nor NULL into ''."""
    rows = [{"cve_id": "", "update": None, "tags": [""], "is_vulnerable": True,
             "base_score": 1.0}]
    (cve_id, upd, tags, _, _), = _expand(rows)
    assert cve_id == "" and upd is None and tags == [""]


def test_special_characters_survive_the_payload():
    """Quotes, newlines, backslashes and non-BMP text need no escaping when bound."""
    tricky = {"cve_id": "CVE-é中\U0001f600", "update": "a\"b'c",
              "tags": ["x\ny", "tab\there", "back\\slash"],
              "is_vulnerable": True, "base_score": 1.0}
    (cve_id, upd, tags, _, _), = _expand([tricky])
    assert (cve_id, upd, tags) == (tricky["cve_id"], tricky["update"], tricky["tags"])


def test_a_column_missing_from_a_row_lands_as_null():
    (row,) = _expand([{"cve_id": "CVE-1"}])
    assert row == ("CVE-1", None, None, None, None)


def test_projection_follows_schema_order_not_payload_order():
    """Rows are dicts, so column order must come from the schema, not from insertion order."""
    reordered = {"base_score": 9.8, "tags": ["a"], "cve_id": "CVE-1",
                 "is_vulnerable": False, "update": "u"}
    assert _expand([reordered]) == [("CVE-1", "u", ["a"], False, 9.8)]


def test_every_silver_table_schema_is_expandable():
    """Guards against a future column type the structure literal cannot express."""
    for table, schema in _TABLE_SCHEMA.items():
        row = {c: None for c, _ in schema}
        assert _expand([row], schema) == [tuple(None for _ in schema)], table


def test_chunks_bounds_batch_size_and_consumes_lazily():
    consumed = []

    def source():
        for i in range(7):
            consumed.append(i)
            yield {"cve_id": f"CVE-{i}"}

    batches = json_bind.chunks(source(), size=3)
    first = next(batches)
    assert len(first) == 3
    # Lazy: pulling one batch must not have drained the whole generator.
    assert consumed == [0, 1, 2]
    assert [len(b) for b in batches] == [3, 1]


def test_chunks_of_an_empty_source_yields_nothing():
    assert list(json_bind.chunks(iter([]), size=3)) == []


def test_bulk_insert_spans_chunks_and_returns_the_row_count(monkeypatch):
    monkeypatch.setattr(json_bind, "CHUNK_ROWS", 4)
    con = duckdb.connect()
    try:
        con.execute('CREATE TEMP TABLE t ("cve_id" VARCHAR, "base_score" DOUBLE)')
        schema = [("cve_id", "VARCHAR"), ("base_score", "DOUBLE")]
        rows = ([f"CVE-{i}", None if i % 2 else float(i)] for i in range(9))
        assert bulk_insert(con, "t", schema, rows) == 9
        assert con.execute("SELECT COUNT(*) FROM t").fetchone()[0] == 9
        # NULL for odd i in range(9) -> 1, 3, 5, 7.
        assert con.execute("SELECT COUNT(*) FROM t WHERE base_score IS NULL").fetchone()[0] == 4
    finally:
        con.close()


def test_bulk_insert_of_no_rows_is_a_noop():
    con = duckdb.connect()
    try:
        con.execute('CREATE TEMP TABLE t ("cve_id" VARCHAR)')
        assert bulk_insert(con, "t", [("cve_id", "VARCHAR")], []) == 0
        assert con.execute("SELECT COUNT(*) FROM t").fetchone()[0] == 0
    finally:
        con.close()


class _ScannerCon:
    """A connection whose COPY creates the temp sibling and then dies, as a virus scanner
    quarantining the file mid-write makes DuckDB do."""

    def execute(self, sql, params=None):
        target = sql.split("TO '")[1].split("'")[0]
        open(target, "wb").close()  # the temp Parquet now exists on disk
        raise duckdb.IOException("file contains a virus or potentially unwanted software")


def test_failed_partition_write_leaves_no_orphan_temp(tmp_path):
    path = partition_path(str(tmp_path), "cve", "2026-06")
    row = {c: None for c, _ in _TABLE_SCHEMA["cve"]}
    with pytest.raises(duckdb.IOException):
        _write_partition(_ScannerCon(), "cve", path, [row])
    assert os.listdir(os.path.dirname(path)) == []


def test_failure_before_the_copy_propagates_rather_than_masking(monkeypatch, tmp_path):
    """Cleanup must not raise FileNotFoundError over the error that actually broke the run."""
    monkeypatch.setattr(json_bind, "payload",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    path = partition_path(str(tmp_path), "cve", "2026-06")
    row = {c: None for c, _ in _TABLE_SCHEMA["cve"]}
    with pytest.raises(RuntimeError, match="boom"):
        _write_partition(duckdb.connect(), "cve", path, [row])
    assert os.listdir(os.path.dirname(path)) == []


def test_silver_write_stages_nothing_on_disk(tmp_path, monkeypatch):
    """The regression guard: the writer must not create an intermediate file of its own.

    Spies on Python's ``open`` because that is what staged the old temp NDJSON; DuckDB's own
    Parquet write happens in C++ and is the one file this path is allowed to produce.
    """
    import builtins

    real_open = builtins.open
    opened_for_write = []

    def spy(file, mode="r", *args, **kwargs):
        if any(m in mode for m in ("w", "a", "x", "+")):
            opened_for_write.append(str(file))
        return real_open(file, mode, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", spy)

    rec = SilverRecords()
    rec.cve.append({"cve_id": "CVE-2026-0001",
                    "description": "XSS via <script>eval(atob('YWxlcnQoMSk='))</script>",
                    "published": "2026-06-01T00:00:00", "last_modified": None,
                    "vuln_status": None, "source_identifier": None, "month": "2026-06"})
    write_silver(rec, silver_root=str(tmp_path))

    assert [p for p in opened_for_write if str(tmp_path) in p] == []
    partition_dir = os.path.dirname(partition_path(str(tmp_path), "cve", "2026-06"))
    assert os.listdir(partition_dir) == ["data.parquet"]
