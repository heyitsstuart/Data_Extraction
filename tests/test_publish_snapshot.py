"""Tests for the publish step — the serving-stack foundation (issue 122).

External behaviour only, at the new publish seam: given a built warehouse, publishing
into a temp serve root must produce a complete, versioned, immutable snapshot bundle
(Parquet + CSV per registered mart, a read-only serve warehouse, and a manifest), flip
the `current` pointer atomically, be idempotent, prune old snapshots without ever
removing the current one, and — through the CLI — record one ledger row and refuse a
concurrent second run (exit 3). Nothing is asserted about query text or file internals
beyond the published contract. No network.
"""

import json
import os

import duckdb
import pytest

from src.ledger.runs_ledger import RunsLedger
from src.load.run_load import MART_VIEWS, run_from_silver
from src.publish.snapshot import (
    EXIT_LOCKED,
    LEDGER_STAGE,
    main,
    publish_snapshot,
    read_current,
)
from src.silver.cpe_dictionary import write_cpe_dictionary
from src.silver.cwe_catalog import write_cwe_catalog
from src.silver.epss import write_epss
from src.silver.kev import write_kev
from src.silver.legacy_union import transform_legacy_records
from src.silver.writer import write_silver

from tests.test_load_warehouse import _CVE, _CPE, _CVSS, _CPE_DICT

# KEV + EPSS populated so the manifest's high-water marks (KEV catalog date, EPSS score
# date) are real values, not NULL.
_KEV = [{
    "cve_id": "CVE-2024-0001", "vendor_project": "Apache", "product": "Syncope",
    "vulnerability_name": "Apache Syncope RCE", "date_added": "2024-02-10",
    "short_description": "RCE.", "required_action": "Patch.",
    "due_date": "2020-01-01", "known_ransomware_use": True,
}]
_EPSS = [{"cve_id": "CVE-2024-0001", "epss_score": 0.97531,
          "epss_percentile": 0.99012, "score_date": "2024-03-15"}]


@pytest.fixture
def warehouse(tmp_path):
    """A real on-disk warehouse built from tiny silver fixtures (KEV + EPSS populated)."""
    silver = tmp_path / "silver"
    write_silver(transform_legacy_records(_CVE, _CPE, _CVSS), silver_root=str(silver))
    write_cpe_dictionary(_CPE_DICT, silver_root=str(silver))
    write_kev(_KEV, silver_root=str(silver))
    write_epss(_EPSS, silver_root=str(silver))
    write_cwe_catalog([], silver_root=str(silver))
    db = tmp_path / "warehouse.duckdb"
    run_from_silver(silver_dir=str(silver), db_path=str(db))
    return str(db)


@pytest.fixture
def serve_root(tmp_path):
    return str(tmp_path / "serve")


def _snapshot_dir(serve_root, snapshot_id):
    return os.path.join(serve_root, "snapshots", snapshot_id)


def _manifest(serve_root, snapshot_id):
    with open(os.path.join(_snapshot_dir(serve_root, snapshot_id), "manifest.json"),
              encoding="utf-8") as f:
        return json.load(f)


# --- bundle completeness --------------------------------------------------------------

def test_publish_writes_parquet_and_csv_per_registered_mart(warehouse, serve_root):
    summary = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root)
    d = _snapshot_dir(serve_root, summary["snapshot_id"])
    for mart in MART_VIEWS:
        assert os.path.exists(os.path.join(d, "marts", f"{mart}.parquet")), mart
        assert os.path.exists(os.path.join(d, "marts", f"{mart}.csv")), mart


def test_publish_writes_serve_warehouse_and_manifest(warehouse, serve_root):
    summary = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root)
    d = _snapshot_dir(serve_root, summary["snapshot_id"])
    assert os.path.exists(os.path.join(d, "serve.duckdb"))
    assert os.path.exists(os.path.join(d, "manifest.json"))


def test_serve_warehouse_holds_every_mart_and_is_queryable(warehouse, serve_root):
    summary = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root)
    d = _snapshot_dir(serve_root, summary["snapshot_id"])
    con = duckdb.connect(os.path.join(d, "serve.duckdb"), read_only=True)
    try:
        tables = {r[0] for r in con.execute("SHOW TABLES").fetchall()}
        assert set(MART_VIEWS) <= tables
        # cve_catalog_mart holds one row per CVE (3 fixtures) — proves it is real data.
        assert con.execute("SELECT count(*) FROM cve_catalog_mart").fetchone()[0] == 3
    finally:
        con.close()


def test_serve_warehouse_ships_a_queryable_fts_index(warehouse, serve_root):
    # The publish step builds the FTS index INTO the snapshot's serve warehouse (issue 125),
    # so it ships in the bundle and the API never builds indexes at request time. The shared
    # fixture's descriptions are stopwords, so assert the index ships and is queryable
    # read-only rather than a specific content hit: the fts_main_cve_catalog_mart schema
    # exists and match_bm25 runs (a query miss yields no rows, never an error).
    summary = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root)
    d = _snapshot_dir(serve_root, summary["snapshot_id"])
    con = duckdb.connect(os.path.join(d, "serve.duckdb"), read_only=True)
    try:
        con.execute("LOAD fts")
        schemas = {r[0] for r in con.execute(
            "SELECT schema_name FROM information_schema.schemata").fetchall()}
        assert "fts_main_cve_catalog_mart" in schemas
        rows = con.execute(
            "SELECT cve_id FROM (SELECT cve_id, "
            "fts_main_cve_catalog_mart.match_bm25(cve_id, ?) AS s FROM cve_catalog_mart) "
            "WHERE s IS NOT NULL", ["nonmatchingtoken"]).fetchall()
        assert rows == []
    finally:
        con.close()


# --- manifest correctness -------------------------------------------------------------

def test_manifest_carries_identity_and_run_id(warehouse, serve_root):
    ledger = RunsLedger(db_path=str(os.path.join(serve_root, "..", "l.duckdb")))
    summary = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root, ledger=ledger)
    m = _manifest(serve_root, summary["snapshot_id"])
    assert m["snapshot_id"] == summary["snapshot_id"]
    assert m["build_timestamp"]
    # The producing ledger run id is recorded and matches the ledger row.
    runs = [r for r in ledger.all_runs() if r["stage"] == LEDGER_STAGE]
    assert m["ledger_run_id"] == runs[0]["run_id"]


def test_manifest_dataset_row_counts_match_actual(warehouse, serve_root):
    summary = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root)
    d = _snapshot_dir(serve_root, summary["snapshot_id"])
    m = _manifest(serve_root, summary["snapshot_id"])
    by_name_fmt = {(e["name"], e["format"]): e for e in m["datasets"]}
    # Every registered mart is present in both formats, counts equal to the Parquet truth.
    con = duckdb.connect()
    try:
        for mart in MART_VIEWS:
            pq = os.path.join(d, "marts", f"{mart}.parquet").replace("\\", "/")
            actual = con.execute("SELECT count(*) FROM read_parquet(?)", [pq]).fetchone()[0]
            assert by_name_fmt[(mart, "parquet")]["row_count"] == actual, mart
            assert by_name_fmt[(mart, "csv")]["row_count"] == actual, mart
            # The relative path resolves inside the snapshot.
            assert os.path.exists(os.path.join(d, by_name_fmt[(mart, "parquet")]["path"]))
    finally:
        con.close()


def test_manifest_high_water_marks(warehouse, serve_root):
    summary = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root)
    m = _manifest(serve_root, summary["snapshot_id"])
    hwm = m["high_water_marks"]
    assert hwm["max_published_date"] == "2024-03-01"   # latest published fixture
    assert hwm["epss_score_date"] == "2024-03-15"       # EPSS snapshot's score date
    assert hwm["kev_catalog_date"] == "2024-02-10"      # newest KEV date_added


# --- atomic pointer -------------------------------------------------------------------

def test_publish_flips_current_pointer_to_new_snapshot(warehouse, serve_root):
    assert read_current(serve_root) is None
    summary = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root)
    assert read_current(serve_root) == summary["snapshot_id"]


def test_failed_publish_leaves_current_on_prior_snapshot(warehouse, serve_root, monkeypatch):
    first = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root)
    assert read_current(serve_root) == first["snapshot_id"]

    # Simulate a mid-publish failure after the bundle is partly written but before the
    # pointer flip: the manifest write blows up.
    import src.publish.snapshot as snap
    monkeypatch.setattr(snap, "_write_manifest",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("disk full")))
    with pytest.raises(RuntimeError):
        publish_snapshot(warehouse_path=warehouse, serve_root=serve_root)

    # current still points at the first (complete) snapshot, and no partial snapshot dir
    # was committed.
    assert read_current(serve_root) == first["snapshot_id"]
    snap_ids = os.listdir(os.path.join(serve_root, "snapshots"))
    assert snap_ids == [first["snapshot_id"]]


# --- idempotency ----------------------------------------------------------------------

def test_republish_same_id_is_idempotent(warehouse, serve_root):
    from datetime import datetime, timezone
    now = datetime(2026, 7, 12, 15, 30, 45, tzinfo=timezone.utc)
    a = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root, now=now, run_id="run1234")
    b = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root, now=now, run_id="run1234")
    assert a["snapshot_id"] == b["snapshot_id"]
    # Exactly one snapshot dir for that id; manifest identical; pointer on it.
    assert os.listdir(os.path.join(serve_root, "snapshots")) == [a["snapshot_id"]]
    assert _manifest(serve_root, a["snapshot_id"]) == _manifest(serve_root, b["snapshot_id"])
    assert read_current(serve_root) == a["snapshot_id"]


def test_republish_produces_same_row_counts(warehouse, serve_root):
    a = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root)
    b = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root)
    ma = {(e["name"], e["format"]): e["row_count"] for e in _manifest(serve_root, a["snapshot_id"])["datasets"]}
    mb = {(e["name"], e["format"]): e["row_count"] for e in _manifest(serve_root, b["snapshot_id"])["datasets"]}
    assert ma == mb


# --- retention ------------------------------------------------------------------------

def test_retention_prunes_oldest_but_never_current(warehouse, serve_root):
    from datetime import datetime, timezone, timedelta
    base = datetime(2026, 7, 12, 12, 0, 0, tzinfo=timezone.utc)
    ids = []
    for i in range(4):
        s = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root, retain=2,
                             now=base + timedelta(minutes=i), run_id=f"run{i:04d}")
        ids.append(s["snapshot_id"])
    kept = set(os.listdir(os.path.join(serve_root, "snapshots")))
    assert kept == {ids[-2], ids[-1]}          # only the newest 2 retained
    assert read_current(serve_root) == ids[-1]  # current survived pruning
    assert ids[-1] in kept


def test_retention_never_removes_current_even_at_retain_one(warehouse, serve_root):
    # The tightest window (N=1): after each publish only the just-flipped current snapshot
    # survives — pruning can never leave `current` dangling, regardless of N.
    from datetime import datetime, timezone, timedelta
    base = datetime(2026, 7, 12, 12, 0, 0, tzinfo=timezone.utc)
    for i in range(3):
        s = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root, retain=1,
                             now=base + timedelta(minutes=i), run_id=f"one{i:04d}")
        assert os.listdir(os.path.join(serve_root, "snapshots")) == [s["snapshot_id"]]
        assert read_current(serve_root) == s["snapshot_id"]


# --- CLI: ledger + stage lock ---------------------------------------------------------

def test_cli_records_one_ledger_row(warehouse, serve_root, tmp_path):
    ledger_path = str(tmp_path / "ledger.duckdb")
    code = main(["--warehouse", warehouse, "--serve-root", serve_root],
                ledger_factory=lambda: RunsLedger(db_path=ledger_path))
    assert code == 0
    runs = [r for r in RunsLedger(db_path=ledger_path).all_runs() if r["stage"] == LEDGER_STAGE]
    assert len(runs) == 1
    assert runs[0]["status"] == "success"
    assert read_current(serve_root) is not None


def test_cli_second_concurrent_run_exits_locked(warehouse, serve_root, tmp_path):
    from src.ledger.stage_lock import StageLock
    held = StageLock(LEDGER_STAGE, lock_dir=str(tmp_path / "locks"))
    held.acquire()
    try:
        code = main(["--warehouse", warehouse, "--serve-root", serve_root],
                    ledger_factory=lambda: RunsLedger(db_path=str(tmp_path / "l.duckdb")),
                    lock=StageLock(LEDGER_STAGE, lock_dir=str(tmp_path / "locks")))
        assert code == EXIT_LOCKED
    finally:
        held.release()
