"""Tests for seeding the silver CPE dictionary from the archived legacy store (issue 009).

The seed lifts already-harvested titles out of the archived legacy JSON store into the
silver dictionary Parquet so the enrichment carries forward across the cutover. These tests
assert it adds new names, re-derives identity fields, never clobbers fresher silver entries,
is idempotent, drops unparseable names, records a ledger row, and discovers the newest
archive. No network.
"""

import json

from src.ledger.runs_ledger import RunsLedger
from src.silver.cpe_dictionary import write_cpe_dictionary
from src.silver.harvest_dictionary import read_dictionary
from src.silver.seed_dictionary import (
    LEDGER_STAGE,
    default_archive_store,
    main,
    seed_dictionary_from_legacy,
)
from src.store.cpe_dictionary_store import to_dictionary_record

C1 = "cpe:2.3:a:apache:syncope:*:*:*:*:*:*:*:*"
C2 = "cpe:2.3:a:lfprojects:mlflow:*:*:*:*:*:*:*:*"


def _legacy(tmp_path, records):
    path = tmp_path / "cpe_dictionary_store.json"
    path.write_text(json.dumps(records), encoding="utf-8")
    return str(path)


def test_seeds_new_names_with_rederived_identity(tmp_path):
    silver = tmp_path / "silver"
    store = _legacy(tmp_path, [
        {"cpe_name": C1, "title": "Apache Syncope", "is_deprecated": False},
        {"cpe_name": C2, "title": "LF Projects MLflow", "is_deprecated": True},
    ])
    summary = seed_dictionary_from_legacy(store_path=store, silver_root=str(silver))

    assert summary["added"] == 2
    entries = {r["cpe_name"]: r for r in read_dictionary(str(silver))}
    assert set(entries) == {C1, C2}
    assert entries[C1]["title"] == "Apache Syncope"
    assert entries[C1]["vendor"] == "apache"  # identity re-derived through the normalizer
    assert entries[C2]["is_deprecated"] is True


def test_does_not_clobber_fresher_silver_entry(tmp_path):
    silver = tmp_path / "silver"
    # A fresher entry already harvested off silver.
    write_cpe_dictionary([to_dictionary_record(C1, "Fresher Title", False)],
                         silver_root=str(silver))
    store = _legacy(tmp_path, [{"cpe_name": C1, "title": "Stale Legacy Title",
                                "is_deprecated": True}])

    summary = seed_dictionary_from_legacy(store_path=store, silver_root=str(silver))
    assert summary["added"] == 0
    assert summary["already_present"] == 1
    entry = {r["cpe_name"]: r for r in read_dictionary(str(silver))}[C1]
    assert entry["title"] == "Fresher Title"  # existing wins


def test_is_idempotent(tmp_path):
    silver = tmp_path / "silver"
    store = _legacy(tmp_path, [{"cpe_name": C1, "title": "T", "is_deprecated": False}])
    seed_dictionary_from_legacy(store_path=store, silver_root=str(silver))
    summary = seed_dictionary_from_legacy(store_path=store, silver_root=str(silver))
    assert summary["added"] == 0
    assert summary["already_present"] == 1
    assert len(read_dictionary(str(silver))) == 1


def test_drops_entries_without_a_name(tmp_path):
    silver = tmp_path / "silver"
    store = _legacy(tmp_path, [
        {"cpe_name": C1, "title": "ok", "is_deprecated": False},
        {"title": "no name", "is_deprecated": False},
        {"cpe_name": "", "title": "blank name", "is_deprecated": False},
    ])
    summary = seed_dictionary_from_legacy(store_path=store, silver_root=str(silver))
    assert summary["added"] == 1
    assert summary["unparseable"] == 2
    assert {r["cpe_name"] for r in read_dictionary(str(silver))} == {C1}


def test_records_one_ledger_row(tmp_path):
    silver = tmp_path / "silver"
    store = _legacy(tmp_path, [{"cpe_name": C1, "title": "T", "is_deprecated": False}])
    ledger = RunsLedger(db_path=str(tmp_path / "ledger.duckdb"))
    seed_dictionary_from_legacy(store_path=store, silver_root=str(silver), ledger=ledger)

    runs = [r for r in ledger.all_runs() if r["stage"] == LEDGER_STAGE]
    assert len(runs) == 1
    assert runs[0]["status"] == "success"
    assert runs[0]["rows_in"] == 1
    assert runs[0]["rows_written"] == 1


def test_default_archive_store_picks_newest(tmp_path, monkeypatch):
    import src.silver.seed_dictionary as mod
    archive = tmp_path / "archive"
    (archive / "processed-20260101T000000Z").mkdir(parents=True)
    (archive / "processed-20260625T181739Z").mkdir(parents=True)
    for sub in archive.iterdir():
        (sub / "cpe_dictionary_store.json").write_text("[]", encoding="utf-8")
    # default_archive_store derives the archive root from OUTPUT_DIR's parent.
    monkeypatch.setattr(mod, "OUTPUT_DIR", str(tmp_path / "processed"))
    result = default_archive_store()
    assert "processed-20260625T181739Z" in result  # newest wins
    assert "processed-20260101T000000Z" not in result


def test_cli_seeds_and_returns_ok(tmp_path):
    silver = tmp_path / "silver"
    store = _legacy(tmp_path, [{"cpe_name": C1, "title": "T", "is_deprecated": False}])
    code = main(["--store-path", store, "--silver-root", str(silver)],
                ledger_factory=lambda: RunsLedger(db_path=str(tmp_path / "l.duckdb")))
    assert code == 0
    assert {r["cpe_name"] for r in read_dictionary(str(silver))} == {C1}


def test_cli_errors_when_no_store(tmp_path):
    code = main(["--store-path", str(tmp_path / "missing.json"),
                 "--silver-root", str(tmp_path / "silver")],
                ledger_factory=lambda: RunsLedger(db_path=str(tmp_path / "l.duckdb")))
    assert code == 1
