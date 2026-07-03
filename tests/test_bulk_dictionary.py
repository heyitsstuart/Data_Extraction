"""Tests for the bulk CPE dictionary download + local criteria resolution.

The bulk path replaces the per-name harvest: the whole NVD dictionary is paged down
once into per-page Parquets (resumable, derived cursor), and silver criteria are then
resolved against it locally with cpeMatchString-like wildcard semantics. These tests
drive both steps with fake (network-free) page iterators and seeded silver datasets:
pages land atomically and resume from disk, matching honours ANY/embedded wildcards
and prefers non-deprecated titled entries, known names are skipped, unmatched criteria
are omitted, and each step records one ledger row. No network.
"""

import pytest

from src.extract.cpe_dictionary import iter_full_dictionary_pages
from src.ledger.runs_ledger import RunsLedger
from src.silver.bulk_dictionary import (
    DOWNLOAD_STAGE,
    RESOLVE_STAGE,
    _component_matches,
    _lookup,
    _page_files,
    _write_page,
    download_full_dictionary,
    load_full_index,
    main,
    resolve_criteria,
    resume_index,
)
from src.silver.cpe_dictionary import write_cpe_dictionary
from src.silver.harvest_dictionary import read_dictionary
from src.silver.transform import SilverRecords
from src.silver.writer import write_silver
from src.store.cpe_dictionary_store import to_dictionary_record

# Criteria as they appear in silver (wildcarded), and fully-specified dictionary names.
C_SYNCOPE_ANY = "cpe:2.3:a:apache:syncope:*:*:*:*:*:*:*:*"
C_SYNCOPE_10 = "cpe:2.3:a:apache:syncope:1.0:*:*:*:*:*:*:*"
C_MLFLOW_ANY = "cpe:2.3:a:lfprojects:mlflow:*:*:*:*:*:*:*:*"
C_UNKNOWN = "cpe:2.3:a:nobody:ghostware:*:*:*:*:*:*:*:*"

D_SYNCOPE_10 = "cpe:2.3:a:apache:syncope:1.0:*:*:*:*:*:*:*"
D_SYNCOPE_20 = "cpe:2.3:a:apache:syncope:2.0:*:*:*:*:*:*:*"
D_MLFLOW = "cpe:2.3:a:lfprojects:mlflow:2.9.2:*:*:*:*:*:*:*"


def _seed_silver_cpe_match(silver_root, criteria, month="2024-01"):
    """Write a minimal silver cpe_match (+ matching cve rows so the upsert keeps them)."""
    rec = SilverRecords()
    for i, crit in enumerate(criteria):
        cve_id = f"CVE-2024-{i:04d}"
        rec.cve.append({"cve_id": cve_id, "description": "", "published": f"{month}-01T00:00:00",
                        "last_modified": None, "vuln_status": None,
                        "source_identifier": None, "month": month})
        rec.cpe_match.append({"cve_id": cve_id, "criteria": crit, "month": month})
    write_silver(rec, silver_root=str(silver_root))


def _entry(name, title, deprecated=False):
    return {"cpe_name": name, "title": title, "deprecated": deprecated}


def _land_full_dictionary(silver_root, entries, start_index=0):
    _write_page(str(silver_root), start_index, entries)


# ---------------------------------------------------------------------------
# Extract: full-dictionary page iterator
# ---------------------------------------------------------------------------

def test_iter_full_dictionary_pages_paginates_and_parses(monkeypatch):
    responses = [
        {"totalResults": 3, "products": [
            {"cpe": {"cpeName": D_SYNCOPE_10, "deprecated": False,
                     "titles": [{"lang": "en", "title": "Apache Syncope 1.0"}]}},
            {"cpe": {"cpeName": D_SYNCOPE_20, "deprecated": True,
                     "titles": [{"lang": "en", "title": "Apache Syncope 2.0"}]}},
        ]},
        {"totalResults": 3, "products": [
            {"cpe": {"cpeName": D_MLFLOW, "deprecated": False,
                     "titles": [{"lang": "en", "title": "LF Projects MLflow 2.9.2"}]}},
            {"cpe": {}},  # no cpeName -> dropped
        ]},
    ]
    calls = []

    def fake_request(url, params, headers=None):
        calls.append(dict(params))
        return responses[len(calls) - 1]

    monkeypatch.setattr("src.extract.cpe_dictionary._request_with_retry", fake_request)
    pages = list(iter_full_dictionary_pages(start_index=0, page_size=2))

    assert [p["startIndex"] for p in calls] == [0, 2]
    assert [len(entries) for entries, _n, _t in pages] == [2, 1]
    assert pages[0][0][0] == {"cpe_name": D_SYNCOPE_10, "title": "Apache Syncope 1.0",
                              "deprecated": False}
    assert pages[1][2] == 3  # total carried through


# ---------------------------------------------------------------------------
# Download: per-page landing, derived resume cursor
# ---------------------------------------------------------------------------

def test_download_lands_pages_and_derives_resume_index(tmp_path):
    silver = str(tmp_path / "silver")

    def fake_pages(start_index=0, **_kw):
        assert start_index == 0
        yield [_entry(D_SYNCOPE_10, "Apache Syncope 1.0")], 2, 3
        yield [_entry(D_MLFLOW, "LF Projects MLflow 2.9.2")], 4, 3

    summary = download_full_dictionary(silver_root=silver, pages=fake_pages)
    assert summary["pages"] == 2
    assert summary["entries"] == 2
    assert len(_page_files(silver)) == 2
    # Resume cursor = last page's start index + its row count, derived from disk.
    assert resume_index(silver) == 3


def test_download_resumes_from_landed_pages(tmp_path):
    silver = str(tmp_path / "silver")
    _land_full_dictionary(tmp_path / "silver",
                          [_entry(D_SYNCOPE_10, "T1"), _entry(D_SYNCOPE_20, "T2")])
    seen = []

    def fake_pages(start_index=0, **_kw):
        seen.append(start_index)
        yield [], start_index, 2  # nothing new beyond what is landed

    summary = download_full_dictionary(silver_root=silver, pages=fake_pages)
    assert seen == [2]                    # resumed past the landed page
    assert summary["resumed_from"] == 2
    assert summary["pages"] == 0          # empty page -> nothing written
    assert len(_page_files(silver)) == 1


def test_download_failure_keeps_pages_and_records_failed_row(tmp_path):
    silver = str(tmp_path / "silver")
    ledger = RunsLedger(db_path=str(tmp_path / "ledger.duckdb"))

    def fake_pages(start_index=0, **_kw):
        yield [_entry(D_SYNCOPE_10, "T1")], 1, 5
        raise RuntimeError("Failed to fetch after 8 attempts, last status: 503")

    with pytest.raises(RuntimeError):
        download_full_dictionary(silver_root=silver, ledger=ledger, pages=fake_pages)

    assert len(_page_files(silver)) == 1  # the landed page survived
    runs = [r for r in ledger.all_runs() if r["stage"] == DOWNLOAD_STAGE]
    assert len(runs) == 1
    assert runs[0]["status"] == "failed"
    assert runs[0]["pages"] == 1
    assert runs[0]["rows_written"] == 1


def test_download_records_success_ledger_row(tmp_path):
    silver = str(tmp_path / "silver")
    ledger = RunsLedger(db_path=str(tmp_path / "ledger.duckdb"))

    def fake_pages(start_index=0, **_kw):
        yield [_entry(D_SYNCOPE_10, "T1")], 1, 1

    download_full_dictionary(silver_root=silver, ledger=ledger, pages=fake_pages)
    runs = [r for r in ledger.all_runs() if r["stage"] == DOWNLOAD_STAGE]
    assert len(runs) == 1
    assert runs[0]["status"] == "success"
    assert runs[0]["rows_written"] == 1


# ---------------------------------------------------------------------------
# Matching semantics
# ---------------------------------------------------------------------------

def test_component_matches_any_and_wildcards():
    assert _component_matches("*", "1.0")          # criteria ANY
    assert _component_matches("1.0", "*")          # dictionary ANY
    assert _component_matches("1.2.*", "1.2.7")    # embedded wildcard
    assert not _component_matches("1.2.*", "1.3.0")
    assert _component_matches("Windows_10", "windows_10")  # case-insensitive
    assert not _component_matches("1.0", "2.0")


def test_lookup_is_version_aware_and_prefers_non_deprecated(tmp_path):
    _land_full_dictionary(tmp_path / "silver", [
        _entry(D_SYNCOPE_10, "Apache Syncope 1.0", deprecated=False),
        _entry(D_SYNCOPE_20, "Apache Syncope 2.0", deprecated=True),
    ])
    index = load_full_index(str(tmp_path / "silver"))

    # Concrete version resolves to that version's entry.
    assert _lookup(index, C_SYNCOPE_10)["title"] == "Apache Syncope 1.0"
    # ANY version prefers the non-deprecated entry.
    assert _lookup(index, C_SYNCOPE_ANY) == {"title": "Apache Syncope 1.0",
                                             "deprecated": False}
    # Unknown vendor/product resolves to nothing.
    assert _lookup(index, C_UNKNOWN) is None


# ---------------------------------------------------------------------------
# Resolve: silver criteria -> silver dictionary, locally
# ---------------------------------------------------------------------------

def test_resolve_writes_titles_off_local_dictionary(tmp_path):
    silver = str(tmp_path / "silver")
    _seed_silver_cpe_match(tmp_path / "silver", [C_SYNCOPE_ANY, C_MLFLOW_ANY, C_UNKNOWN])
    _land_full_dictionary(tmp_path / "silver", [
        _entry(D_SYNCOPE_10, "Apache Syncope 1.0"),
        _entry(D_MLFLOW, "LF Projects MLflow 2.9.2"),
    ])

    summary = resolve_criteria(silver_root=silver)
    assert summary["candidates"] == 3
    assert summary["resolved"] == 2
    assert summary["unmatched"] == 1

    entries = {r["cpe_name"]: r for r in read_dictionary(silver)}
    assert set(entries) == {C_SYNCOPE_ANY, C_MLFLOW_ANY}  # unmatched omitted
    assert entries[C_SYNCOPE_ANY]["title"] == "Apache Syncope 1.0"
    assert entries[C_SYNCOPE_ANY]["vendor"] == "apache"   # identity fields denormalized
    assert entries[C_MLFLOW_ANY]["title"] == "LF Projects MLflow 2.9.2"


def test_resolve_skips_names_already_in_dictionary(tmp_path):
    silver = str(tmp_path / "silver")
    _seed_silver_cpe_match(tmp_path / "silver", [C_SYNCOPE_ANY, C_MLFLOW_ANY])
    # C_SYNCOPE_ANY already harvested by the old per-name path.
    write_cpe_dictionary([to_dictionary_record(C_SYNCOPE_ANY, "Harvested Title", False)],
                         silver_root=silver)
    _land_full_dictionary(tmp_path / "silver", [
        _entry(D_SYNCOPE_10, "Bulk Title"),
        _entry(D_MLFLOW, "LF Projects MLflow 2.9.2"),
    ])

    summary = resolve_criteria(silver_root=silver)
    assert summary["known"] == 1
    assert summary["candidates"] == 1
    entries = {r["cpe_name"]: r for r in read_dictionary(silver)}
    assert entries[C_SYNCOPE_ANY]["title"] == "Harvested Title"  # kept, not overwritten
    assert entries[C_MLFLOW_ANY]["title"] == "LF Projects MLflow 2.9.2"


def test_resolve_requires_a_landed_download(tmp_path):
    silver = str(tmp_path / "silver")
    _seed_silver_cpe_match(tmp_path / "silver", [C_SYNCOPE_ANY])
    with pytest.raises(FileNotFoundError):
        resolve_criteria(silver_root=silver)


def test_resolve_records_one_ledger_row(tmp_path):
    silver = str(tmp_path / "silver")
    _seed_silver_cpe_match(tmp_path / "silver", [C_SYNCOPE_ANY, C_UNKNOWN])
    _land_full_dictionary(tmp_path / "silver", [_entry(D_SYNCOPE_10, "T")])
    ledger = RunsLedger(db_path=str(tmp_path / "ledger.duckdb"))

    resolve_criteria(silver_root=silver, ledger=ledger)
    runs = [r for r in ledger.all_runs() if r["stage"] == RESOLVE_STAGE]
    assert len(runs) == 1
    assert runs[0]["status"] == "success"
    assert runs[0]["rows_in"] == 2
    assert runs[0]["rows_written"] == 1


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def test_cli_returns_resumable_exit_when_nvd_unavailable(tmp_path):
    def paused(**_kw):
        raise RuntimeError("Failed to fetch after 8 attempts, last status: 503")

    code = main(["--silver-root", str(tmp_path / "silver"), "--download-only"],
                download=paused,
                ledger_factory=lambda: RunsLedger(db_path=str(tmp_path / "l.duckdb")))
    assert code == 2


def test_cli_runs_download_then_resolve(tmp_path):
    silver = str(tmp_path / "silver")
    _seed_silver_cpe_match(tmp_path / "silver", [C_SYNCOPE_ANY])

    def fake_download(*, silver_root, ledger):
        _land_full_dictionary(tmp_path / "silver", [_entry(D_SYNCOPE_10, "T")])
        return {"resumed_from": 0, "pages": 1, "entries": 1, "total": 1}

    code = main(["--silver-root", silver], download=fake_download,
                ledger_factory=lambda: RunsLedger(db_path=str(tmp_path / "l.duckdb")))
    assert code == 0
    assert {r["cpe_name"] for r in read_dictionary(silver)} == {C_SYNCOPE_ANY}


def test_cli_resolve_only_skips_download(tmp_path):
    silver = str(tmp_path / "silver")
    _seed_silver_cpe_match(tmp_path / "silver", [C_SYNCOPE_ANY])
    _land_full_dictionary(tmp_path / "silver", [_entry(D_SYNCOPE_10, "T")])

    def never(**_kw):
        raise AssertionError("download must not run with --resolve-only")

    code = main(["--silver-root", silver, "--resolve-only"], download=never,
                ledger_factory=lambda: RunsLedger(db_path=str(tmp_path / "l.duckdb")))
    assert code == 0
