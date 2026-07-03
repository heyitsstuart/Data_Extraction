"""Tests for the incremental CPE dictionary mirror refresh.

The refresh fetches only the entries NVD modified since the last refresh
(lastModStartDate window, chunked to the 120-day cap), lands them as updates-* files
that override the bulk pages in the index, and re-resolves the touched (vendor, product)
criteria so title/deprecation changes propagate to the serving catalog. These tests
drive the flow with fake page iterators and seeded silver datasets: window derivation
and stamping, per-page landing, index override, stale re-resolution, the failed-run
contract (window not advanced), and the ledger rows. No network.
"""

from datetime import datetime, timedelta, timezone

import pytest

from src.extract.cpe_dictionary import MAX_MOD_WINDOW, iter_modified_dictionary_pages
from src.ledger.runs_ledger import RunsLedger
from src.silver.bulk_dictionary import (
    RESOLVE_STAGE,
    _write_page,
    load_full_index,
    resolve_criteria,
)
from src.silver.harvest_dictionary import read_dictionary
from src.silver.refresh_dictionary import (
    LEDGER_STAGE,
    main,
    read_last_refresh,
    refresh_dictionary,
)
from src.silver.transform import SilverRecords
from src.silver.writer import write_silver

C_SYNCOPE = "cpe:2.3:a:apache:syncope:*:*:*:*:*:*:*:*"
C_MLFLOW = "cpe:2.3:a:lfprojects:mlflow:*:*:*:*:*:*:*:*"
D_SYNCOPE = "cpe:2.3:a:apache:syncope:1.0:*:*:*:*:*:*:*"
D_MLFLOW = "cpe:2.3:a:lfprojects:mlflow:2.9.2:*:*:*:*:*:*:*"

T0 = datetime(2026, 7, 1, tzinfo=timezone.utc)
T1 = datetime(2026, 7, 2, tzinfo=timezone.utc)


def _seed_silver_cpe_match(silver_root, criteria, month="2024-01"):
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


def _mirror(silver_root, entries):
    """Land a fake bulk mirror (single page) so the refresh has a baseline."""
    _write_page(str(silver_root), 0, entries)


# ---------------------------------------------------------------------------
# Extract: modified-window page iterator
# ---------------------------------------------------------------------------

def test_iter_modified_pages_sends_window_and_paginates(monkeypatch):
    calls = []
    responses = [
        {"totalResults": 3, "products": [
            {"cpe": {"cpeName": D_SYNCOPE, "deprecated": False,
                     "titles": [{"lang": "en", "title": "T1"}]}},
            {"cpe": {"cpeName": D_MLFLOW, "deprecated": False,
                     "titles": [{"lang": "en", "title": "T2"}]}},
        ]},
        {"totalResults": 3, "products": [
            {"cpe": {"cpeName": D_SYNCOPE, "deprecated": True,
                     "titles": [{"lang": "en", "title": "T3"}]}},
        ]},
    ]

    def fake_request(url, params, headers=None):
        calls.append(dict(params))
        return responses[len(calls) - 1]

    monkeypatch.setattr("src.extract.cpe_dictionary._request_with_retry", fake_request)
    pages = list(iter_modified_dictionary_pages(T0, T1, page_size=2))

    assert len(pages) == 2
    assert calls[0]["lastModStartDate"] == T0.isoformat()
    assert calls[0]["lastModEndDate"] == T1.isoformat()
    assert [c["startIndex"] for c in calls] == [0, 2]


def test_iter_modified_pages_chunks_long_windows(monkeypatch):
    calls = []

    def fake_request(url, params, headers=None):
        calls.append(dict(params))
        return {"totalResults": 0, "products": []}

    monkeypatch.setattr("src.extract.cpe_dictionary._request_with_retry", fake_request)
    start = T0
    end = T0 + MAX_MOD_WINDOW + timedelta(days=10)  # needs two chunks under the cap
    list(iter_modified_dictionary_pages(start, end))

    assert len(calls) == 2
    assert calls[0]["lastModStartDate"] == start.isoformat()
    assert calls[0]["lastModEndDate"] == (start + MAX_MOD_WINDOW).isoformat()
    assert calls[1]["lastModStartDate"] == (start + MAX_MOD_WINDOW).isoformat()
    assert calls[1]["lastModEndDate"] == end.isoformat()


# ---------------------------------------------------------------------------
# Index override: updates win over bulk pages
# ---------------------------------------------------------------------------

def test_updates_override_bulk_pages_in_index(tmp_path):
    silver = str(tmp_path / "silver")
    _seed_silver_cpe_match(tmp_path / "silver", [C_SYNCOPE])
    _mirror(tmp_path / "silver", [_entry(D_SYNCOPE, "Old Title")])

    def fake_pages(start, end, **_kw):
        yield [_entry(D_SYNCOPE, "New Title", deprecated=True)], 1, 1

    refresh_dictionary(silver_root=silver, pages=fake_pages, now=T1)

    index = load_full_index(silver)
    bucket = index[("apache", "syncope")]
    assert len(bucket) == 1                      # deduped: one row per cpe_name
    assert bucket[0][1] == "New Title"           # the update won
    assert bucket[0][2] is True


# ---------------------------------------------------------------------------
# Refresh: window state, staleness propagation, ledger
# ---------------------------------------------------------------------------

def test_refresh_propagates_title_change_to_serving_catalog(tmp_path):
    silver = str(tmp_path / "silver")
    _seed_silver_cpe_match(tmp_path / "silver", [C_SYNCOPE, C_MLFLOW])
    _mirror(tmp_path / "silver", [_entry(D_SYNCOPE, "Old Title"),
                                  _entry(D_MLFLOW, "MLflow Title")])
    resolve_criteria(silver_root=silver)  # both criteria resolved with old titles

    def fake_pages(start, end, **_kw):
        yield [_entry(D_SYNCOPE, "New Title")], 1, 1

    summary = refresh_dictionary(silver_root=silver, pages=fake_pages, now=T1)

    entries = {r["cpe_name"]: r for r in read_dictionary(silver)}
    assert entries[C_SYNCOPE]["title"] == "New Title"      # stale entry re-resolved
    assert entries[C_MLFLOW]["title"] == "MLflow Title"    # untouched entry preserved
    assert summary["resolve"]["re_resolved"] == 1
    # Window stamped: next refresh starts where this one ended.
    assert read_last_refresh(silver) == T1


def test_refresh_with_no_modifications_skips_resolve_and_stamps(tmp_path):
    silver = str(tmp_path / "silver")
    _mirror(tmp_path / "silver", [_entry(D_SYNCOPE, "T")])

    def fake_pages(start, end, **_kw):
        yield [], 0, 0

    def never_resolve(**_kw):
        raise AssertionError("resolve must not run when nothing changed")

    summary = refresh_dictionary(silver_root=silver, pages=fake_pages,
                                 resolve=never_resolve, now=T1)
    assert summary["entries"] == 0
    assert read_last_refresh(silver) == T1


def test_first_refresh_baselines_from_mirror_page_mtime(tmp_path):
    silver = str(tmp_path / "silver")
    _mirror(tmp_path / "silver", [_entry(D_SYNCOPE, "T")])
    windows = []

    def fake_pages(start, end, **_kw):
        windows.append((start, end))
        yield [], 0, 0

    before = datetime.now(timezone.utc)
    refresh_dictionary(silver_root=silver, pages=fake_pages)
    start, _end = windows[0]
    # Baseline ~= when the mirror page landed (moments ago), not epoch/None.
    assert abs((start - before).total_seconds()) < 60


def test_refresh_requires_a_mirror(tmp_path):
    with pytest.raises(FileNotFoundError):
        refresh_dictionary(silver_root=str(tmp_path / "silver"))


def test_failed_refresh_does_not_advance_window_and_records_failed(tmp_path):
    silver = str(tmp_path / "silver")
    _mirror(tmp_path / "silver", [_entry(D_SYNCOPE, "T")])
    ledger = RunsLedger(db_path=str(tmp_path / "ledger.duckdb"))
    baseline = read_last_refresh(silver)

    def fake_pages(start, end, **_kw):
        yield [_entry(D_SYNCOPE, "Newer")], 1, 2
        raise RuntimeError("Failed to fetch after 8 attempts, last status: 503")

    with pytest.raises(RuntimeError):
        refresh_dictionary(silver_root=silver, ledger=ledger, pages=fake_pages, now=T1)

    assert read_last_refresh(silver) == baseline  # window re-covered next run
    runs = [r for r in ledger.all_runs() if r["stage"] == LEDGER_STAGE]
    assert len(runs) == 1
    assert runs[0]["status"] == "failed"
    assert runs[0]["rows_written"] == 1           # the landed page is recorded


def test_refresh_records_refresh_and_resolve_ledger_rows(tmp_path):
    silver = str(tmp_path / "silver")
    _seed_silver_cpe_match(tmp_path / "silver", [C_SYNCOPE])
    _mirror(tmp_path / "silver", [_entry(D_SYNCOPE, "Old")])
    ledger = RunsLedger(db_path=str(tmp_path / "ledger.duckdb"))

    def fake_pages(start, end, **_kw):
        yield [_entry(D_SYNCOPE, "New")], 1, 1

    refresh_dictionary(silver_root=silver, ledger=ledger, pages=fake_pages, now=T1)
    stages = [r["stage"] for r in ledger.all_runs()]
    assert stages.count(LEDGER_STAGE) == 1
    assert stages.count(RESOLVE_STAGE) == 1
    refresh_row = next(r for r in ledger.all_runs() if r["stage"] == LEDGER_STAGE)
    assert refresh_row["status"] == "success"
    assert refresh_row["window_end"] is not None


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def test_cli_returns_resumable_exit_when_nvd_unavailable(tmp_path):
    def paused(**_kw):
        raise RuntimeError("Failed to fetch after 8 attempts, last status: 503")

    code = main(["--silver-root", str(tmp_path / "silver")], refresh=paused,
                ledger_factory=lambda: RunsLedger(db_path=str(tmp_path / "l.duckdb")))
    assert code == 2


def test_cli_ok_exit_on_success(tmp_path):
    silver = str(tmp_path / "silver")
    _seed_silver_cpe_match(tmp_path / "silver", [C_SYNCOPE])
    _mirror(tmp_path / "silver", [_entry(D_SYNCOPE, "Old")])

    def fake_pages(start, end, **_kw):
        yield [_entry(D_SYNCOPE, "New")], 1, 1

    code = main(
        ["--silver-root", silver],
        refresh=lambda **kw: refresh_dictionary(pages=fake_pages, now=T1, **kw),
        ledger_factory=lambda: RunsLedger(db_path=str(tmp_path / "l.duckdb")),
    )
    assert code == 0
    entries = {r["cpe_name"]: r for r in read_dictionary(silver)}
    assert entries[C_SYNCOPE]["title"] == "New"
