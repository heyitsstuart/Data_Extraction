"""Tests for the silver-driven CPE dictionary harvest (issue 009).

The harvest is driven off the silver ``criteria`` column — no CVE re-fetch — skips names
already in the dictionary, and is resumable (persists per batch). These tests seed a small
silver ``cpe_match`` dataset, run the harvest with a fake (network-free) harvester, and
assert: candidates come from silver criteria, known names are skipped, titles land in the
silver dictionary Parquet, a single ledger row is recorded, and an aborted harvest keeps
its partial progress. No network.
"""

import duckdb
import pytest

from src.extract.cpe_dictionary import HarvestAborted
from src.ledger.runs_ledger import RunsLedger
from src.silver.cpe_dictionary import cpe_dictionary_path, write_cpe_dictionary
from src.silver.harvest_dictionary import (
    LEDGER_STAGE,
    harvest_dictionary,
    main,
    read_dictionary,
    read_silver_criteria,
)
from src.silver.transform import SilverRecords
from src.silver.writer import write_silver
from src.store.cpe_dictionary_store import to_dictionary_record

# Valid CPE 2.3 criteria so normalize_cpe_string parses them into identity fields.
C1 = "cpe:2.3:a:apache:syncope:*:*:*:*:*:*:*:*"
C2 = "cpe:2.3:a:lfprojects:mlflow:*:*:*:*:*:*:*:*"
C3 = "cpe:2.3:o:microsoft:windows_10:*:*:*:*:*:*:*:*"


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


def _fake_harvester(names, *, breaker=None):
    return {n: {"title": f"Title for {n}", "deprecated": False} for n in names}


def test_read_silver_criteria_distinct(tmp_path):
    silver = tmp_path / "silver"
    _seed_silver_cpe_match(silver, [C1, C2, C1])  # C1 duplicated across rows
    assert set(read_silver_criteria(str(silver))) == {C1, C2}


def test_read_silver_criteria_empty_when_no_cpe_match(tmp_path):
    assert read_silver_criteria(str(tmp_path / "silver")) == []


def test_harvest_writes_titles_off_silver_criteria(tmp_path):
    silver = tmp_path / "silver"
    _seed_silver_cpe_match(silver, [C1, C2])
    summary = harvest_dictionary(silver_root=str(silver), harvester=_fake_harvester)

    assert summary["candidates"] == 2
    assert summary["written"] == 2
    entries = {r["cpe_name"]: r for r in read_dictionary(str(silver))}
    assert set(entries) == {C1, C2}
    assert entries[C1]["title"] == f"Title for {C1}"
    assert entries[C1]["vendor"] == "apache"  # identity fields denormalized on


def test_harvest_skips_known_names(tmp_path):
    silver = tmp_path / "silver"
    _seed_silver_cpe_match(silver, [C1, C2])
    # C1 already harvested in a prior run.
    write_cpe_dictionary([to_dictionary_record(C1, "Apache Syncope", False)],
                         silver_root=str(silver))

    calls = []

    def harvester(names, *, breaker=None):
        calls.append(list(names))
        return _fake_harvester(names)

    summary = harvest_dictionary(silver_root=str(silver), harvester=harvester)
    assert summary["known"] == 1
    assert summary["candidates"] == 1
    assert calls == [[C2]]  # only the unknown name was looked up
    assert {r["cpe_name"] for r in read_dictionary(str(silver))} == {C1, C2}


def test_harvest_is_resumable(tmp_path):
    silver = tmp_path / "silver"
    _seed_silver_cpe_match(silver, [C1, C2, C3])
    # First run only harvests one (e.g. interrupted / capped). DISTINCT order is not
    # guaranteed, so read back *which* name landed rather than assuming.
    harvest_dictionary(silver_root=str(silver), harvester=_fake_harvester, limit=1)
    first = {r["cpe_name"] for r in read_dictionary(str(silver))}
    assert len(first) == 1

    # Second run continues with the remainder — the already-harvested name is skipped.
    calls = []

    def harvester(names, *, breaker=None):
        calls.append(set(names))
        return _fake_harvester(names)

    summary = harvest_dictionary(silver_root=str(silver), harvester=harvester)
    assert summary["candidates"] == 2
    harvested_second = set().union(*calls) if calls else set()
    assert harvested_second == {C1, C2, C3} - first  # only the remainder
    assert not (first & harvested_second)            # the known name is not re-harvested
    assert {r["cpe_name"] for r in read_dictionary(str(silver))} == {C1, C2, C3}


def test_run_once_processes_all_candidates_in_chunks_with_one_breaker(tmp_path):
    # No --limit: one run works through every candidate in batch_size chunks, persisting
    # each, and threads a SINGLE shared breaker through every chunk (so a persistent outage
    # would stop the whole run, not just one chunk).
    silver = tmp_path / "silver"
    _seed_silver_cpe_match(silver, [C1, C2, C3])
    breakers = []

    def harvester(names, *, breaker=None):
        breakers.append(breaker)
        return _fake_harvester(names)

    summary = harvest_dictionary(silver_root=str(silver), harvester=harvester, batch_size=1)
    assert summary["candidates"] == 3
    assert summary["written"] == 3
    assert len(breakers) == 3                         # one chunk call per name
    assert breakers[0] is not None
    assert all(b is breakers[0] for b in breakers)    # the same breaker spans every chunk
    assert {r["cpe_name"] for r in read_dictionary(str(silver))} == {C1, C2, C3}


def test_harvest_records_one_ledger_row(tmp_path):
    silver = tmp_path / "silver"
    _seed_silver_cpe_match(silver, [C1, C2])
    ledger = RunsLedger(db_path=str(tmp_path / "ledger.duckdb"))
    harvest_dictionary(silver_root=str(silver), ledger=ledger, harvester=_fake_harvester)

    runs = [r for r in ledger.all_runs() if r["stage"] == LEDGER_STAGE]
    assert len(runs) == 1
    assert runs[0]["status"] == "success"
    assert runs[0]["rows_in"] == 2
    assert runs[0]["rows_written"] == 2


def test_aborted_harvest_persists_partial_and_records_failed(tmp_path):
    silver = tmp_path / "silver"
    _seed_silver_cpe_match(silver, [C1, C2])
    ledger = RunsLedger(db_path=str(tmp_path / "ledger.duckdb"))

    def harvester(names, *, breaker=None):
        # Gather the first name, then trip the breaker carrying that partial progress.
        raise HarvestAborted("NVD down", harvested={names[0]: {"title": "T", "deprecated": False}})

    with pytest.raises(HarvestAborted):
        harvest_dictionary(silver_root=str(silver), ledger=ledger,
                           harvester=harvester, batch_size=1)

    # The partial title was persisted (not wasted) ...
    assert len(read_dictionary(str(silver))) == 1
    # ... and the ledger recorded a failed row carrying the partial count + resume context.
    runs = [r for r in ledger.all_runs() if r["stage"] == LEDGER_STAGE]
    assert len(runs) == 1
    assert runs[0]["status"] == "failed"
    assert runs[0]["rows_written"] == 1
    assert runs[0]["error"]


def test_cli_returns_resumable_exit_on_abort(tmp_path):
    silver = tmp_path / "silver"
    _seed_silver_cpe_match(silver, [C1])

    def aborting(*, silver_root, ledger, limit, batch_size):
        raise HarvestAborted("NVD down", harvested={})

    code = main(["--silver-root", str(silver)], harvest=aborting,
                ledger_factory=lambda: RunsLedger(db_path=str(tmp_path / "l.duckdb")))
    assert code == 2


def test_cli_ok_exit_on_success(tmp_path):
    silver = tmp_path / "silver"
    _seed_silver_cpe_match(silver, [C1])
    code = main(
        ["--silver-root", str(silver)],
        harvest=lambda **kw: harvest_dictionary(harvester=_fake_harvester, **kw),
        ledger_factory=lambda: RunsLedger(db_path=str(tmp_path / "l.duckdb")),
    )
    assert code == 0
    assert {r["cpe_name"] for r in read_dictionary(str(silver))} == {C1}
