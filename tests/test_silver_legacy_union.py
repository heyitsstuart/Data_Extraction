"""Tests for the legacy-store -> silver union (issue 006).

The legacy JSON stores hold already-*transformed* internal records (the same shape the
gold loader reads today), not raw NVD envelopes. This union maps those into the typed
silver record sets and feeds them through the existing silver writer, so CVEs the
bronze sweep never touched still land in silver. Tests drive the pure transform
directly and the runner through a tmp silver root + an in-memory backend — no network.
"""

import os

import duckdb

from src.silver.legacy_union import transform_legacy_records, union_legacy_into_silver
from src.silver.transform import transform_batch
from src.silver.writer import partition_path, write_silver
from src.store.backends import InMemoryBackend


def _bronze_envelope(cve_id, *, last_modified, criteria):
    """A raw NVD envelope, as bronze lands it (carries a real CPE criteria string)."""
    return {"cve": {
        "id": cve_id, "published": "2024-03-15T10:00:00.000", "lastModified": last_modified,
        "vulnStatus": "Analyzed", "sourceIdentifier": "nvd@nist.gov",
        "descriptions": [{"lang": "en", "value": "From bronze."}],
        "configurations": [{"nodes": [{"cpeMatch": [
            {"vulnerable": True, "criteria": criteria}]}]}],
    }}


def _seed_bronze(root, envelope):
    records, _ = transform_batch([envelope])
    write_silver(records, silver_root=str(root))


def _read(root, table, month):
    path = partition_path(str(root), table, month)
    if not os.path.exists(path):
        return []
    con = duckdb.connect()
    try:
        cur = con.execute("SELECT * FROM read_parquet(?)", [path.replace("\\", "/")])
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]
    finally:
        con.close()


def _legacy_cpe(cve_id="CVE-2024-0001", *, vendor="acme", product="web server",
                version="1.0", is_vulnerable=True, version_end_excluding=None):
    return {
        "cve_id": cve_id, "part": "APPLICATION", "vendor": vendor, "product": product,
        "version": version, "update": "ANY", "edition": "ANY",
        "target_software": "ANY", "target_hardware": "ANY",
        "version_start_including": None, "version_start_excluding": None,
        "version_end_including": None, "version_end_excluding": version_end_excluding,
        "is_vulnerable": is_vulnerable,
    }


def _legacy_cve(cve_id="CVE-2024-0001", *, published="2024-03-15T10:00:00.000",
                last_modified="2024-04-01T12:00:00.000", vuln_status="Analyzed",
                references=None, cwe=None):
    return {
        "cve_id": cve_id,
        "descriptions": "A flaw.",
        "published": published,
        "last_modified": last_modified,
        "vuln_status": vuln_status,
        "source_identifier": "cna@example.com",
        "first_ingested": "2024-04-02T00:00:00+00:00",
        "references": references if references is not None else [],
        "cwe": cwe if cwe is not None else [],
    }


def test_core_cve_mapping_renames_descriptions_and_stamps_month():
    rec = transform_legacy_records([_legacy_cve()], [], [])
    assert len(rec.cve) == 1
    row = rec.cve[0]
    assert row["cve_id"] == "CVE-2024-0001"
    assert row["description"] == "A flaw."      # legacy 'descriptions' -> silver 'description'
    assert row["published"] == "2024-03-15T10:00:00.000"
    assert row["last_modified"] == "2024-04-01T12:00:00.000"
    assert row["vuln_status"] == "Analyzed"
    assert row["source_identifier"] == "cna@example.com"
    assert row["month"] == "2024-03"            # partition derived from published
    assert "first_ingested" not in row          # not part of the silver cve schema


def test_cpe_match_has_null_criteria_and_carries_identity_and_version_window():
    rec = transform_legacy_records(
        [_legacy_cve()],
        [_legacy_cpe(version_end_excluding="2.0")],
        [],
    )
    assert len(rec.cpe_match) == 1
    m = rec.cpe_match[0]
    assert m["cve_id"] == "CVE-2024-0001"
    assert m["criteria"] is None                 # legacy stores have no criteria string
    assert m["vendor"] == "acme"
    assert m["product"] == "web server"
    assert m["version"] == "1.0"
    assert m["version_end_excluding"] == "2.0"
    assert m["is_vulnerable"] is True
    assert m["month"] == "2024-03"               # parent CVE's published month


def test_child_row_without_parent_cve_is_stamped_unknown_month():
    rec = transform_legacy_records([], [_legacy_cpe(cve_id="CVE-ORPHAN")], [])
    assert rec.cpe_match[0]["month"] == "unknown"


def _legacy_cvss(cve_id="CVE-2024-0001"):
    return {
        "cve_id": cve_id, "cvss_version": "3.1", "source_type": "Primary",
        "source_identifier": "nvd@nist.gov",
        "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "attack_vector": "NETWORK", "attack_complexity": "LOW",
        "privileges_required": "NONE", "user_interaction": "NONE", "scope": "UNCHANGED",
        "confidentiality_impact": "HIGH", "integrity_impact": "HIGH",
        "availability_impact": "HIGH", "base_severity": "CRITICAL",
        "base_score": 9.8, "exploitability_score": 3.9, "impact_score": 5.9,
    }


def test_cvss_carries_all_fields_and_parent_month():
    rec = transform_legacy_records([_legacy_cve()], [], [_legacy_cvss()])
    assert len(rec.cvss) == 1
    v = rec.cvss[0]
    assert v["cvss_version"] == "3.1"
    assert v["source_type"] == "Primary"
    assert v["base_score"] == 9.8
    assert v["month"] == "2024-03"


def test_references_and_cwe_explode_from_the_cve_record():
    cve = _legacy_cve(
        references=[{"url": "http://x/1", "source": "s", "tags": ["Patch"]}],
        cwe=[{"cwe_id": "CWE-79", "type": "Primary"}],
    )
    rec = transform_legacy_records([cve], [], [])

    assert len(rec.reference) == 1
    r = rec.reference[0]
    assert r["cve_id"] == "CVE-2024-0001"
    assert r["url"] == "http://x/1"
    assert r["source"] == "s"
    assert list(r["tags"]) == ["Patch"]
    assert r["month"] == "2024-03"

    assert len(rec.cwe) == 1
    w = rec.cwe[0]
    assert w["cwe_id"] == "CWE-79"
    assert w["cwe_type"] == "Primary"            # legacy 'type' -> silver 'cwe_type'
    assert w["month"] == "2024-03"


def test_unknown_month_when_published_missing():
    rec = transform_legacy_records([_legacy_cve(published=None)], [], [])
    assert rec.cve[0]["month"] == "unknown"


def test_transform_does_not_mutate_inputs():
    cve = _legacy_cve(references=[{"url": "http://x/1", "source": "s", "tags": ["Patch"]}],
                      cwe=[{"cwe_id": "CWE-79", "type": "Primary"}])
    cpe, vss = _legacy_cpe(), _legacy_cvss()
    import copy
    cve_before, cpe_before, vss_before = copy.deepcopy(cve), copy.deepcopy(cpe), copy.deepcopy(vss)
    transform_legacy_records([cve], [cpe], [vss])
    assert cve == cve_before and cpe == cpe_before and vss == vss_before


def test_union_adds_legacy_cve_absent_from_silver(tmp_path):
    backend = InMemoryBackend(cves=[_legacy_cve()], cpes=[_legacy_cpe()], cvsss=[_legacy_cvss()])
    union_legacy_into_silver(backend=backend, silver_root=str(tmp_path))

    cve_rows = _read(tmp_path, "cve", "2024-03")
    assert [r["cve_id"] for r in cve_rows] == ["CVE-2024-0001"]
    assert _read(tmp_path, "cvss", "2024-03")[0]["base_score"] == 9.8


def test_union_legacy_cpe_rows_have_null_criteria_in_silver(tmp_path):
    backend = InMemoryBackend(cves=[_legacy_cve()], cpes=[_legacy_cpe()], cvsss=[])
    union_legacy_into_silver(backend=backend, silver_root=str(tmp_path))
    rows = _read(tmp_path, "cpe_match", "2024-03")
    assert len(rows) == 1
    assert rows[0]["criteria"] is None


def test_union_does_not_duplicate_or_clobber_a_newer_bronze_cve(tmp_path):
    # Bronze already landed this CVE with a real criteria string and a NEWER timestamp.
    _seed_bronze(tmp_path, _bronze_envelope(
        "CVE-2024-0001", last_modified="2024-09-01T00:00:00.000",
        criteria="cpe:2.3:a:acme:web_server:1.0:*:*:*:*:*:*:*"))
    # The legacy store has the same CVE (older, no criteria) plus a CVE bronze never saw.
    backend = InMemoryBackend(
        cves=[_legacy_cve("CVE-2024-0001"), _legacy_cve("CVE-2024-9999")],
        cpes=[_legacy_cpe("CVE-2024-0001"), _legacy_cpe("CVE-2024-9999")],
        cvsss=[],
    )
    union_legacy_into_silver(backend=backend, silver_root=str(tmp_path))

    cve_ids = sorted(r["cve_id"] for r in _read(tmp_path, "cve", "2024-03"))
    assert cve_ids == ["CVE-2024-0001", "CVE-2024-9999"]  # absent one added, no duplicate

    cpe_rows = {r["cve_id"]: r for r in _read(tmp_path, "cpe_match", "2024-03")}
    # The newer bronze row wins: its criteria is preserved, not clobbered by legacy null.
    assert cpe_rows["CVE-2024-0001"]["criteria"] == "cpe:2.3:a:acme:web_server:1.0:*:*:*:*:*:*:*"
    # The legacy-only CVE lands with null criteria (completed later by harvest).
    assert cpe_rows["CVE-2024-9999"]["criteria"] is None


def test_union_records_a_success_run_to_the_ledger(tmp_path):
    from src.ledger.runs_ledger import RunsLedger
    from src.silver.legacy_union import LEDGER_STAGE

    ledger = RunsLedger(db_path=str(tmp_path / "ledger.duckdb"))
    backend = InMemoryBackend(cves=[_legacy_cve()], cpes=[_legacy_cpe()], cvsss=[_legacy_cvss()])
    summary = union_legacy_into_silver(
        backend=backend, silver_root=str(tmp_path / "silver"), ledger=ledger)

    last = ledger.last_run(stage=LEDGER_STAGE)
    assert last is not None
    assert last["status"] == "success"
    assert last["rows_in"] == 3                  # 1 cve + 1 cpe + 1 cvss
    assert last["rows_written"] == summary["rows_out"]
    assert last["pages"] == summary["partitions_written"]


def test_main_wires_a_backend_from_the_processed_dir_and_runs_the_union(tmp_path, capsys):
    from src.silver.legacy_union import main

    calls = {}

    def fake_union(*, backend, silver_root, ledger):
        calls["backend_dir"] = backend._dir
        calls["silver_root"] = silver_root
        calls["ledger"] = ledger
        return {"cve_in": 5, "cpe_in": 7, "cvss_in": 3, "rows_in": 15,
                "rows_out": 20, "partitions_written": 4}

    sentinel_ledger = object()
    rc = main(
        ["--processed-dir", str(tmp_path / "proc"), "--silver-root", str(tmp_path / "slv")],
        union=fake_union, ledger_factory=lambda: sentinel_ledger,
    )

    assert rc == 0
    assert calls["backend_dir"] == str(tmp_path / "proc")
    assert calls["silver_root"] == str(tmp_path / "slv")
    assert calls["ledger"] is sentinel_ledger
    out = capsys.readouterr().out
    assert "5" in out and "partition" in out.lower()
