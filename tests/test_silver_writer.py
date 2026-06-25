"""Tests for the silver writer — month-partitioned Parquet upsert (issue 005, slice 2).

The writer merges a batch of transformed records into ``data/silver/<table>/
month=YYYY-MM/`` Parquet: it rewrites only the partitions a batch touches, upserts by
cve_id keeping the newer ``last_modified`` (replace-if-newer, mirroring the store), and
persists quarantined payloads to a rejects dataset. Tests drive it through a tmp silver
root and read partitions back with DuckDB — no network.
"""

import os

import duckdb

from src.silver.transform import transform_batch
from src.silver.writer import write_silver, write_rejects, partition_path


def _envelope(cve_id, *, published="2024-03-15T10:00:00.000",
              last_modified="2024-04-01T12:00:00.000", vuln_status="Analyzed",
              criteria="cpe:2.3:a:acme:web_server:1.0:*:*:*:*:*:*:*"):
    return {"cve": {
        "id": cve_id, "published": published, "lastModified": last_modified,
        "vulnStatus": vuln_status, "sourceIdentifier": "cna@example.com",
        "descriptions": [{"lang": "en", "value": "A flaw."}],
        "references": [{"url": f"http://x/{cve_id}", "source": "s", "tags": ["Patch", "Vendor Advisory"]}],
        "weaknesses": [{"type": "Primary", "description": [{"lang": "en", "value": "CWE-79"}]}],
        "configurations": [{"nodes": [{"cpeMatch": [
            {"vulnerable": True, "criteria": criteria, "versionEndExcluding": "2.0"}]}]}],
        "metrics": {"cvssMetricV31": [{
            "type": "Primary", "source": "nvd@nist.gov",
            "cvssData": {"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL"},
            "exploitabilityScore": 3.9, "impactScore": 5.9}]},
    }}


def _read(root, table, month):
    path = partition_path(root, table, month)
    if not os.path.exists(path):
        return []
    con = duckdb.connect()
    try:
        cur = con.execute("SELECT * FROM read_parquet(?)", [path.replace("\\", "/")])
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]
    finally:
        con.close()


def _write(root, *envelopes):
    records, rejects = transform_batch(list(envelopes))
    write_silver(records, silver_root=str(root))
    return rejects


def test_writes_month_partitioned_parquet_for_every_table(tmp_path):
    _write(tmp_path, _envelope("CVE-2024-0001"))
    for table in ("cve", "cpe_match", "cvss", "reference", "cwe"):
        assert os.path.exists(partition_path(str(tmp_path), table, "2024-03")), table
    assert _read(str(tmp_path), "cve", "2024-03")[0]["cve_id"] == "CVE-2024-0001"


def test_criteria_and_tags_round_trip_through_parquet(tmp_path):
    _write(tmp_path, _envelope("CVE-2024-0001"))
    m = _read(str(tmp_path), "cpe_match", "2024-03")[0]
    assert m["criteria"] == "cpe:2.3:a:acme:web_server:1.0:*:*:*:*:*:*:*"
    assert m["product"] == "web server"
    assert m["version_end_excluding"] == "2.0"
    assert m["is_vulnerable"] is True
    ref = _read(str(tmp_path), "reference", "2024-03")[0]
    assert list(ref["tags"]) == ["Patch", "Vendor Advisory"]  # LIST round-trips


def test_duplicate_cve_in_one_batch_collapses_to_one_row(tmp_path):
    # Bronze re-lands overlapping pages, so a rebuild can see the same CVE several times
    # in one batch. The writer must collapse it to one cve row (else cve_fact inflates)
    # and drop the exact-duplicate child rows.
    env = _envelope("CVE-2024-0001")
    _write(tmp_path, env, env, env)  # same envelope three times in one batch
    cve_rows = _read(str(tmp_path), "cve", "2024-03")
    assert len(cve_rows) == 1
    assert len(_read(str(tmp_path), "cpe_match", "2024-03")) == 1  # not 3
    assert len(_read(str(tmp_path), "cwe", "2024-03")) == 1


def test_duplicate_cve_keeps_newest_last_modified(tmp_path):
    older = _envelope("CVE-2024-0001", last_modified="2024-04-01T00:00:00.000",
                      vuln_status="Analyzed")
    newer = _envelope("CVE-2024-0001", last_modified="2024-06-01T00:00:00.000",
                      vuln_status="Modified")
    _write(tmp_path, older, newer)  # both in the same batch
    cve_rows = _read(str(tmp_path), "cve", "2024-03")
    assert len(cve_rows) == 1
    assert cve_rows[0]["vuln_status"] == "Modified"  # newest won


def test_update_rewrites_only_the_affected_partition(tmp_path):
    # CVE A in 2024-03, CVE B in 2024-05.
    _write(tmp_path, _envelope("CVE-A", published="2024-03-01T00:00:00.000"))
    _write(tmp_path, _envelope("CVE-B", published="2024-05-01T00:00:00.000"))
    b_path = partition_path(str(tmp_path), "cve", "2024-05")
    b_bytes_before = open(b_path, "rb").read()

    # An update to A only touches the 2024-03 partitions.
    _write(tmp_path, _envelope("CVE-A", published="2024-03-01T00:00:00.000",
                               last_modified="2024-06-01T00:00:00.000", vuln_status="Modified"))

    assert open(b_path, "rb").read() == b_bytes_before  # B's partition untouched
    assert _read(str(tmp_path), "cve", "2024-03")[0]["vuln_status"] == "Modified"


def test_upsert_replaces_when_newer_and_dedupes_by_cve_id(tmp_path):
    _write(tmp_path, _envelope("CVE-A", last_modified="2024-04-01T00:00:00.000",
                               vuln_status="Awaiting Analysis",
                               criteria="cpe:2.3:a:acme:web_server:1.0:*:*:*:*:*:*:*"))
    _write(tmp_path, _envelope("CVE-A", last_modified="2024-09-01T00:00:00.000",
                               vuln_status="Analyzed",
                               criteria="cpe:2.3:a:acme:web_server:2.0:*:*:*:*:*:*:*"))

    cve_rows = _read(str(tmp_path), "cve", "2024-03")
    assert len(cve_rows) == 1                      # deduped by cve_id
    assert cve_rows[0]["vuln_status"] == "Analyzed"  # newer last_modified wins
    cpe_rows = _read(str(tmp_path), "cpe_match", "2024-03")
    assert len(cpe_rows) == 1
    assert cpe_rows[0]["version"] == "2.0"         # child rows replaced wholesale


def test_older_update_is_ignored(tmp_path):
    _write(tmp_path, _envelope("CVE-A", last_modified="2024-09-01T00:00:00.000",
                               vuln_status="Analyzed"))
    _write(tmp_path, _envelope("CVE-A", last_modified="2024-04-01T00:00:00.000",
                               vuln_status="Awaiting Analysis"))  # older -> ignored
    cve_rows = _read(str(tmp_path), "cve", "2024-03")
    assert len(cve_rows) == 1
    assert cve_rows[0]["vuln_status"] == "Analyzed"


def test_rejects_are_persisted_to_a_rejects_dataset(tmp_path):
    records, rejects = transform_batch([_envelope("CVE-OK"), {"cve": {"no": "id"}}])
    write_silver(records, silver_root=str(tmp_path))
    path = write_rejects(rejects, silver_root=str(tmp_path))

    assert path is not None and os.path.exists(path)
    import json
    lines = [json.loads(l) for l in open(path, encoding="utf-8") if l.strip()]
    assert len(lines) == 1
    assert lines[0]["payload"] == {"cve": {"no": "id"}}
    assert "reason" in lines[0]


def test_write_rejects_noop_when_empty(tmp_path):
    assert write_rejects([], silver_root=str(tmp_path)) is None
