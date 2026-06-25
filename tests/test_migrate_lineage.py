"""Tests for the live lineage demonstration (issue 008, AC#6).

Lands a small bronze tier with the real landing sink, then rebuilds silver from bronze
and gold from silver — asserting the warehouse regenerates offline (no network).
"""

import duckdb
import pytest

from src.bronze.landing import land_raw_entries
from src.migrate.lineage import demonstrate_lineage

# Reuse the bronze envelope builder from the from_bronze tests.
from tests.test_silver_from_bronze import _envelope


@pytest.fixture
def bronze_root(tmp_path):
    root = tmp_path / "bronze"
    land_raw_entries(
        [
            _envelope("CVE-2024-0001", "2024-01-01T00:00:00", "2024-02-01T00:00:00",
                      cpe="cpe:2.3:a:apache:syncope:1.0:*:*:*:*:*:*:*",
                      vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            _envelope("CVE-2024-0002", "2024-01-05T00:00:00", "2024-01-06T00:00:00"),
        ],
        feed="modified", bronze_root=str(root),
    )
    return str(root)


def test_lineage_rebuilds_gold_from_bronze(bronze_root, tmp_path):
    scratch = tmp_path / "scratch.duckdb"
    result = demonstrate_lineage(
        bronze_root=bronze_root, silver_root=str(tmp_path / "silver"),
        scratch_db_path=str(scratch), wipe_silver=True,
    )
    assert result.gold_counts["cve_fact"] == 2
    assert result.silver_summary["envelopes"] == 2
    assert result.legacy_union_summary is None
    # The scratch warehouse is real and queryable.
    con = duckdb.connect(str(scratch), read_only=True)
    try:
        assert con.execute("SELECT count(*) FROM cve_fact").fetchone()[0] == 2
    finally:
        con.close()


def test_lineage_makes_no_network_calls(bronze_root, tmp_path, monkeypatch):
    # AC#6: the rebuild is offline. Make any HTTP call explode; the demo must still run.
    def _boom(*a, **k):
        raise AssertionError("network call attempted during lineage rebuild")

    monkeypatch.setattr("requests.get", _boom)
    monkeypatch.setattr("requests.Session.request", _boom)

    result = demonstrate_lineage(
        bronze_root=bronze_root, silver_root=str(tmp_path / "silver"),
        scratch_db_path=str(tmp_path / "scratch.duckdb"), wipe_silver=True,
    )
    assert result.gold_counts["cve_fact"] == 2


def test_lineage_wipe_makes_rebuild_from_bronze_only(bronze_root, tmp_path):
    # Running twice with wipe is idempotent (clean rebuild each time).
    silver = str(tmp_path / "silver")
    scratch = str(tmp_path / "scratch.duckdb")
    first = demonstrate_lineage(bronze_root=bronze_root, silver_root=silver,
                                scratch_db_path=scratch, wipe_silver=True)
    second = demonstrate_lineage(bronze_root=bronze_root, silver_root=silver,
                                 scratch_db_path=scratch, wipe_silver=True)
    assert first.gold_counts == second.gold_counts
