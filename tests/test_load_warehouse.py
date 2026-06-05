import json

import duckdb
import pytest

from src.load.run_load import (
    MART_VIEWS,
    STAR_TABLES,
    TABLES,
    build_marts,
    load_warehouse,
)

# Three CVEs exercising the edge cases that matter:
#   0001 - 2 CPEs (one shared with 0002), CVSS, 2 CWEs, 2 references, last_modified
#   0002 - shares a product with 0001 (dim dedup), CVSS, 1 CWE, no refs, no last_modified
#   0003 - NO CPE, NO CVSS, empty cwe, no refs  (the "still belongs in cve_fact" case)
_CVE = [
    {
        "cve_id": "CVE-2024-0001",
        "descriptions": "first",
        "published": "2024-01-01T00:00:00",
        "last_modified": "2024-02-01T00:00:00",
        "references": ["http://example.com/a", "http://example.com/b"],
        "cwe": ["CWE-79", "CWE-89"],
    },
    {
        "cve_id": "CVE-2024-0002",
        "descriptions": "second",
        "published": "2024-01-05T00:00:00",
        "references": [],
        "cwe": ["CWE-79"],
    },
    {
        "cve_id": "CVE-2024-0003",
        "descriptions": "third",
        "published": "2024-03-01T00:00:00",
        "references": [],
        "cwe": [],
    },
]

_SHARED_PRODUCT = {
    "part": "APPLICATION", "vendor": "apache", "product": "syncope", "version": "ANY",
    "update": "ANY", "edition": "ANY", "target_software": "ANY", "target_hardware": "ANY",
}
_CPE = [
    {"cve_id": "CVE-2024-0001", **_SHARED_PRODUCT},
    {"cve_id": "CVE-2024-0002", **_SHARED_PRODUCT},  # same product -> 1 dim row, 2 bridge rows
    {
        "cve_id": "CVE-2024-0001",
        "part": "OPERATING_SYSTEM", "vendor": "linux", "product": "ubuntu", "version": "22.04",
        "update": "ANY", "edition": "ANY", "target_software": "ANY", "target_hardware": "ANY",
    },
]

_CVSS = [
    {"cve_id": "CVE-2024-0001", "base_score": 9.8, "base_severity": "CRITICAL",
     "attack_vector": "NETWORK", "attack_complexity": "LOW",
     "privileges_required": "NONE", "user_interaction": "NONE"},
    {"cve_id": "CVE-2024-0002", "base_score": 5.4, "base_severity": "MEDIUM",
     "attack_vector": "NETWORK", "attack_complexity": "LOW",
     "privileges_required": "LOW", "user_interaction": "REQUIRED"},
]


@pytest.fixture
def store_dir(tmp_path):
    d = tmp_path / "processed"
    d.mkdir()
    (d / "cve_store.json").write_text(json.dumps(_CVE), encoding="utf-8")
    (d / "cpe_store.json").write_text(json.dumps(_CPE), encoding="utf-8")
    (d / "cvss_store.json").write_text(json.dumps(_CVSS), encoding="utf-8")
    return str(d)


@pytest.fixture
def con(store_dir):
    connection = duckdb.connect(":memory:")
    load_warehouse(connection, store_dir)
    return connection


def _scalar(con, sql):
    return con.execute(sql).fetchone()[0]


def test_suffix_naming_convention():
    # The new model uses *_fact / *_dim / *_bridge suffix naming, snake_case.
    assert set(STAR_TABLES) == {
        "date_dim", "cpe_dim", "cwe_dim",
        "cve_cpe_bridge", "cve_cwe_bridge", "cve_reference_bridge",
        "cve_fact",
    }


def test_cve_fact_has_one_row_per_cve(con):
    # All three CVEs appear, including the one with no CPE and no CVSS.
    assert _scalar(con, "SELECT count(*) FROM cve_fact") == 3
    assert _scalar(con, "SELECT count(*) FROM cve_fact WHERE cve_id = 'CVE-2024-0003'") == 1


def test_headline_cvss_folded_in_missing_is_null(con):
    row = con.execute(
        "SELECT base_score, base_severity, attack_vector "
        "FROM cve_fact WHERE cve_id = 'CVE-2024-0003'"
    ).fetchone()
    assert row == (None, None, None)  # NULL, not a sentinel
    # Present headline CVSS is folded in correctly.
    assert _scalar(con, "SELECT base_score FROM cve_fact WHERE cve_id = 'CVE-2024-0001'") == 9.8


def test_aggregates_ignore_missing_scores(con):
    # AVG over the float measure skips the NULL row automatically: (9.8 + 5.4) / 2.
    assert _scalar(con, "SELECT round(avg(base_score), 2) FROM cve_fact") == 7.6
    assert _scalar(con, "SELECT count(base_score) FROM cve_fact") == 2  # scored coverage


def test_count_measures(con):
    # product_count / cwe_count let CVEs be ranked by breadth without joining bridges.
    rows = dict(con.execute(
        "SELECT cve_id, product_count FROM cve_fact"
    ).fetchall())
    assert rows == {"CVE-2024-0001": 2, "CVE-2024-0002": 1, "CVE-2024-0003": 0}
    cwe = dict(con.execute("SELECT cve_id, cwe_count FROM cve_fact").fetchall())
    assert cwe == {"CVE-2024-0001": 2, "CVE-2024-0002": 1, "CVE-2024-0003": 0}


def test_cpe_dim_dedupes_shared_product(con):
    assert _scalar(con, "SELECT count(*) FROM cpe_dim") == 2
    shared_key = _scalar(
        con, "SELECT cpe_key FROM cpe_dim WHERE product = 'syncope'"
    )
    # Shared product -> single dim row, two bridge rows (0001 and 0002).
    rows = con.execute(
        "SELECT cve_id FROM cve_cpe_bridge WHERE cpe_key = ? ORDER BY cve_id",
        [shared_key],
    ).fetchall()
    assert [r[0] for r in rows] == ["CVE-2024-0001", "CVE-2024-0002"]
    assert _scalar(con, "SELECT count(*) FROM cve_cpe_bridge") == 3


def test_cwe_dimension_and_bridge(con):
    assert _scalar(con, "SELECT count(*) FROM cwe_dim") == 2  # CWE-79, CWE-89
    assert _scalar(con, "SELECT count(*) FROM cve_cwe_bridge") == 3  # 2 + 1 + 0
    assert _scalar(
        con, "SELECT count(*) FROM cve_cwe_bridge WHERE cve_id = 'CVE-2024-0003'"
    ) == 0


def test_reference_bridge_explodes_urls(con):
    # references become bridge rows (url only for this slice), one per url.
    urls = con.execute(
        "SELECT url FROM cve_reference_bridge WHERE cve_id = 'CVE-2024-0001' ORDER BY url"
    ).fetchall()
    assert [r[0] for r in urls] == ["http://example.com/a", "http://example.com/b"]
    # CVEs with no references contribute no bridge rows.
    assert _scalar(con, "SELECT count(*) FROM cve_reference_bridge") == 2
    assert _scalar(
        con, "SELECT count(*) FROM cve_reference_bridge WHERE cve_id = 'CVE-2024-0003'"
    ) == 0


def test_role_playing_date_keys(con):
    pub, mod = con.execute(
        "SELECT published_date_key, last_modified_date_key "
        "FROM cve_fact WHERE cve_id = 'CVE-2024-0001'"
    ).fetchone()
    assert pub == 20240101
    assert mod == 20240201
    # No last_modified -> NULL modified key.
    assert _scalar(
        con, "SELECT last_modified_date_key FROM cve_fact WHERE cve_id = 'CVE-2024-0002'"
    ) is None


def test_date_dim_is_gap_free(con):
    # Calendar spans 2024-01-01 .. 2024-03-01 inclusive with no gaps.
    assert _scalar(con, "SELECT min(date_key) FROM date_dim") == 20240101
    assert _scalar(con, "SELECT max(date_key) FROM date_dim") == 20240301
    expected_days = _scalar(con, "SELECT datediff('day', DATE '2024-01-01', DATE '2024-03-01') + 1")
    assert _scalar(con, "SELECT count(*) FROM date_dim") == expected_days


@pytest.mark.parametrize(
    "child, child_key, parent, parent_key",
    [
        ("cve_cpe_bridge", "cve_id", "cve_fact", "cve_id"),
        ("cve_cpe_bridge", "cpe_key", "cpe_dim", "cpe_key"),
        ("cve_cwe_bridge", "cve_id", "cve_fact", "cve_id"),
        ("cve_cwe_bridge", "cwe_id", "cwe_dim", "cwe_id"),
        ("cve_reference_bridge", "cve_id", "cve_fact", "cve_id"),
        ("cve_fact", "published_date_key", "date_dim", "date_key"),
        ("cve_fact", "last_modified_date_key", "date_dim", "date_key"),
    ],
)
def test_referential_integrity(con, child, child_key, parent, parent_key):
    orphans = _scalar(
        con,
        f"SELECT count(*) FROM {child} c "
        f"LEFT JOIN {parent} p ON c.{child_key} = p.{parent_key} "
        f"WHERE c.{child_key} IS NOT NULL AND p.{parent_key} IS NULL",
    )
    assert orphans == 0


def test_marts_harness_runs_as_part_of_load(con, store_dir):
    # The two-layer harness is in place: the marts build step runs during the load
    # (even though concrete marts land in later slices).
    assert isinstance(MART_VIEWS, list)
    assert MART_VIEWS == []  # no concrete marts yet in this slice
    # Re-running the marts step alone is safe (idempotent, no error).
    build_marts(con, store_dir)


def test_load_is_idempotent(con, store_dir):
    before = {t: _scalar(con, f"SELECT count(*) FROM {t}") for t in STAR_TABLES}
    load_warehouse(con, store_dir)  # full rebuild a second time
    after = {t: _scalar(con, f"SELECT count(*) FROM {t}") for t in STAR_TABLES}
    assert before == after


def test_tables_export_is_star_plus_marts():
    assert TABLES == STAR_TABLES + MART_VIEWS
