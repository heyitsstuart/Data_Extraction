import json

import duckdb
import pytest

from src.load.run_load import TABLES, load_warehouse

# Three CVEs exercising the edge cases that matter:
#   0001 - has 2 CPEs (one shared with 0002), CVSS, 2 CWEs, a reference, last_modified
#   0002 - shares a product with 0001 (dim dedup), CVSS, 1 CWE, no last_modified
#   0003 - NO CPE, NO CVSS, empty cwe  (the ~58%/14% "still belongs in fact_cve" case)
_CVE = [
    {
        "cve_id": "CVE-2024-0001",
        "descriptions": "first",
        "published": "2024-01-01T00:00:00",
        "last_modified": "2024-02-01T00:00:00",
        "references": ["http://example.com/a"],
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


def test_fact_cve_has_one_row_per_cve(con):
    # All three CVEs appear, including the one with no CPE and no CVSS.
    assert _scalar(con, "SELECT count(*) FROM fact_cve") == 3
    assert _scalar(con, "SELECT count(*) FROM fact_cve WHERE cve_id = 'CVE-2024-0003'") == 1


def test_missing_cvss_is_null(con):
    row = con.execute(
        "SELECT base_score, base_severity, attack_vector "
        "FROM fact_cve WHERE cve_id = 'CVE-2024-0003'"
    ).fetchone()
    assert row == (None, None, None)
    # Present CVSS is folded in correctly.
    assert _scalar(con, "SELECT base_score FROM fact_cve WHERE cve_id = 'CVE-2024-0001'") == 9.8


def test_aggregates_ignore_missing_scores(con):
    # AVG over the float measure skips the NULL row automatically: (9.8 + 5.4) / 2.
    assert _scalar(con, "SELECT round(avg(base_score), 2) FROM fact_cve") == 7.6
    assert _scalar(con, "SELECT count(base_score) FROM fact_cve") == 2  # scored coverage


def test_dim_product_dedupes_shared_product(con):
    assert _scalar(con, "SELECT count(*) FROM dim_product") == 2
    shared_key = _scalar(
        con, "SELECT product_key FROM dim_product WHERE product = 'syncope'"
    )
    # Shared product -> single dim row, two bridge rows (0001 and 0002).
    rows = con.execute(
        "SELECT cve_id FROM bridge_cve_product WHERE product_key = ? ORDER BY cve_id",
        [shared_key],
    ).fetchall()
    assert [r[0] for r in rows] == ["CVE-2024-0001", "CVE-2024-0002"]
    assert _scalar(con, "SELECT count(*) FROM bridge_cve_product") == 3


def test_cwe_dimension_and_bridge(con):
    assert _scalar(con, "SELECT count(*) FROM dim_cwe") == 2  # CWE-79, CWE-89
    assert _scalar(con, "SELECT count(*) FROM bridge_cve_cwe") == 3  # 2 + 1 + 0
    assert _scalar(
        con, "SELECT count(*) FROM bridge_cve_cwe WHERE cve_id = 'CVE-2024-0003'"
    ) == 0


def test_references_list_preserved(con):
    refs = _scalar(con, "SELECT \"references\" FROM fact_cve WHERE cve_id = 'CVE-2024-0001'")
    assert refs == ["http://example.com/a"]


def test_role_playing_date_keys(con):
    pub, mod = con.execute(
        "SELECT published_date_key, last_modified_date_key "
        "FROM fact_cve WHERE cve_id = 'CVE-2024-0001'"
    ).fetchone()
    assert pub == 20240101
    assert mod == 20240201
    # No last_modified -> NULL modified key.
    assert _scalar(
        con, "SELECT last_modified_date_key FROM fact_cve WHERE cve_id = 'CVE-2024-0002'"
    ) is None


def test_dim_date_is_gap_free(con):
    # Calendar spans 2024-01-01 .. 2024-03-01 inclusive with no gaps.
    assert _scalar(con, "SELECT min(date_key) FROM dim_date") == 20240101
    assert _scalar(con, "SELECT max(date_key) FROM dim_date") == 20240301
    expected_days = _scalar(con, "SELECT datediff('day', DATE '2024-01-01', DATE '2024-03-01') + 1")
    assert _scalar(con, "SELECT count(*) FROM dim_date") == expected_days


@pytest.mark.parametrize(
    "child, child_key, parent, parent_key",
    [
        ("bridge_cve_product", "cve_id", "fact_cve", "cve_id"),
        ("bridge_cve_product", "product_key", "dim_product", "product_key"),
        ("bridge_cve_cwe", "cve_id", "fact_cve", "cve_id"),
        ("bridge_cve_cwe", "cwe_id", "dim_cwe", "cwe_id"),
        ("fact_cve", "published_date_key", "dim_date", "date_key"),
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


def test_load_is_idempotent(con, store_dir):
    before = {t: _scalar(con, f"SELECT count(*) FROM {t}") for t in TABLES}
    load_warehouse(con, store_dir)  # full rebuild a second time
    after = {t: _scalar(con, f"SELECT count(*) FROM {t}") for t in TABLES}
    assert before == after
