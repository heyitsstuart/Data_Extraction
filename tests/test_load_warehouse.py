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
#   0001 - 2 CPEs (one shared with 0002), CVSS, 2 CWEs, 2 references (tags Patch +
#          Vendor Advisory, Exploit), last_modified; Analyzed, first_ingested set
#   0002 - shares a product with 0001 (dim dedup), CVSS, 1 CWE, no refs, no
#          last_modified; Awaiting Analysis, first_ingested set
#   0003 - NO CPE, NO CVSS, empty cwe, no refs (the "still belongs in cve_fact" case);
#          Rejected (is_rejected), NO first_ingested (NULL date role)
_CVE = [
    {
        "cve_id": "CVE-2024-0001",
        "descriptions": "first",
        "published": "2024-01-01T00:00:00",
        "last_modified": "2024-02-01T00:00:00",
        "first_ingested": "2024-02-15T10:00:00",
        "vuln_status": "Analyzed",
        "source_identifier": "nvd@nist.gov",
        "references": [
            {"url": "http://example.com/a", "source": "nvd@nist.gov",
             "tags": ["Patch", "Vendor Advisory"]},
            {"url": "http://example.com/b", "source": "cna@vendor.com",
             "tags": ["Exploit"]},
        ],
        "cwe": [{"cwe_id": "CWE-79", "type": "Primary"},
                {"cwe_id": "CWE-89", "type": "Secondary"}],
    },
    {
        "cve_id": "CVE-2024-0002",
        "descriptions": "second",
        "published": "2024-01-05T00:00:00",
        "first_ingested": "2024-02-20T10:00:00",
        "vuln_status": "Awaiting Analysis",
        "source_identifier": "cna@vendor.com",
        "references": [],
        "cwe": [{"cwe_id": "CWE-79", "type": "Primary"}],
    },
    {
        "cve_id": "CVE-2024-0003",
        "descriptions": "third",
        "published": "2024-03-01T00:00:00",
        "vuln_status": "Rejected",
        "source_identifier": "nvd@nist.gov",
        "references": [],
        "cwe": [],
    },
]

_NO_WINDOW = {
    "version_start_including": None, "version_start_excluding": None,
    "version_end_including": None, "version_end_excluding": None, "is_vulnerable": True,
}
_SHARED_PRODUCT = {
    "part": "APPLICATION", "vendor": "apache", "product": "syncope", "version": "ANY",
    "update": "ANY", "edition": "ANY", "target_software": "ANY", "target_hardware": "ANY",
}
_CPE = [
    {"cve_id": "CVE-2024-0001", **_SHARED_PRODUCT, **_NO_WINDOW},
    # same product -> 1 dim row, 2 bridge rows (windows live on the bridge, not the dim)
    {"cve_id": "CVE-2024-0002", **_SHARED_PRODUCT, **_NO_WINDOW},
    {
        "cve_id": "CVE-2024-0001",
        "part": "OPERATING_SYSTEM", "vendor": "linux", "product": "ubuntu", "version": "ANY",
        "update": "ANY", "edition": "ANY", "target_software": "ANY", "target_hardware": "ANY",
        "version_start_including": "20.04", "version_start_excluding": None,
        "version_end_including": None, "version_end_excluding": "22.10", "is_vulnerable": True,
    },
]

# CPE dictionary entries (referenced-only harvest). Covers both fixture products:
#   syncope -> current title; ubuntu -> deprecated title. Each normalizes to the same
#   cpe_key as its cpe_store row, so the warehouse joins titles on by hash.
_CPE_DICT = [
    {"cpe_name": "cpe:2.3:a:apache:syncope:*:*:*:*:*:*:*:*", **_SHARED_PRODUCT,
     "title": "Apache Syncope", "is_deprecated": False},
    {"cpe_name": "cpe:2.3:o:linux:ubuntu:*:*:*:*:*:*:*:*",
     "part": "OPERATING_SYSTEM", "vendor": "linux", "product": "ubuntu", "version": "ANY",
     "update": "ANY", "edition": "ANY", "target_software": "ANY", "target_hardware": "ANY",
     "title": "Ubuntu Linux", "is_deprecated": True},
]


def _cvss(cve_id, version, scorer, source, vector, score, severity, av="NETWORK"):
    return {
        "cve_id": cve_id, "cvss_version": version, "source_type": scorer,
        "source_identifier": source, "vector_string": vector,
        "attack_vector": av, "attack_complexity": "LOW",
        "privileges_required": "NONE", "user_interaction": "NONE", "scope": "UNCHANGED",
        "confidentiality_impact": "HIGH", "integrity_impact": "HIGH",
        "availability_impact": "HIGH", "base_severity": severity, "base_score": score,
        "exploitability_score": 3.9, "impact_score": 5.9,
    }


# Multi-version / multi-scorer CVSS:
#   0001 - Primary v3.1 (headline) + Secondary v3.1 (higher, ignored) + Primary v2.0 (older)
#   0002 - Secondary v3.1 only -> has CVSS rows but NO Primary -> headline NULL
#   0003 - no CVSS at all -> headline NULL
_CVSS = [
    _cvss("CVE-2024-0001", "2.0", "Primary", "nvd@nist.gov", "AV:N/AC:L/Au:N/C:C/I:C/A:C", 10.0, "HIGH"),
    _cvss("CVE-2024-0001", "3.1", "Primary", "nvd@nist.gov", "CVSS:3.1/AV:N/.../A", 9.8, "CRITICAL"),
    _cvss("CVE-2024-0001", "3.1", "Secondary", "vendor@x.com", "CVSS:3.1/AV:N/.../B", 9.9, "CRITICAL"),
    _cvss("CVE-2024-0002", "3.1", "Secondary", "vendor@x.com", "CVSS:3.1/AV:L/.../D", 5.4, "MEDIUM", av="LOCAL"),
]


@pytest.fixture
def store_dir(tmp_path):
    d = tmp_path / "processed"
    d.mkdir()
    (d / "cve_store.json").write_text(json.dumps(_CVE), encoding="utf-8")
    (d / "cpe_store.json").write_text(json.dumps(_CPE), encoding="utf-8")
    (d / "cvss_store.json").write_text(json.dumps(_CVSS), encoding="utf-8")
    (d / "cpe_dictionary_store.json").write_text(json.dumps(_CPE_DICT), encoding="utf-8")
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
        "date_dim", "cpe_dim", "cwe_dim", "cvss_dim", "kev_dim",
        "cve_cpe_bridge", "cve_cwe_bridge", "cve_reference_bridge", "cve_cvss_bridge",
        "cve_fact",
    }


def test_cve_fact_has_one_row_per_cve(con):
    # All three CVEs appear, including the one with no CPE and no CVSS.
    assert _scalar(con, "SELECT count(*) FROM cve_fact") == 3
    assert _scalar(con, "SELECT count(*) FROM cve_fact WHERE cve_id = 'CVE-2024-0003'") == 1


def test_headline_is_primary_newest_version(con):
    # 0001: headline = Primary v3.1 (9.8), beating its higher Secondary v3.1 (9.9)
    # and its older Primary v2.0 (10.0).
    row = con.execute(
        "SELECT base_score, base_severity, attack_vector "
        "FROM cve_fact WHERE cve_id = 'CVE-2024-0001'"
    ).fetchone()
    assert row == (9.8, "CRITICAL", "NETWORK")


def test_headline_null_when_no_primary(con):
    # 0002 has a Secondary score but no Primary -> headline is NULL (no fallback).
    assert con.execute(
        "SELECT base_score, base_severity FROM cve_fact WHERE cve_id = 'CVE-2024-0002'"
    ).fetchone() == (None, None)
    # 0003 has no CVSS at all -> also NULL.
    assert con.execute(
        "SELECT base_score, base_severity FROM cve_fact WHERE cve_id = 'CVE-2024-0003'"
    ).fetchone() == (None, None)


def test_aggregates_ignore_missing_scores(con):
    # Only 0001 has a Primary headline; the two NULL rows drop out of the aggregate.
    assert _scalar(con, "SELECT round(avg(base_score), 2) FROM cve_fact") == 9.8
    assert _scalar(con, "SELECT count(base_score) FROM cve_fact") == 1  # headline coverage


def test_cvss_dim_holds_distinct_profiles(con):
    # One row per distinct (version, vector); all four fixture vectors are distinct.
    assert _scalar(con, "SELECT count(*) FROM cvss_dim") == 4
    # Profile fields are carried on the dim.
    row = con.execute(
        "SELECT cvss_version, base_score, base_severity, scope, impact_score "
        "FROM cvss_dim WHERE vector_string = 'CVSS:3.1/AV:N/.../A'"
    ).fetchone()
    assert row == ("3.1", 9.8, "CRITICAL", "UNCHANGED", 5.9)


def test_cve_cvss_bridge_links_all_records(con):
    # Every CVSS record is linked, carrying source_type + source_identifier.
    assert _scalar(con, "SELECT count(*) FROM cve_cvss_bridge") == 4
    assert _scalar(
        con, "SELECT count(*) FROM cve_cvss_bridge WHERE cve_id = 'CVE-2024-0001'"
    ) == 3
    scorers = con.execute(
        "SELECT source_type FROM cve_cvss_bridge WHERE cve_id = 'CVE-2024-0001' "
        "ORDER BY source_type"
    ).fetchall()
    assert [s[0] for s in scorers] == ["Primary", "Primary", "Secondary"]


def test_cvss_key_recomputed_identically(con):
    # The bridge's cvss_key must resolve into cvss_dim (hash recomputed identically).
    orphans = _scalar(
        con,
        "SELECT count(*) FROM cve_cvss_bridge b "
        "LEFT JOIN cvss_dim d USING (cvss_key) WHERE d.cvss_key IS NULL",
    )
    assert orphans == 0


def test_mart_cvss_methodology(con):
    # Version x scorer comparison rows.
    rows = con.execute(
        "SELECT cvss_version, source_type, score_count "
        "FROM cvss_methodology_mart ORDER BY cvss_version, source_type"
    ).fetchall()
    assert rows == [
        ("2.0", "Primary", 1),
        ("3.1", "Primary", 1),
        ("3.1", "Secondary", 2),
    ]


def test_mart_severity_trends(con):
    # Severity/volume over time: one row per (year, month, severity), every CVE
    # counted whether scored or not (NULL severity = unscored volume).
    rows = con.execute(
        "SELECT year, month, base_severity, cve_count "
        "FROM severity_trends_mart ORDER BY year, month, base_severity NULLS FIRST"
    ).fetchall()
    # 0001 is CRITICAL in 2024-01; 0002 unscored in 2024-01; 0003 unscored in 2024-03.
    assert (2024, 1, "CRITICAL", 1) in rows
    assert [r for r in rows if r[1] == 3] == [(2024, 3, None, 1)]
    assert sum(r[3] for r in rows) == 3  # no CVE dropped from the trend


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


def test_cpe_dim_enriched_with_title_and_deprecation(con):
    # cpe_title / is_deprecated are joined on from the persisted dictionary by cpe_key.
    rows = dict(con.execute(
        "SELECT product, cpe_title FROM cpe_dim"
    ).fetchall())
    assert rows == {"syncope": "Apache Syncope", "ubuntu": "Ubuntu Linux"}
    dep = dict(con.execute("SELECT product, is_deprecated FROM cpe_dim").fetchall())
    assert dep == {"syncope": False, "ubuntu": True}


def test_mart_vendor_risk_shape(con):
    cols = [r[1] for r in con.execute("PRAGMA table_info('vendor_risk_mart')").fetchall()]
    assert cols == [
        "vendor", "product", "cpe_title", "is_deprecated",
        "cve_count", "avg_base_score", "max_base_score", "ranged_cve_count",
    ]
    rows = {
        (r[0], r[1]): r
        for r in con.execute("SELECT * FROM vendor_risk_mart").fetchall()
    }
    # apache/syncope: 2 CVEs (0001 scored 9.8, 0002 unscored), no version window.
    assert rows[("apache", "syncope")] == (
        "apache", "syncope", "Apache Syncope", False, 2, 9.8, 9.8, 0,
    )
    # linux/ubuntu: 1 CVE, deprecated, and it pins a version window (the 004 enrichment).
    assert rows[("linux", "ubuntu")] == (
        "linux", "ubuntu", "Ubuntu Linux", True, 1, 9.8, 9.8, 1,
    )


def test_cve_cpe_bridge_carries_version_windows(con):
    # Version windows + is_vulnerable ride on the bridge (the dim stays identity-only).
    row = con.execute(
        "SELECT b.version_start_including, b.version_start_excluding, "
        "b.version_end_including, b.version_end_excluding, b.is_vulnerable "
        "FROM cve_cpe_bridge b JOIN cpe_dim d USING (cpe_key) WHERE d.product = 'ubuntu'"
    ).fetchone()
    assert row == ("20.04", None, None, "22.10", True)
    # A product with no window passes through as NULLs, still flagged vulnerable.
    shared = con.execute(
        "SELECT version_start_including, version_end_excluding, is_vulnerable "
        "FROM cve_cpe_bridge b JOIN cpe_dim d USING (cpe_key) "
        "WHERE d.product = 'syncope' AND b.cve_id = 'CVE-2024-0001'"
    ).fetchone()
    assert shared == (None, None, True)


def test_cwe_dimension_and_bridge(con):
    # CWE-79 is shared across 0001/0002 -> one identity-only dim row, two bridge rows.
    assert _scalar(con, "SELECT count(*) FROM cwe_dim") == 2  # CWE-79, CWE-89
    assert _scalar(con, "SELECT count(*) FROM cve_cwe_bridge") == 3  # 2 + 1 + 0
    assert _scalar(
        con, "SELECT count(*) FROM cve_cwe_bridge WHERE cve_id = 'CVE-2024-0003'"
    ) == 0
    # cwe_dim stays bare cwe_id (no type column).
    cols = [r[1] for r in con.execute("PRAGMA table_info('cwe_dim')").fetchall()]
    assert cols == ["cwe_id"]


def test_cwe_type_passthrough_to_bridge(con):
    # cwe_type (Primary/Secondary) is carried per link row onto the bridge.
    rows = con.execute(
        "SELECT cve_id, cwe_id, cwe_type FROM cve_cwe_bridge ORDER BY cve_id, cwe_id"
    ).fetchall()
    assert rows == [
        ("CVE-2024-0001", "CWE-79", "Primary"),
        ("CVE-2024-0001", "CWE-89", "Secondary"),
        ("CVE-2024-0002", "CWE-79", "Primary"),
    ]


def test_reference_bridge_explodes_urls(con):
    # references become bridge rows, one per url, carrying source + the tags LIST.
    rows = con.execute(
        "SELECT url, source, tags FROM cve_reference_bridge "
        "WHERE cve_id = 'CVE-2024-0001' ORDER BY url"
    ).fetchall()
    assert rows == [
        ("http://example.com/a", "nvd@nist.gov", ["Patch", "Vendor Advisory"]),
        ("http://example.com/b", "cna@vendor.com", ["Exploit"]),
    ]
    # CVEs with no references contribute no bridge rows.
    assert _scalar(con, "SELECT count(*) FROM cve_reference_bridge") == 2
    assert _scalar(
        con, "SELECT count(*) FROM cve_reference_bridge WHERE cve_id = 'CVE-2024-0003'"
    ) == 0


def test_reference_tags_is_a_list_column(con):
    # tags is a DuckDB LIST (VARCHAR[]), not a scalar — queryable element-wise.
    col_type = con.execute(
        "SELECT data_type FROM information_schema.columns "
        "WHERE table_name = 'cve_reference_bridge' AND column_name = 'tags'"
    ).fetchone()[0]
    assert col_type == "VARCHAR[]"
    patched = con.execute(
        "SELECT url FROM cve_reference_bridge WHERE list_contains(tags, 'Patch')"
    ).fetchall()
    assert patched == [("http://example.com/a",)]


def test_reference_flags_and_count_on_fact(con):
    # has_patch_ref / has_exploit_ref / has_vendor_advisory + reference_count are
    # derived from the tags LIST at build time; no-reference CVEs are 0 / FALSE.
    rows = con.execute(
        "SELECT cve_id, reference_count, has_patch_ref, has_exploit_ref, "
        "has_vendor_advisory FROM cve_fact ORDER BY cve_id"
    ).fetchall()
    assert rows == [
        ("CVE-2024-0001", 2, True, True, True),
        ("CVE-2024-0002", 0, False, False, False),
        ("CVE-2024-0003", 0, False, False, False),
    ]


def test_mart_exploitability_shape(con):
    # One row per (attack_vector x is_analyzed x has_exploit_ref x has_patch_ref) with volume.
    cols = [r[1] for r in con.execute("PRAGMA table_info('exploitability_mart')").fetchall()]
    assert cols == [
        "attack_vector", "is_analyzed", "has_exploit_ref", "has_patch_ref",
        "cve_count", "avg_base_score",
    ]
    # 0001 is NETWORK + Exploit + Patch; total volume across rows equals all CVEs.
    assert _scalar(con, "SELECT sum(cve_count) FROM exploitability_mart") == 3
    row = con.execute(
        "SELECT cve_count, is_analyzed FROM exploitability_mart "
        "WHERE attack_vector = 'NETWORK' AND has_exploit_ref AND has_patch_ref"
    ).fetchone()
    assert row == (1, True)  # 0001 is Analyzed
    # 0002 (Awaiting Analysis) and 0003 (Rejected) are untagged because unanalyzed,
    # not because they are patch/exploit-free: is_analyzed keeps them distinguishable.
    assert _scalar(
        con, "SELECT sum(cve_count) FROM exploitability_mart WHERE NOT is_analyzed"
    ) == 2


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


def test_status_and_source_on_fact(con):
    # vuln_status and source_identifier are degenerate attributes on cve_fact.
    rows = dict(con.execute(
        "SELECT cve_id, vuln_status FROM cve_fact"
    ).fetchall())
    assert rows == {
        "CVE-2024-0001": "Analyzed",
        "CVE-2024-0002": "Awaiting Analysis",
        "CVE-2024-0003": "Rejected",
    }
    src = dict(con.execute("SELECT cve_id, source_identifier FROM cve_fact").fetchall())
    assert src == {
        "CVE-2024-0001": "nvd@nist.gov",
        "CVE-2024-0002": "cna@vendor.com",
        "CVE-2024-0003": "nvd@nist.gov",
    }


def test_is_rejected_flag(con):
    # is_rejected is derived from vuln_status; non-rejected (incl. NULL status) is False.
    rows = dict(con.execute("SELECT cve_id, is_rejected FROM cve_fact").fetchall())
    assert rows == {
        "CVE-2024-0001": False,
        "CVE-2024-0002": False,
        "CVE-2024-0003": True,
    }


def test_first_ingested_date_role(con):
    # first_ingested resolves to a third role-playing date key; NULL when unset.
    fi = dict(con.execute(
        "SELECT cve_id, first_ingested_date_key FROM cve_fact"
    ).fetchall())
    assert fi["CVE-2024-0001"] == 20240215
    assert fi["CVE-2024-0002"] == 20240220
    assert fi["CVE-2024-0003"] is None  # no first_ingested -> NULL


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
        ("cve_cvss_bridge", "cve_id", "cve_fact", "cve_id"),
        ("cve_cvss_bridge", "cvss_key", "cvss_dim", "cvss_key"),
        ("cve_fact", "published_date_key", "date_dim", "date_key"),
        ("cve_fact", "last_modified_date_key", "date_dim", "date_key"),
        ("cve_fact", "first_ingested_date_key", "date_dim", "date_key"),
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
    # The two-layer harness builds the marts during the load.
    assert isinstance(MART_VIEWS, list)
    assert "cvss_methodology_mart" in MART_VIEWS
    # Every declared mart exists after the load and re-running is safe.
    for view in MART_VIEWS:
        assert _scalar(con, f"SELECT count(*) FROM {view}") >= 0
    build_marts(con, store_dir)


def test_load_is_idempotent(con, store_dir):
    # kev_dim is a silver-only enrichment table (issue 001); the legacy JSON build here
    # does not produce it, so it is excluded from this JSON-build idempotency check.
    json_tables = [t for t in STAR_TABLES if t != "kev_dim"]
    before = {t: _scalar(con, f"SELECT count(*) FROM {t}") for t in json_tables}
    load_warehouse(con, store_dir)  # full rebuild a second time
    after = {t: _scalar(con, f"SELECT count(*) FROM {t}") for t in json_tables}
    assert before == after


def test_tables_export_is_star_plus_marts():
    assert TABLES == STAR_TABLES + MART_VIEWS


def test_load_tolerates_unenriched_store(tmp_path):
    # The migrated on-disk store before live re-ingestion: the new fields are present
    # but NULL on every record, so read_json_auto infers them as JSON. JSON columns
    # can't be compared to a string or cast to a timestamp directly, so the
    # status/rejected/date-role logic must TRY_CAST them. This reproduces the case
    # that fails without that guard.
    d = tmp_path / "processed"
    d.mkdir()
    (d / "cve_store.json").write_text(json.dumps([
        {"cve_id": "CVE-2024-9000", "descriptions": "legacy",
         "published": "2024-01-01T00:00:00", "last_modified": "2024-01-02T00:00:00",
         # Migrated references: present as {url, source, tags} but source is NULL and
         # tags [] on every row, which read_json_auto infers as JSON / JSON[]; the
         # bridge casts must normalize both to VARCHAR / VARCHAR[].
         "references": [{"url": "http://legacy/x", "source": None, "tags": []}],
         # Migrated cwe: present as {cwe_id, type} but type is NULL until re-ingestion.
         "cwe": [{"cwe_id": "CWE-79", "type": None}],
         "vuln_status": None, "source_identifier": None, "first_ingested": None},
    ]), encoding="utf-8")
    # A CPE store whose version-window + is_vulnerable columns are present but all
    # NULL (also JSON-inferred) — the cve_cpe_bridge must TRY_CAST them too.
    (d / "cpe_store.json").write_text(json.dumps([
        {"cve_id": "CVE-2024-9000", "part": "APPLICATION", "vendor": "x",
         "product": "y", "version": "ANY", "update": "ANY", "edition": "ANY",
         "target_software": "ANY", "target_hardware": "ANY",
         "version_start_including": None, "version_start_excluding": None,
         "version_end_including": None, "version_end_excluding": None,
         "is_vulnerable": None},
    ]), encoding="utf-8")
    (d / "cvss_store.json").write_text(json.dumps(_CVSS), encoding="utf-8")
    # No titles harvested yet: an empty dictionary store ('[]') must still load, with
    # cpe_dim title/deprecation LEFT JOINing to NULL (missing, never a sentinel).
    (d / "cpe_dictionary_store.json").write_text("[]", encoding="utf-8")

    connection = duckdb.connect(":memory:")
    load_warehouse(connection, str(d))  # must not raise

    row = connection.execute(
        "SELECT vuln_status, source_identifier, is_rejected, first_ingested_date_key "
        "FROM cve_fact WHERE cve_id = 'CVE-2024-9000'"
    ).fetchone()
    assert row == (None, None, False, None)
    # All-NULL CPE windows come through as NULL; missing is_vulnerable defaults TRUE.
    cpe = connection.execute(
        "SELECT version_start_including, version_end_excluding, is_vulnerable "
        "FROM cve_cpe_bridge WHERE cve_id = 'CVE-2024-9000'"
    ).fetchone()
    assert cpe == (None, None, True)
    # Migrated cwe with a NULL type loads; cwe_type comes through NULL on the bridge.
    cwe = connection.execute(
        "SELECT cwe_id, cwe_type FROM cve_cwe_bridge WHERE cve_id = 'CVE-2024-9000'"
    ).fetchone()
    assert cwe == ("CWE-79", None)
    # Migrated reference (NULL source, empty tags) loads; tags is an empty LIST and
    # the fact flags default FALSE with reference_count 1.
    ref = connection.execute(
        "SELECT url, source, tags FROM cve_reference_bridge WHERE cve_id = 'CVE-2024-9000'"
    ).fetchone()
    assert ref == ("http://legacy/x", None, [])
    flags = connection.execute(
        "SELECT reference_count, has_patch_ref, has_exploit_ref, has_vendor_advisory "
        "FROM cve_fact WHERE cve_id = 'CVE-2024-9000'"
    ).fetchone()
    assert flags == (1, False, False, False)
    # No dictionary entry -> cpe_dim enrichment is NULL, not a sentinel.
    enrich = connection.execute(
        "SELECT cpe_title, is_deprecated FROM cpe_dim WHERE product = 'y'"
    ).fetchone()
    assert enrich == (None, None)
