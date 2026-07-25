"""Tests for the product-version lookup endpoint (issue 127) — HTTP seam only.

Behaviour is asserted *exclusively* through the in-process FastAPI test client over a
published snapshot fixture (the issue's testing decision); nothing touches app internals
or query text. The fixture is a purpose-built warehouse whose CVEs each carry ONE
affected-version window of a distinct shape, so every boundary rule the endpoint must
evaluate has a dedicated product to probe:

* ``acme/alpha`` — ``[1.0, 2.0)``  (start-including + end-excluding)
* ``acme/beta``  — ``(1.0, 2.0]``  (start-excluding + end-including)
* ``acme/gamma`` — pinned ``3.1.4`` (no range bounds at all)
* ``acme/delta`` — ``>= 5.0``      (open-ended above)
* ``acme/epsilon`` — ``< 10.0``    (open-ended below)
* ``acme/zeta``  — ``ANY`` version, no range (whole product affected)
* ``acme/eta``   — ``[1.9, 1.10]`` (numeric-aware: 1.10 > 1.9, not string order)

Signals ride along from the folded warehouse: ``alpha``'s CVE is CRITICAL, KEV, EPSS,
and patched, while the others stay unenriched so the kept-NULL signal cohort is asserted.
"""

import pytest
from fastapi.testclient import TestClient

from src.load.run_load import run_from_silver
from src.publish.snapshot import publish_snapshot
from src.serve.app import create_app
from src.silver.cpe_dictionary import write_cpe_dictionary
from src.silver.cwe_catalog import write_cwe_catalog
from src.silver.epss import write_epss
from src.silver.kev import write_kev
from src.silver.legacy_union import transform_legacy_records
from src.silver.writer import write_silver


def _cve(cve_id, *, references=None):
    return {
        "cve_id": cve_id, "descriptions": f"desc {cve_id}",
        "published": "2024-01-01T00:00:00", "vuln_status": "Analyzed",
        "source_identifier": "nvd@nist.gov", "references": references or [], "cwe": [],
    }


_IDENTITY = {"update": "ANY", "edition": "ANY",
             "target_software": "ANY", "target_hardware": "ANY"}


def _cpe(cve_id, product, *, version="ANY", si=None, se=None, ei=None, ee=None):
    """One legacy cpe_store row for vendor ``acme`` carrying a single version window."""
    return {
        "cve_id": cve_id, "part": "APPLICATION", "vendor": "acme", "product": product,
        "version": version, **_IDENTITY,
        "version_start_including": si, "version_start_excluding": se,
        "version_end_including": ei, "version_end_excluding": ee, "is_vulnerable": True,
    }


def _cvss(cve_id):
    return {
        "cve_id": cve_id, "cvss_version": "3.1", "source_type": "Primary",
        "source_identifier": "nvd@nist.gov", "vector_string": "CVSS:3.1/AV:N",
        "attack_vector": "NETWORK", "attack_complexity": "LOW",
        "privileges_required": "NONE", "user_interaction": "NONE", "scope": "UNCHANGED",
        "confidentiality_impact": "HIGH", "integrity_impact": "HIGH",
        "availability_impact": "HIGH", "base_severity": "CRITICAL", "base_score": 9.8,
        "exploitability_score": 3.9, "impact_score": 5.9,
    }


# One CVE per product, each with a distinctly-shaped window. ALPHA carries a Patch
# reference (has_patch_ref) and gets folded CVSS/KEV/EPSS; the rest stay unenriched.
# THETA/IOTA both affect "acme corp"/"big server" — a vendor AND product stored with
# spaces (the display form the silver normalizer derives from CPE underscores), giving
# the underscore-fold tests their target and the suggest tests a two-CVE product to rank.
_CVE = [
    _cve("CVE-2024-0ALPHA", references=[
        {"url": "http://x/p", "source": "nvd@nist.gov", "tags": ["Patch"]}]),
    _cve("CVE-2024-00BETA"), _cve("CVE-2024-GAMMA"), _cve("CVE-2024-DELTA"),
    _cve("CVE-2024-EPSIL"), _cve("CVE-2024-00ZETA"), _cve("CVE-2024-000ETA"),
    _cve("CVE-2024-THETA"), _cve("CVE-2024-0IOTA"),
]


def _spaced_cpe(cve_id, *, si=None):
    row = _cpe(cve_id, "big server", si=si)
    return {**row, "vendor": "acme corp"}


_CPE = [
    _cpe("CVE-2024-0ALPHA", "alpha", si="1.0", ee="2.0"),
    _cpe("CVE-2024-00BETA", "beta", se="1.0", ei="2.0"),
    _cpe("CVE-2024-GAMMA", "gamma", version="3.1.4"),
    _cpe("CVE-2024-DELTA", "delta", si="5.0"),
    _cpe("CVE-2024-EPSIL", "epsilon", ee="10.0"),
    _cpe("CVE-2024-00ZETA", "zeta"),                       # version ANY, no range
    _cpe("CVE-2024-000ETA", "eta", si="1.9", ei="1.10"),
    _spaced_cpe("CVE-2024-THETA", si="1.0"),
    _spaced_cpe("CVE-2024-0IOTA"),                         # version ANY, no range
]

_CPE_DICT = [
    {"cpe_name": "cpe:2.3:a:acme:alpha:*:*:*:*:*:*:*:*", "part": "APPLICATION",
     "vendor": "acme", "product": "alpha", "version": "ANY", **_IDENTITY,
     "title": "Acme Alpha", "is_deprecated": False},
]

_CVSS = [_cvss("CVE-2024-0ALPHA")]
_KEV = [{
    "cve_id": "CVE-2024-0ALPHA", "vendor_project": "Acme", "product": "Alpha",
    "vulnerability_name": "Acme Alpha RCE", "date_added": "2024-02-10",
    "short_description": "RCE.", "required_action": "Patch.",
    "due_date": "2020-01-01", "known_ransomware_use": True,
}]
_EPSS = [{"cve_id": "CVE-2024-0ALPHA", "epss_score": 0.5,
          "epss_percentile": 0.9, "score_date": "2024-03-15"}]


@pytest.fixture(scope="module")
def serve_root(tmp_path_factory):
    tmp_path = tmp_path_factory.mktemp("products")
    silver = tmp_path / "silver"
    write_silver(transform_legacy_records(_CVE, _CPE, _CVSS), silver_root=str(silver))
    write_cpe_dictionary(_CPE_DICT, silver_root=str(silver))
    write_kev(_KEV, silver_root=str(silver))
    write_epss(_EPSS, silver_root=str(silver))
    write_cwe_catalog([], silver_root=str(silver))
    db = tmp_path / "warehouse.duckdb"
    run_from_silver(silver_dir=str(silver), db_path=str(db))
    root = str(tmp_path / "serve")
    publish_snapshot(warehouse_path=db.as_posix(), serve_root=root)
    return root


@pytest.fixture
def client(serve_root):
    with TestClient(create_app(serve_root)) as c:
        yield c


def _lookup(client, product, version=None, vendor="acme"):
    params = {"vendor": vendor, "product": product}
    if version is not None:
        params["version"] = version
    r = client.get("/products/lookup", params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _cve_ids(client, product, version=None, **kw):
    return sorted(i["cve_id"] for i in _lookup(client, product, version, **kw)["items"])


# --- no version supplied: every affecting CVE for the product --------------------------

def test_lookup_without_version_returns_all_windows_for_the_product(client):
    body = _lookup(client, "alpha")
    assert body["vendor"] == "acme"
    assert body["product"] == "alpha"
    assert body["version"] is None
    assert [i["cve_id"] for i in body["items"]] == ["CVE-2024-0ALPHA"]
    # The window bounds ride along verbatim (null-not-sentinel for the absent start-excl).
    row = body["items"][0]
    assert row["version_start_including"] == "1.0"
    assert row["version_end_excluding"] == "2.0"
    assert row["version_start_excluding"] is None
    assert row["version_end_including"] is None


def test_lookup_carries_the_folded_signals(client):
    row = _lookup(client, "alpha")["items"][0]
    assert row["base_severity"] == "CRITICAL"
    assert row["base_score"] == 9.8
    assert row["is_kev"] is True
    assert row["epss_score"] == pytest.approx(0.5)
    assert row["has_patch_ref"] is True
    assert row["cpe_title"] == "Acme Alpha"


def test_unenriched_product_keeps_null_signals(client):
    # gamma's CVE has no CVSS / KEV / EPSS / patch ref: the coverage gap survives as JSON
    # null / false, the row is never dropped.
    row = _lookup(client, "gamma")["items"][0]
    assert row["base_severity"] is None
    assert row["base_score"] is None
    assert row["is_kev"] is False
    assert row["epss_score"] is None
    assert row["has_patch_ref"] is False


# --- start-including + end-excluding:  [1.0, 2.0) --------------------------------------

def test_start_including_bound_is_inclusive(client):
    assert _cve_ids(client, "alpha", "1.0") == ["CVE-2024-0ALPHA"]   # == start: in
    assert _cve_ids(client, "alpha", "0.9") == []                     # below start: out


def test_end_excluding_bound_is_exclusive(client):
    assert _cve_ids(client, "alpha", "1.9.9") == ["CVE-2024-0ALPHA"]  # inside: in
    assert _cve_ids(client, "alpha", "2.0") == []                     # == end (excl): out


# --- start-excluding + end-including:  (1.0, 2.0] --------------------------------------

def test_start_excluding_bound_is_exclusive(client):
    assert _cve_ids(client, "beta", "1.0") == []                      # == start (excl): out
    assert _cve_ids(client, "beta", "1.0.1") == ["CVE-2024-00BETA"]   # just above: in


def test_end_including_bound_is_inclusive(client):
    assert _cve_ids(client, "beta", "2.0") == ["CVE-2024-00BETA"]     # == end: in
    assert _cve_ids(client, "beta", "2.0.1") == []                    # above end: out


# --- single-pinned version (no range bounds) ------------------------------------------

def test_pinned_version_matches_only_the_exact_version(client):
    assert _cve_ids(client, "gamma", "3.1.4") == ["CVE-2024-GAMMA"]
    assert _cve_ids(client, "gamma", "3.1.5") == []
    assert _cve_ids(client, "gamma", "3.1") == []


# --- open-ended windows ---------------------------------------------------------------

def test_open_ended_above_covers_everything_from_the_start(client):
    assert _cve_ids(client, "delta", "5.0") == ["CVE-2024-DELTA"]     # == start: in
    assert _cve_ids(client, "delta", "4.9") == []                     # below: out
    assert _cve_ids(client, "delta", "99.0") == ["CVE-2024-DELTA"]    # far above: in


def test_open_ended_below_covers_everything_under_the_end(client):
    assert _cve_ids(client, "epsilon", "9.9") == ["CVE-2024-EPSIL"]   # below end: in
    assert _cve_ids(client, "epsilon", "0.1") == ["CVE-2024-EPSIL"]   # far below: in
    assert _cve_ids(client, "epsilon", "10.0") == []                  # == end (excl): out


# --- ANY-version product (whole product affected) -------------------------------------

def test_any_version_product_matches_any_supplied_version(client):
    assert _cve_ids(client, "zeta", "1.2.3") == ["CVE-2024-00ZETA"]
    assert _cve_ids(client, "zeta", "999") == ["CVE-2024-00ZETA"]
    # And with no version supplied it is likewise returned.
    assert _cve_ids(client, "zeta") == ["CVE-2024-00ZETA"]


# --- numeric-aware comparison (1.10 > 1.9, not string order) --------------------------

def test_version_comparison_is_numeric_not_lexicographic(client):
    # eta is [1.9, 1.10]. String order would put "1.10" < "1.9" and wrongly exclude it.
    assert _cve_ids(client, "eta", "1.10") == ["CVE-2024-000ETA"]     # == end: in
    assert _cve_ids(client, "eta", "1.9") == ["CVE-2024-000ETA"]      # == start: in
    assert _cve_ids(client, "eta", "1.2") == []                       # below start: out
    assert _cve_ids(client, "eta", "1.11") == []                      # above end: out


# --- vendor/product matching ----------------------------------------------------------

def test_lookup_is_case_insensitive_on_vendor_and_product(client):
    assert _cve_ids(client, "ALPHA", "1.5", vendor="ACME") == ["CVE-2024-0ALPHA"]


def test_lookup_treats_underscores_and_spaces_as_equal(client):
    # The mart stores the display form ("big server"); real CPE tokens write underscores
    # ("big_server"). Both forms — on vendor AND product — must return identical results,
    # so a pasted CPE-style name never reads as "not affected" (issue 138).
    expected = ["CVE-2024-0IOTA", "CVE-2024-THETA"]
    assert _cve_ids(client, "big server", vendor="acme corp") == expected
    assert _cve_ids(client, "big_server", vendor="acme_corp") == expected
    assert _cve_ids(client, "BIG_SERVER", vendor="ACME_CORP") == expected  # fold + case
    # The echoed identifiers stay exactly as the caller sent them.
    assert _lookup(client, "big_server", vendor="acme_corp")["product"] == "big_server"


def test_lookup_fold_does_not_extend_to_other_punctuation(client):
    # Only '_' <-> ' ' are equal; a hyphenated form is a different name and must miss
    # rather than fuzzily match.
    assert _cve_ids(client, "big-server", vendor="acme corp") == []


def test_unknown_product_is_an_empty_result_not_an_error(client):
    body = _lookup(client, "nonesuch")
    assert body["items"] == []


def test_empty_version_is_treated_as_no_version(client):
    # An unfilled version box (empty string) must not silently exclude every pinned/ranged
    # row — it means "no version", so gamma's pinned CVE is still returned.
    body = _lookup(client, "gamma", version="")
    assert body["version"] is None
    assert [i["cve_id"] for i in body["items"]] == ["CVE-2024-GAMMA"]


# --- serialization / cache contract ---------------------------------------------------

def test_response_carries_the_snapshot_etag_and_revalidates_to_304(client):
    health = client.get("/health")
    # The API-wide validator the middleware stamps — the snapshot id *and* the build id
    # (issue 171) — read off a response rather than rebuilt from the snapshot id here.
    etag = health.headers["ETag"]
    assert health.json()["snapshot_id"] in etag
    r = client.get("/products/lookup", params={"vendor": "acme", "product": "alpha"})
    assert r.headers["ETag"] == etag
    assert r.headers["Cache-Control"] == "public, no-cache"
    assert client.get("/products/lookup",
                      params={"vendor": "acme", "product": "alpha"},
                      headers={"If-None-Match": etag}).status_code == 304


def test_endpoint_503s_until_a_snapshot_is_published(tmp_path):
    with TestClient(create_app(str(tmp_path / "empty"))) as c:
        assert c.get("/products/lookup",
                     params={"vendor": "acme", "product": "alpha"}).status_code == 503


# --- /products/suggest (issue 138) ------------------------------------------------------
# Autocomplete over product_index_mart: case-insensitive, underscore-folded substring on
# vendor or product, ranked by cve_count descending. Asserted through HTTP only.

def _suggest(client, q, **params):
    r = client.get("/products/suggest", params={"q": q, **params})
    assert r.status_code == 200, r.text
    return r.json()


def test_suggest_matches_product_substring_with_counts(client):
    body = _suggest(client, "alph")
    assert body["q"] == "alph"
    assert body["items"] == [
        {"vendor": "acme", "product": "alpha", "cve_count": 1, "kev_cve_count": 1}]


def test_suggest_matches_vendor_substring_too(client):
    # "corp" appears only in the vendor; the product rides along.
    items = _suggest(client, "corp")["items"]
    assert items == [{"vendor": "acme corp", "product": "big server",
                      "cve_count": 2, "kev_cve_count": 0}]


def test_suggest_query_is_case_insensitive_and_underscore_folded(client):
    # A CPE-style query token finds the space-stored name.
    for q in ("big_serv", "BIG SERV", "Big_Serv"):
        assert [i["product"] for i in _suggest(client, q)["items"]] == ["big server"], q


def test_suggest_ranks_by_cve_count_descending(client):
    # "e" hits many products; "big server" (2 CVEs) must come before the 1-CVE ones.
    items = _suggest(client, "e")["items"]
    assert items[0]["product"] == "big server"
    assert items[0]["cve_count"] == 2
    counts = [i["cve_count"] for i in items]
    assert counts == sorted(counts, reverse=True)


def test_suggest_limit_caps_results_and_rejects_oversize(client):
    assert len(_suggest(client, "e", limit=2)["items"]) == 2
    assert client.get("/products/suggest",
                      params={"q": "e", "limit": 500}).status_code == 422


def test_suggest_like_wildcards_are_matched_literally(client):
    # '%' in the query is a literal character, not a wildcard: it matches nothing here
    # rather than everything.
    assert _suggest(client, "%")["items"] == []


def test_suggest_requires_q(client):
    assert client.get("/products/suggest").status_code == 422


def test_suggest_unknown_text_is_an_empty_result_not_an_error(client):
    assert _suggest(client, "nonesuch")["items"] == []


def test_suggest_carries_the_snapshot_etag(client):
    r = client.get("/products/suggest", params={"q": "alph"})
    assert r.headers["ETag"] == client.get("/health").headers["ETag"]
    assert r.headers["Cache-Control"] == "public, no-cache"


def test_suggest_503s_until_a_snapshot_is_published(tmp_path):
    with TestClient(create_app(str(tmp_path / "empty2"))) as c:
        assert c.get("/products/suggest", params={"q": "a"}).status_code == 503
