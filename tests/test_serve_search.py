"""Tests for the full-text search endpoint (issue 125) — HTTP seam only.

Behaviour is asserted exclusively through the in-process FastAPI test client over a
published snapshot fixture; nothing touches app internals. The endpoint queries the FTS
index the publish step builds into the snapshot's serve warehouse (issue 125), so no index
is built at request time.

The shared loader fixture's descriptions are English stopwords ("first"/"second"/...), which
DuckDB's default stopword filter strips — so this fixture gives the three CVEs realistic
content-word descriptions and searches those. Signals (CWE/vendor/KEV) still come from the
shared CPE/CVSS/KEV fixtures keyed by cve_id, so a search hit carries the same columns —
serialized the same way — as a /cves list row.
"""

import copy

import pytest
from fastapi.testclient import TestClient

from src.load.run_load import run_from_silver
from src.publish.snapshot import publish_snapshot
from src.serve.admission import Admission
from src.serve.app import create_app
from src.silver.cpe_dictionary import write_cpe_dictionary
from src.silver.cwe_catalog import write_cwe_catalog
from src.silver.epss import write_epss
from src.silver.kev import write_kev
from src.silver.legacy_union import transform_legacy_records
from src.silver.writer import write_silver

from tests.test_load_warehouse import _CVE, _CPE, _CVSS, _CPE_DICT

_KEV = [{
    "cve_id": "CVE-2024-0001", "vendor_project": "Apache", "product": "Syncope",
    "vulnerability_name": "Apache Syncope RCE", "date_added": "2024-02-10",
    "short_description": "RCE.", "required_action": "Patch.",
    "due_date": "2020-01-01", "known_ransomware_use": True,
}]
_EPSS = [{"cve_id": "CVE-2024-0001", "epss_score": 0.97531,
          "epss_percentile": 0.99012, "score_date": "2024-03-15"}]

# The three CVEs given searchable, content-word descriptions (the shared fixture's
# first/second/third are stopwords). apache appears twice in 0001 and once in 0002, so a
# search for "apache" must rank 0001 above 0002.
_CVE_SEARCH = copy.deepcopy(_CVE)
_CVE_SEARCH[0]["descriptions"] = "Remote code execution in Apache Syncope lets an attacker run apache commands"
_CVE_SEARCH[1]["descriptions"] = "SQL injection in the Apache login form"
_CVE_SEARCH[2]["descriptions"] = "Local privilege escalation via a crafted payload"


@pytest.fixture
def serve_root(tmp_path):
    silver = tmp_path / "silver"
    write_silver(transform_legacy_records(_CVE_SEARCH, _CPE, _CVSS), silver_root=str(silver))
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


def _ids(body):
    return [item["cve_id"] for item in body["items"]]


def test_search_finds_cves_by_description_word(client):
    assert _ids(client.get("/search", params={"q": "injection"}).json()) == ["CVE-2024-0002"]
    assert _ids(client.get("/search", params={"q": "escalation"}).json()) == ["CVE-2024-0003"]
    # Stemming: "syncope" -> matches the tokenized description.
    assert _ids(client.get("/search", params={"q": "syncope"}).json()) == ["CVE-2024-0001"]


def test_search_ranks_by_relevance(client):
    body = client.get("/search", params={"q": "apache"}).json()
    # Both mention apache; 0001 mentions it more, so it ranks first.
    assert set(_ids(body)) == {"CVE-2024-0001", "CVE-2024-0002"}
    assert _ids(body)[0] == "CVE-2024-0001"


def test_search_miss_returns_empty_not_error(client):
    r = client.get("/search", params={"q": "cryptographynonsensetoken"})
    assert r.status_code == 200
    assert r.json()["items"] == []


def test_search_blank_query_returns_empty(client):
    assert client.get("/search", params={"q": "   "}).json()["items"] == []


def test_search_respects_limit(client):
    body = client.get("/search", params={"q": "apache", "limit": 1}).json()
    assert _ids(body) == ["CVE-2024-0001"]


def test_search_rows_match_list_serialization(client):
    row = client.get("/search", params={"q": "syncope"}).json()["items"][0]
    # Same row shape and serialization as /cves: full catalog columns, LIST -> JSON array.
    assert row["cve_id"] == "CVE-2024-0001"
    assert row["base_severity"] == "CRITICAL"
    assert row["is_kev"] is True
    assert row["cwe_ids"] == ["CWE-79", "CWE-89"]
    # issue 147: search rows carry the ready-made ISO date beside the key, like list rows.
    assert row["published_date"] == "2024-01-01"
    assert row["published_date_key"] == 20240101
    assert row["top_vendors"] == ["apache", "linux"]


def test_search_carries_snapshot_etag(client):
    r = client.get("/search", params={"q": "injection"})
    assert r.headers["etag"]  # the snapshot-id ETag the skeleton stamps on every response


def test_search_503_until_a_snapshot_is_published(tmp_path):
    with TestClient(create_app(str(tmp_path / "empty"))) as c:
        assert c.get("/search", params={"q": "anything"}).status_code == 503


# --- admission control (issue 181) ----------------------------------------------------

def test_search_sheds_load_with_a_retryable_503_when_every_slot_is_busy(serve_root):
    """Over capacity, search refuses *visibly* rather than queueing until the box stops.

    /search is the one endpoint whose cost is not proportional to its output (~0.5-1.5s of
    CPU whatever ?limit= says), and varying `q` defeats the edge cache, so a public caller
    can spend the origin's CPU at will. The bound is on concurrency; this asserts what a
    caller sees when it binds.
    """
    admission = Admission(limit=1, wait=0)
    app = create_app(serve_root, admission=admission)

    with TestClient(app) as c:
        # Occupy the only slot, as an in-flight search would. The endpoint runs in the
        # threadpool, so it contends with this holder for real.
        with admission.admit() as held:
            assert held is True
            r = c.get("/search", params={"q": "injection"})

    assert r.status_code == 503
    # Retryable, and says so: a bare 503 is indistinguishable from the no-snapshot 503.
    assert r.headers["retry-after"]
    assert int(r.headers["retry-after"]) >= 1
    assert r.json()["status"] == "search_busy"


def test_shed_search_is_distinguishable_from_an_unpublished_snapshot(serve_root, tmp_path):
    """Both are 503s and a client must be able to tell them apart: one clears by retrying
    in a moment, the other not until a snapshot exists."""
    admission = Admission(limit=1, wait=0)
    with TestClient(create_app(serve_root, admission=admission)) as c:
        with admission.admit():
            busy = c.get("/search", params={"q": "injection"})
    with TestClient(create_app(str(tmp_path / "empty"))) as c:
        unpublished = c.get("/search", params={"q": "injection"})

    assert busy.status_code == unpublished.status_code == 503
    assert busy.json()["status"] != unpublished.json()["status"]
    assert "retry-after" not in unpublished.headers


def test_search_serves_normally_while_capacity_remains(serve_root):
    """The bound must not cost anything when the box is not busy — the ordinary case."""
    with TestClient(create_app(serve_root, admission=Admission(limit=2, wait=0))) as c:
        r = c.get("/search", params={"q": "injection"})
    assert r.status_code == 200
    assert _ids(r.json()) == ["CVE-2024-0002"]


def test_a_shed_search_frees_its_slot_for_the_next_caller(serve_root):
    """A refusal must not consume the capacity it was refused for, or one burst would leave
    search permanently unavailable."""
    admission = Admission(limit=1, wait=0)
    with TestClient(create_app(serve_root, admission=admission)) as c:
        with admission.admit():
            assert c.get("/search", params={"q": "injection"}).status_code == 503
        # Holder released; the endpoint gets the slot back.
        assert c.get("/search", params={"q": "injection"}).status_code == 200
