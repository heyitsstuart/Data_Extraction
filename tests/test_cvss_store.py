"""CVEStore now stores CVSS as multiple records per CVE (one per version x scorer).

Asserts that a list of CVSS records is appended as-is and that a strictly-newer
replacement evicts all of a CVE's prior CVSS rows before adding the new set.
"""

import pytest

from src.store.backends import InMemoryBackend
from src.store.cve_store import CVEStore

_CVE = {"cve_id": "CVE-2023-1234", "descriptions": "x", "published": "2023-01-01T00:00:00Z"}


def _cvss(version, scorer, score):
    return {"cve_id": "CVE-2023-1234", "cvss_version": version,
            "source_type": scorer, "base_score": score,
            "vector_string": f"V:{version}/{scorer}"}


@pytest.fixture
def store():
    backend = InMemoryBackend()
    return CVEStore(backend), backend


def test_append_stores_multiple_cvss_records(store):
    s, backend = store
    _, _, cvsss = s.append(_CVE, [], [_cvss("3.1", "Primary", 9.8), _cvss("2.0", "Primary", 10.0)])
    assert len(cvsss) == 2
    assert {c["cvss_version"] for c in cvsss} == {"3.1", "2.0"}


def test_append_empty_cvss_list_stores_nothing(store):
    s, backend = store
    _, _, cvsss = s.append(_CVE, [], [])
    assert cvsss == []


def test_replace_newer_evicts_all_prior_cvss(store):
    s, backend = store
    s.append(_CVE, [], [_cvss("3.1", "Primary", 9.8), _cvss("3.1", "Secondary", 5.0)])
    newer = {**_CVE, "last_modified": "2025-01-01T00:00:00Z"}
    _, _, cvsss = s.replace(newer, [], [_cvss("4.0", "Primary", 7.1)])
    # The two old rows are gone; only the new single row remains.
    assert len(cvsss) == 1
    assert cvsss[0]["cvss_version"] == "4.0"


def test_replace_older_leaves_cvss_untouched(store):
    s, backend = store
    s.append(_CVE, [], [_cvss("3.1", "Primary", 9.8)])
    older = {**_CVE, "last_modified": "2020-01-01T00:00:00Z"}
    _, _, cvsss = s.replace(older, [], [_cvss("4.0", "Primary", 7.1)])
    assert len(cvsss) == 1
    assert cvsss[0]["cvss_version"] == "3.1"


def test_bulk_update_replaces_cvss_set_for_newer(store):
    s, backend = store
    s.append(_CVE, [], [_cvss("3.1", "Primary", 9.8), _cvss("2.0", "Secondary", 4.0)])
    newer = {**_CVE, "last_modified": "2025-01-01T00:00:00Z"}
    _, _, cvsss = s.bulk_update([(newer, [], [_cvss("3.1", "Primary", 6.0)])])
    assert [c["cvss_version"] for c in cvsss] == ["3.1"]
    assert cvsss[0]["base_score"] == 6.0
