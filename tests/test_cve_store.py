import pytest
from src.store.backends import InMemoryBackend
from src.store.cve_store import CVEStore

_EXISTING_CVE = {
    "cve_id": "CVE-2023-1234",
    "description": "x",
    "published": "2023-01-01T00:00:00Z",
}
_EXISTING_CPE = {
    "cve_id": "CVE-2023-1234",
    "part": "APPLICATION",
    "vendor": "microsoft",
    "product": "windows 10",
    "version": "10.0",
    "update": "ANY",
    "edition": "NA",
    "target_software": "NA",
    "target_hardware": "NA",
}


@pytest.fixture
def backend():
    return InMemoryBackend(cves=[_EXISTING_CVE], cpes=[_EXISTING_CPE])


@pytest.fixture
def store(backend):
    return CVEStore(backend), backend


def test_append_new_cve(store):
    s, backend = store
    s.append(
        {"cve_id": "CVE-2024-0001", "description": "new", "published": "2024-01-01T00:00:00Z"},
        [{"cve_id": "CVE-2024-0001", "part": "APPLICATION", "vendor": "example",
          "product": "app", "version": "1.0", "update": "ANY",
          "edition": "NA", "target_software": "NA", "target_hardware": "NA"}],
        None,
    )
    assert len(backend.saved_calls) == 1
    assert any(c["cve_id"] == "CVE-2024-0001" for c in backend.load_cves())


def test_append_duplicate_raises(store):
    s, _ = store
    with pytest.raises(ValueError, match="already exists"):
        s.append(_EXISTING_CVE, [], None)


def test_replace_older_is_noop(store):
    s, backend = store
    stale = {
        "cve_id": "CVE-2023-1234",
        "description": "old",
        "last_modified": "2020-01-01T00:00:00Z",
        "published": "2023-01-01T00:00:00Z",
    }
    s.replace(stale, [], None)
    assert len(backend.saved_calls) == 0


def test_replace_newer_updates(store):
    s, backend = store
    newer = {
        "cve_id": "CVE-2023-1234",
        "description": "updated",
        "last_modified": "2025-01-01T00:00:00Z",
        "published": "2023-01-01T00:00:00Z",
    }
    cves, _, _ = s.replace(newer, [], None)
    assert len(backend.saved_calls) == 1
    assert next(c for c in cves if c["cve_id"] == "CVE-2023-1234")["description"] == "updated"


def test_replace_unknown_appends(store):
    s, backend = store
    s.replace(
        {"cve_id": "CVE-2024-9999", "description": "new", "published": "2024-01-01T00:00:00Z"},
        [],
        None,
    )
    assert len(backend.saved_calls) == 1
    assert any(c["cve_id"] == "CVE-2024-9999" for c in backend.load_cves())


def test_replace_evicts_old_cpes(store):
    s, backend = store
    newer = {
        "cve_id": "CVE-2023-1234",
        "description": "updated",
        "last_modified": "2025-01-01T00:00:00Z",
        "published": "2023-01-01T00:00:00Z",
    }
    new_cpe = {
        "cve_id": "CVE-2023-1234",
        "part": "OPERATING_SYSTEM",
        "vendor": "linux",
        "product": "ubuntu",
        "version": "22.04",
        "update": "ANY",
        "edition": "NA",
        "target_software": "NA",
        "target_hardware": "NA",
    }
    _, cpes, _ = s.replace(newer, [new_cpe], None)
    assert all(c.get("vendor") != "microsoft" for c in cpes)
    assert any(c.get("vendor") == "linux" for c in cpes)


def test_bulk_update_single_save(store):
    s, backend = store
    s.bulk_update([
        ({"cve_id": "CVE-2023-1234", "description": "updated",
          "last_modified": "2025-01-01T00:00:00Z", "published": "2023-01-01T00:00:00Z"}, [], None),
        ({"cve_id": "CVE-2024-9999", "description": "new",
          "published": "2024-01-01T00:00:00Z"}, [], None),
    ])
    assert len(backend.saved_calls) == 1


def test_bulk_update_skips_stale(store):
    s, backend = store
    s.bulk_update([
        ({"cve_id": "CVE-2023-1234", "description": "stale",
          "last_modified": "2020-01-01T00:00:00Z", "published": "2023-01-01T00:00:00Z"}, [], None),
    ])
    cves = backend.load_cves()
    assert next(c for c in cves if c["cve_id"] == "CVE-2023-1234")["description"] == "x"


def test_bulk_update_appends_unknown(store):
    s, backend = store
    s.bulk_update([
        ({"cve_id": "CVE-2025-0001", "description": "brand new",
          "published": "2025-01-01T00:00:00Z"}, [], None),
    ])
    assert any(c["cve_id"] == "CVE-2025-0001" for c in backend.load_cves())


_INGESTED_CVE = {
    "cve_id": "CVE-2023-1234",
    "description": "x",
    "published": "2023-01-01T00:00:00Z",
    "first_ingested": "2023-06-01T00:00:00Z",
}


def test_append_stamps_first_ingested(store):
    s, backend = store
    s.append(
        {"cve_id": "CVE-2024-0001", "description": "new", "published": "2024-01-01T00:00:00Z"},
        [],
        None,
    )
    rec = next(c for c in backend.load_cves() if c["cve_id"] == "CVE-2024-0001")
    assert rec.get("first_ingested")  # set on first append


def test_replace_preserves_first_ingested():
    backend = InMemoryBackend(cves=[dict(_INGESTED_CVE)])
    s = CVEStore(backend)
    s.replace(
        {"cve_id": "CVE-2023-1234", "description": "updated",
         "last_modified": "2025-01-01T00:00:00Z", "published": "2023-01-01T00:00:00Z"},
        [],
        None,
    )
    rec = next(c for c in backend.load_cves() if c["cve_id"] == "CVE-2023-1234")
    assert rec["first_ingested"] == "2023-06-01T00:00:00Z"  # unchanged
    assert rec["description"] == "updated"


def test_bulk_update_preserves_and_stamps_first_ingested():
    backend = InMemoryBackend(cves=[dict(_INGESTED_CVE)])
    s = CVEStore(backend)
    s.bulk_update([
        ({"cve_id": "CVE-2023-1234", "description": "updated",
          "last_modified": "2025-01-01T00:00:00Z", "published": "2023-01-01T00:00:00Z"}, [], None),
        ({"cve_id": "CVE-2024-9999", "description": "new",
          "published": "2024-01-01T00:00:00Z"}, [], None),
    ])
    cves = {c["cve_id"]: c for c in backend.load_cves()}
    assert cves["CVE-2023-1234"]["first_ingested"] == "2023-06-01T00:00:00Z"  # preserved
    assert cves["CVE-2024-9999"].get("first_ingested")  # newly stamped
