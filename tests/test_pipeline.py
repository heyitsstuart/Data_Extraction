"""Offline tests for the pipeline transform helpers.

Covers description normalization (``_clean_description``) and CPE
deduplication (``_build_cpe_records``). No network access required.
"""

import json
import os

import jsonschema
import pytest

from src.extract.cve_api import _clean_description, _transform_cve
from src.pipeline.run_pipeline import (
    _build_cpe_records,
    _build_cve_record,
    _harvest_cpe_titles,
)
from src.store.cpe_dictionary_store import CPEDictionaryStore, to_dictionary_record


def _cve_with_criteria(*criteria):
    """Build a minimal NVD-v2-shaped CVE carrying the given CPE criteria strings."""
    return {
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {"vulnerable": True, "criteria": c} for c in criteria
                        ]
                    }
                ]
            }
        ]
    }


def test_clean_description_folds_unicode_punctuation():
    raw = "Use the “print command”—the user’s cert – fixed in 1.0…"
    assert _clean_description(raw) == 'Use the "print command"-the user\'s cert - fixed in 1.0...'


def test_clean_description_preserves_real_quotes():
    raw = 'The status was "Positively verified" before the check.'
    assert _clean_description(raw) == 'The status was "Positively verified" before the check.'


def test_clean_description_collapses_whitespace():
    assert _clean_description("a\tb\n\nc   d") == "a b c d"


def test_build_cpe_records_dedupes_identical_normalized_rows():
    # Two criteria that differ only in a field the normalizer drops (language)
    # collapse to one row; the distinct version is preserved.
    cve = _cve_with_criteria(
        "cpe:2.3:a:apache:syncope:*:*:*:*:*:*:*:*",
        "cpe:2.3:a:apache:syncope:*:*:*:en:*:*:*:*",
        "cpe:2.3:a:apache:syncope:4.1.0:*:*:*:*:*:*:*",
    )
    records = _build_cpe_records(cve, "CVE-2026-42782")

    assert len(records) == 2
    assert [r["version"] for r in records] == ["ANY", "4.1.0"]
    assert all(r["cve_id"] == "CVE-2026-42782" for r in records)


def test_build_cpe_records_empty_when_no_configurations():
    assert _build_cpe_records({}, "CVE-2026-0001") == []


def test_build_cpe_records_merges_version_windows():
    cve = {
        "configurations": [{"nodes": [{"cpeMatch": [{
            "vulnerable": True,
            "criteria": "cpe:2.3:a:apache:syncope:*:*:*:*:*:*:*:*",
            "versionStartIncluding": "2.0.0",
            "versionEndExcluding": "2.1.12",
        }]}]}]
    }
    [record] = _build_cpe_records(cve, "CVE-2026-42782")
    assert record["product"] == "syncope"  # identity from the criteria
    assert record["version_start_including"] == "2.0.0"
    assert record["version_end_excluding"] == "2.1.12"
    assert record["version_start_excluding"] is None
    assert record["is_vulnerable"] is True


def test_harvest_cpe_titles_only_queries_new_names(tmp_path):
    # A known name is skipped; only the unseen criteria is harvested and persisted.
    store = CPEDictionaryStore(str(tmp_path))
    known = "cpe:2.3:a:apache:syncope:*:*:*:*:*:*:*:*"
    new = "cpe:2.3:a:apache:tomcat:9.0:*:*:*:*:*:*:*"
    store.upsert([to_dictionary_record(known, "Apache Syncope", False)])

    queried = {}

    def fake_harvester(names):
        queried["names"] = list(names)
        return {n: {"title": "Harvested", "deprecated": False} for n in names}

    cve = _cve_with_criteria(known, new)
    written = _harvest_cpe_titles([cve], store, harvester=fake_harvester)

    assert queried["names"] == [new]  # known name not re-queried
    assert [r["cpe_name"] for r in written] == [new]
    assert store.known_names() == {known, new}


def test_harvest_cpe_titles_noop_when_all_known(tmp_path):
    store = CPEDictionaryStore(str(tmp_path))
    name = "cpe:2.3:a:apache:syncope:*:*:*:*:*:*:*:*"
    store.upsert([to_dictionary_record(name, "Apache Syncope", False)])

    def boom(_names):  # must not be called when nothing is new
        raise AssertionError("harvester should not run when all names are known")

    assert _harvest_cpe_titles([_cve_with_criteria(name)], store, harvester=boom) == []


def _nvd_entry(**overrides):
    """A minimal raw NVD API vulnerability entry for _transform_cve."""
    cve = {
        "id": "CVE-2024-1000",
        "published": "2024-01-01T00:00:00",
        "lastModified": "2024-02-01T00:00:00",
        "vulnStatus": "Analyzed",
        "sourceIdentifier": "nvd@nist.gov",
        "descriptions": [{"lang": "en", "value": "a flaw"}],
        "references": [],
        "weaknesses": [],
        "configurations": [],
        "metrics": {},
    }
    cve.update(overrides)
    return {"cve": cve}


def test_transform_cve_retains_vuln_status_and_source_identifier():
    record = _transform_cve(_nvd_entry())
    assert record["vuln_status"] == "Analyzed"
    assert record["source_identifier"] == "nvd@nist.gov"


def test_transform_cve_status_source_absent_is_none():
    # An entry missing the fields yields None rather than KeyError.
    record = _transform_cve(_nvd_entry(vulnStatus=None, sourceIdentifier=None))
    assert record["vuln_status"] is None
    assert record["source_identifier"] is None


def test_transform_cve_maps_weaknesses_to_cwe_type_records():
    # Each English CWE-* description becomes a {cwe_id, type} record carrying the
    # weakness-level assignment confidence; non-CWE values (NVD-CWE-Other) drop.
    record = _transform_cve(_nvd_entry(weaknesses=[
        {"source": "nvd@nist.gov", "type": "Primary",
         "description": [{"lang": "en", "value": "CWE-79"}]},
        {"source": "cna@vendor.com", "type": "Secondary",
         "description": [{"lang": "en", "value": "CWE-89"},
                         {"lang": "en", "value": "NVD-CWE-Other"}]},
    ]))
    assert record["cwe"] == [
        {"cwe_id": "CWE-79", "type": "Primary"},
        {"cwe_id": "CWE-89", "type": "Secondary"},
    ]


def test_transform_cve_no_weaknesses_yields_empty_cwe():
    assert _transform_cve(_nvd_entry(weaknesses=[]))["cwe"] == []


def test_transform_cve_maps_references_to_records():
    # references carry url + source + tags (not bare urls); url-less entries drop.
    record = _transform_cve(_nvd_entry(references=[
        {"url": "http://a/patch", "source": "nvd@nist.gov",
         "tags": ["Patch", "Vendor Advisory"]},
        {"source": "x", "tags": ["Exploit"]},  # no url -> dropped
    ]))
    assert record["references"] == [
        {"url": "http://a/patch", "source": "nvd@nist.gov",
         "tags": ["Patch", "Vendor Advisory"]},
    ]


def test_build_cve_record_carries_status_and_source():
    cve = {
        "cve_id": "CVE-2024-1000",
        "descriptions": "a flaw",
        "published": "2024-01-01T00:00:00",
        "vuln_status": "Analyzed",
        "source_identifier": "nvd@nist.gov",
    }
    record = _build_cve_record(cve)
    assert record["vuln_status"] == "Analyzed"
    assert record["source_identifier"] == "nvd@nist.gov"


def test_build_cve_record_omits_absent_status_and_source():
    record = _build_cve_record(
        {"cve_id": "CVE-2024-1001", "descriptions": "x", "published": "2024-01-01T00:00:00"}
    )
    assert "vuln_status" not in record
    assert "source_identifier" not in record


def _cve_schema():
    base = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    with open(os.path.join(base, "cve_schema.json")) as f:
        return json.load(f)


def test_cve_schema_accepts_status_source_first_ingested():
    # additionalProperties is false, so the enriched record must validate explicitly.
    record = {
        "cve_id": "CVE-2024-1000", "descriptions": "x", "published": "2024-01-01T00:00:00",
        "references": [], "cwe": [],
        "vuln_status": "Analyzed", "source_identifier": "nvd@nist.gov",
        "first_ingested": "2024-06-01T00:00:00+00:00",
    }
    jsonschema.validate(record, _cve_schema())  # must not raise


def test_cve_schema_accepts_cwe_type_records():
    record = {
        "cve_id": "CVE-2024-1000", "descriptions": "x", "published": "2024-01-01T00:00:00",
        "references": [],
        "cwe": [{"cwe_id": "CWE-79", "type": "Primary"},
                {"cwe_id": "CWE-89", "type": None}],
    }
    jsonschema.validate(record, _cve_schema())  # must not raise


def test_cve_schema_rejects_bare_string_cwe():
    record = {
        "cve_id": "CVE-2024-1000", "descriptions": "x", "published": "2024-01-01T00:00:00",
        "references": [], "cwe": ["CWE-79"],  # pre-slice bare-string shape
    }
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(record, _cve_schema())


def test_cve_schema_accepts_reference_records():
    record = {
        "cve_id": "CVE-2024-1000", "descriptions": "x", "published": "2024-01-01T00:00:00",
        "cwe": [],
        "references": [{"url": "http://a", "source": "nvd@nist.gov", "tags": ["Patch"]},
                       {"url": "http://b", "source": None, "tags": []}],
    }
    jsonschema.validate(record, _cve_schema())  # must not raise


def test_cve_schema_rejects_bare_string_reference():
    record = {
        "cve_id": "CVE-2024-1000", "descriptions": "x", "published": "2024-01-01T00:00:00",
        "cwe": [], "references": ["http://a"],  # pre-slice bare-url shape
    }
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(record, _cve_schema())


def _cpe_schema():
    base = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    with open(os.path.join(base, "cpe_schema.json")) as f:
        return json.load(f)


def test_cpe_schema_accepts_version_windows():
    record = {
        "cve_id": "CVE-2024-0001", "part": "APPLICATION", "vendor": "apache",
        "product": "syncope", "version": "ANY", "update": "ANY", "edition": "ANY",
        "target_software": "ANY", "target_hardware": "ANY",
        "version_start_including": "2.0.0", "version_start_excluding": None,
        "version_end_including": None, "version_end_excluding": "2.1.12",
        "is_vulnerable": True,
    }
    jsonschema.validate(record, _cpe_schema())  # must not raise


def test_cpe_schema_rejects_wrong_window_type():
    record = {
        "cve_id": "CVE-2024-0001", "part": "APPLICATION", "vendor": "apache",
        "product": "syncope", "version": "ANY", "update": "ANY", "edition": "ANY",
        "target_software": "ANY", "target_hardware": "ANY",
        "is_vulnerable": "yes",  # must be boolean
    }
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(record, _cpe_schema())


def test_cve_schema_still_accepts_minimal_record():
    record = {
        "cve_id": "CVE-2024-1001", "descriptions": "x", "published": "2024-01-01T00:00:00",
        "references": [], "cwe": [],
    }
    jsonschema.validate(record, _cve_schema())
