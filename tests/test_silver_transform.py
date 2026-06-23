"""Tests for the pure bronze->silver transform (issue 005, slice 1).

Bronze lands raw NVD envelopes verbatim; this stage maps one raw payload into the
typed silver record sets (cve / cpe_match / cvss / reference / cwe) deterministically
and without side effects, and quarantines a malformed payload to a rejects dataset
rather than letting it sink an otherwise-good batch. Everything here is pure data in,
data out — no disk, no network, no clock.
"""

import copy

from src.silver.transform import transform_payload, transform_batch, SILVER_TABLES


def _envelope(cve_id="CVE-2024-0001", *, published="2024-03-15T10:00:00.000",
              last_modified="2024-04-01T12:00:00.000", vuln_status="Analyzed",
              configurations=None, metrics=None, references=None, weaknesses=None):
    """A raw NVD vulnerability envelope, exactly as bronze lands it."""
    return {
        "cve": {
            "id": cve_id,
            "published": published,
            "lastModified": last_modified,
            "vulnStatus": vuln_status,
            "sourceIdentifier": "cna@example.com",
            "descriptions": [{"lang": "en", "value": "A  flaw’s impact."}],
            "references": references if references is not None else [
                {"url": "http://x/patch", "source": "cna@example.com", "tags": ["Patch"]},
            ],
            "weaknesses": weaknesses if weaknesses is not None else [
                {"type": "Primary", "description": [{"lang": "en", "value": "CWE-79"}]},
            ],
            "configurations": configurations if configurations is not None else [
                {"nodes": [{"cpeMatch": [
                    {"vulnerable": True,
                     "criteria": "cpe:2.3:a:acme:web_server:1.0:*:*:*:*:*:*:*",
                     "versionEndExcluding": "2.0"},
                ]}]},
            ],
            "metrics": metrics if metrics is not None else {
                "cvssMetricV31": [{
                    "type": "Primary", "source": "nvd@nist.gov",
                    "cvssData": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N",
                                 "attackVector": "NETWORK", "baseScore": 9.8,
                                 "baseSeverity": "CRITICAL"},
                    "exploitabilityScore": 3.9, "impactScore": 5.9,
                }],
            },
        }
    }


def test_transform_maps_core_cve_fields_and_cleans_description():
    rec = transform_payload(_envelope())
    assert len(rec.cve) == 1
    cve = rec.cve[0]
    assert cve["cve_id"] == "CVE-2024-0001"
    assert cve["published"] == "2024-03-15T10:00:00.000"
    assert cve["last_modified"] == "2024-04-01T12:00:00.000"
    assert cve["vuln_status"] == "Analyzed"
    assert cve["source_identifier"] == "cna@example.com"
    # description is the cleaned english text (collapsed spaces, ASCII-folded quote)
    assert cve["description"] == "A flaw's impact."


def test_cpe_match_preserves_criteria_with_identity_and_version_windows():
    rec = transform_payload(_envelope())
    assert len(rec.cpe_match) == 1
    m = rec.cpe_match[0]
    # raw criteria preserved verbatim
    assert m["criteria"] == "cpe:2.3:a:acme:web_server:1.0:*:*:*:*:*:*:*"
    # normalized identity fields
    assert m["part"] == "APPLICATION"
    assert m["vendor"] == "acme"
    assert m["product"] == "web server"   # underscore -> space per normalizer
    assert m["version"] == "1.0"
    # version window bounds (absent ones are None, never a sentinel)
    assert m["version_end_excluding"] == "2.0"
    assert m["version_start_including"] is None
    assert m["is_vulnerable"] is True


def test_non_vulnerable_cpe_matches_are_dropped():
    cfg = [{"nodes": [{"cpeMatch": [
        {"vulnerable": False, "criteria": "cpe:2.3:a:acme:other:1.0:*:*:*:*:*:*:*"},
    ]}]}]
    rec = transform_payload(_envelope(configurations=cfg))
    assert rec.cpe_match == []


def test_cvss_expands_to_one_row_per_version_and_scorer():
    metrics = {
        "cvssMetricV31": [
            {"type": "Primary", "source": "nvd@nist.gov",
             "cvssData": {"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL"}},
            {"type": "Secondary", "source": "cna@example.com",
             "cvssData": {"version": "3.1", "baseScore": 7.5, "baseSeverity": "HIGH"}},
        ],
        "cvssMetricV2": [
            {"type": "Primary", "source": "nvd@nist.gov", "baseSeverity": "MEDIUM",
             "cvssData": {"version": "2.0", "baseScore": 5.0, "accessVector": "NETWORK"}},
        ],
    }
    rec = transform_payload(_envelope(metrics=metrics))
    assert len(rec.cvss) == 3
    shapes = {(r["cvss_version"], r["source_type"]) for r in rec.cvss}
    assert shapes == {("3.1", "Primary"), ("3.1", "Secondary"), ("2.0", "Primary")}
    v2 = next(r for r in rec.cvss if r["cvss_version"] == "2.0")
    assert v2["attack_vector"] == "NETWORK"  # v2 accessVector folded to canonical
    assert v2["cve_id"] == "CVE-2024-0001"


def test_references_and_cwes_explode_and_skip_invalid():
    refs = [
        {"url": "http://x/patch", "source": "s1", "tags": ["Patch"]},
        {"url": "http://x/exploit", "source": "s2", "tags": ["Exploit"]},
        {"source": "s3", "tags": ["Broken"]},  # no url -> dropped
    ]
    weaknesses = [
        {"type": "Primary", "description": [{"lang": "en", "value": "CWE-79"}]},
        {"type": "Secondary", "description": [{"lang": "en", "value": "CWE-89"}]},
        {"type": "Primary", "description": [{"lang": "en", "value": "NVD-CWE-noinfo"}]},  # not CWE-
    ]
    rec = transform_payload(_envelope(references=refs, weaknesses=weaknesses))
    assert {r["url"] for r in rec.reference} == {"http://x/patch", "http://x/exploit"}
    assert all(r["cve_id"] == "CVE-2024-0001" for r in rec.reference)
    assert {c["cwe_id"] for c in rec.cwe} == {"CWE-79", "CWE-89"}


def test_every_row_is_stamped_with_the_published_month_partition():
    rec = transform_payload(_envelope(published="2024-03-15T10:00:00.000"))
    for table in SILVER_TABLES:
        for row in getattr(rec, table):
            assert row["month"] == "2024-03"


def test_missing_published_partitions_as_unknown():
    rec = transform_payload(_envelope(published=None))
    assert rec.cve[0]["month"] == "unknown"


def test_transform_is_pure_and_does_not_mutate_input():
    env = _envelope()
    snapshot = copy.deepcopy(env)
    a = transform_payload(env)
    b = transform_payload(env)
    assert env == snapshot                      # input untouched
    assert a.cve == b.cve and a.cpe_match == b.cpe_match  # deterministic


# --- quarantine -------------------------------------------------------------------

def test_malformed_payload_is_quarantined_not_raised():
    good = _envelope("CVE-2024-1000")
    bad_no_cve = {"not_cve": {}}
    bad_no_id = {"cve": {"published": "2024-01-01T00:00:00.000"}}

    records, rejects = transform_batch([good, bad_no_cve, bad_no_id])

    # the good record landed
    assert [c["cve_id"] for c in records.cve] == ["CVE-2024-1000"]
    # both malformed payloads were quarantined with a reason + the offending payload
    assert len(rejects) == 2
    assert all("reason" in r and "payload" in r for r in rejects)
    assert rejects[0]["payload"] is bad_no_cve or rejects[1]["payload"] is bad_no_cve


def test_batch_merges_records_from_many_payloads():
    records, rejects = transform_batch([_envelope("CVE-1"), _envelope("CVE-2")])
    assert rejects == []
    assert {c["cve_id"] for c in records.cve} == {"CVE-1", "CVE-2"}
    assert len(records.cpe_match) == 2  # one vulnerable match each
