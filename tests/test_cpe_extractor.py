"""Offline tests for the CPE extractor.

``extract_cpes`` returns one record per ``cpeMatch``, combining the CPE criteria
string with its version-window fields and the ``vulnerable`` flag. Non-vulnerable
matches are dropped (the existing rule). No network access required.
"""

from src.transform.cpe_extractor import extract_cpes


def _cve(*matches):
    """Wrap raw cpeMatch dicts in the NVD-v2 configurations shape."""
    return {"configurations": [{"nodes": [{"cpeMatch": list(matches)}]}]}


def test_extract_cpes_captures_version_windows():
    cve = _cve({
        "vulnerable": True,
        "criteria": "cpe:2.3:a:apache:syncope:*:*:*:*:*:*:*:*",
        "versionStartIncluding": "2.0.0",
        "versionEndExcluding": "2.1.12",
    })
    [record] = extract_cpes(cve)
    assert record["criteria"] == "cpe:2.3:a:apache:syncope:*:*:*:*:*:*:*:*"
    assert record["vulnerable"] is True
    assert record["version_start_including"] == "2.0.0"
    assert record["version_end_excluding"] == "2.1.12"
    # Windows that are absent come through as None (never a sentinel).
    assert record["version_start_excluding"] is None
    assert record["version_end_including"] is None


def test_extract_cpes_drops_non_vulnerable():
    # Per the existing rule, a match flagged vulnerable=False is not extracted.
    cve = _cve(
        {"vulnerable": False, "criteria": "cpe:2.3:a:x:y:*:*:*:*:*:*:*:*"},
        {"vulnerable": True, "criteria": "cpe:2.3:a:x:z:*:*:*:*:*:*:*:*"},
    )
    records = extract_cpes(cve)
    assert [r["criteria"] for r in records] == ["cpe:2.3:a:x:z:*:*:*:*:*:*:*:*"]


def test_extract_cpes_defaults_vulnerable_true_when_flag_absent():
    cve = _cve({"criteria": "cpe:2.3:a:x:y:*:*:*:*:*:*:*:*"})
    [record] = extract_cpes(cve)
    assert record["vulnerable"] is True


def test_extract_cpes_empty_when_no_configurations():
    assert extract_cpes({}) == []
