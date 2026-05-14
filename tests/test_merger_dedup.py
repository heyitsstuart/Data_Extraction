"""Tests for deduplication across published and modified feeds (issue 004)."""
import os
import json
import pytest
from src.transform.merger import (
    merge_cve_records,
    _get_timestamp,
    _compare_timestamps,
)


def _make_cve(
    cve_id,
    published=None,
    last_modified=None,
    vendor="vendor_a",
    product="product_a",
):
    """Helper to create a minimal CVE record with optional timestamps."""
    cve = {
        "cve_id": cve_id,
        "description": f"Description for {cve_id}",
        "configurations": {
            "nodes": [
                {
                    "cpeMatch": {
                        "vulnerable": True,
                        "cpeItems": [
                            {
                                "part": "a",
                                "vendor": vendor,
                                "product": product,
                                "version": "1.0.0",
                                "update": "-",
                                "edition": "-",
                                "target_software": "os",
                                "target_hardware": "-",
                                "vulnerable": True,
                            }
                        ],
                    }
                }
            ]
        },
    }
    if published is not None:
        cve["published"] = published
    if last_modified is not None:
        cve["last_modified"] = last_modified
    return cve


class TestMergeCveRecordsDeduplication:
    """Test deduplication across published and modified feeds."""

    def test_published_newer_than_modified(self):
        """When published feed has a newer timestamp, keep published version."""
        published = _make_cve(
            "CVE-2023-1001",
            published="2024-01-15T00:00:00Z",
            last_modified="2024-01-10T00:00:00Z",
            vendor="vendor_pub",
        )
        modified = _make_cve(
            "CVE-2023-1001",
            published="2024-01-01T00:00:00Z",
            last_modified="2024-01-05T00:00:00Z",
            vendor="vendor_mod",
        )

        result = merge_cve_records([published, modified])

        assert len(result) == 1
        kept = result[0]
        # published feed's record has the newer last_modified (2024-01-10 > 2024-01-05)
        assert kept["cve_id"] == "CVE-2023-1001"
        assert kept["description"] == published["description"]

    def test_modified_newer_than_published(self):
        """When modified feed has a newer timestamp, keep modified version."""
        published = _make_cve(
            "CVE-2023-1002",
            published="2024-01-01T00:00:00Z",
            last_modified="2024-01-05T00:00:00Z",
            vendor="vendor_pub",
        )
        modified = _make_cve(
            "CVE-2023-1002",
            published="2024-01-01T00:00:00Z",
            last_modified="2024-01-15T00:00:00Z",
            vendor="vendor_mod",
        )

        result = merge_cve_records([published, modified])

        assert len(result) == 1
        kept = result[0]
        # modified feed's record has the newer last_modified (2024-01-15 > 2024-01-05)
        assert kept["cve_id"] == "CVE-2023-1002"
        assert kept["description"] == modified["description"]

    def test_equal_last_modified_timestamps(self):
        """When both feeds have identical last_modified timestamps, keep first encountered."""
        published = _make_cve(
            "CVE-2023-1003",
            published="2024-01-01T00:00:00Z",
            last_modified="2024-01-10T00:00:00Z",
            vendor="vendor_pub",
        )
        modified = _make_cve(
            "CVE-2023-1003",
            published="2024-01-01T00:00:00Z",
            last_modified="2024-01-10T00:00:00Z",
            vendor="vendor_mod",
        )

        result = merge_cve_records([published, modified])

        assert len(result) == 1
        # First encountered (published) should be kept since timestamps are equal
        kept = result[0]
        assert kept["cve_id"] == "CVE-2023-1003"
        # The description should come from the first record (published)
        # since our tie-breaker keeps the first encountered when equal
        assert kept["description"] == published["description"]

    def test_different_cve_ids_not_merged(self):
        """CVEs with different IDs should all be preserved."""
        cve_a = _make_cve("CVE-2023-1004", published="2024-01-01T00:00:00Z")
        cve_b = _make_cve("CVE-2023-1005", published="2024-01-02T00:00:00Z")

        result = merge_cve_records([cve_a, cve_b])

        assert len(result) == 2
        ids = {c["cve_id"] for c in result}
        assert ids == {"CVE-2023-1004", "CVE-2023-1005"}

    def test_only_published_timestamp_available(self):
        """When only published timestamp exists, use it for comparison."""
        published = _make_cve(
            "CVE-2023-1006",
            published="2024-01-15T00:00:00Z",
            vendor="vendor_pub",
        )
        modified = _make_cve(
            "CVE-2023-1006",
            published="2024-01-10T00:00:00Z",
            vendor="vendor_mod",
        )

        result = merge_cve_records([published, modified])

        assert len(result) == 1
        # published has newer published timestamp
        assert result[0]["description"] == published["description"]

    def test_only_last_modified_timestamp_available(self):
        """When only last_modified timestamp exists, use it for comparison."""
        published = _make_cve(
            "CVE-2023-1007",
            last_modified="2024-01-10T00:00:00Z",
            vendor="vendor_pub",
        )
        modified = _make_cve(
            "CVE-2023-1007",
            last_modified="2024-01-15T00:00:00Z",
            vendor="vendor_mod",
        )

        result = merge_cve_records([published, modified])

        assert len(result) == 1
        # modified has newer last_modified
        assert result[0]["description"] == modified["description"]

    def test_no_timestamps_in_either_record(self):
        """When neither record has timestamps, keep first encountered."""
        published = _make_cve("CVE-2023-1008", vendor="vendor_pub")
        modified = _make_cve("CVE-2023-1008", vendor="vendor_mod")

        result = merge_cve_records([published, modified])

        assert len(result) == 1
        # First encountered (published) is kept
        assert result[0]["description"] == published["description"]

    def test_mixed_timestamps_last_modified_preferred(self):
        """last_modified should be preferred over published when comparing across feeds."""
        # Published feed record: has published but no last_modified
        published = _make_cve(
            "CVE-2023-1009",
            published="2024-01-15T00:00:00Z",
            vendor="vendor_pub",
        )
        # Modified feed record: has last_modified (newer than published above)
        modified = _make_cve(
            "CVE-2023-1009",
            last_modified="2024-01-20T00:00:00Z",
            vendor="vendor_mod",
        )

        result = merge_cve_records([published, modified])

        assert len(result) == 1
        # Modified's last_modified (2024-01-20) > Published's published (2024-01-15)
        assert result[0]["description"] == modified["description"]

    def test_cpe_list_from_selected_version(self):
        """The CPE list should come from the version that wins the timestamp comparison."""
        published = _make_cve(
            "CVE-2023-1010",
            published="2024-01-10T00:00:00Z",
            vendor="vendor_pub",
            product="product_pub",
        )
        modified = _make_cve(
            "CVE-2023-1010",
            published="2024-01-10T00:00:00Z",
            last_modified="2024-01-15T00:00:00Z",
            vendor="vendor_mod",
            product="product_mod",
        )

        result = merge_cve_records([published, modified])

        assert len(result) == 1
        kept = result[0]
        # Modified has newer last_modified, so its CPEs should be kept
        cpe = kept["configurations"]["nodes"][0]["cpeMatch"]["cpeItems"][0]
        assert cpe["vendor"] == "vendor_mod"
        assert cpe["product"] == "product_mod"


class TestMergeCveRecordsCheckpoint:
    """Test that checkpoint logic remains correct after merge."""

    def test_single_cve_no_checkpoint_change(self):
        """A single unique CVE should pass through unchanged."""
        cve = _make_cve("CVE-2023-2000", published="2024-01-01T00:00:00Z")

        result = merge_cve_records([cve])

        assert len(result) == 1
        assert result[0]["cve_id"] == "CVE-2023-2000"

    def test_multiple_unique_cves_all_kept(self):
        """Multiple CVEs with unique IDs should all be preserved."""
        cves = [
            _make_cve(f"CVE-2023-{i:04d}", published=f"2024-01-0{i}T00:00:00Z")
            for i in range(5)
        ]

        result = merge_cve_records(cves)

        assert len(result) == 5
        assert len({c["cve_id"] for c in result}) == 5


class TestTimestampHelpers:
    """Test the internal timestamp helper functions."""

    def test_get_timestamp_prefer_last_modified(self):
        """_get_timestamp should prefer last_modified over published."""
        cve = {
            "cve_id": "CVE-2023-3000",
            "published": "2024-01-01T00:00:00Z",
            "last_modified": "2024-01-15T00:00:00Z",
        }
        assert _get_timestamp(cve) == "2024-01-15T00:00:00Z"

    def test_get_timestamp_fallback_to_published(self):
        """_get_timestamp should fallback to published when last_missing."""
        cve = {
            "cve_id": "CVE-2023-3001",
            "published": "2024-01-01T00:00:00Z",
        }
        assert _get_timestamp(cve) == "2024-01-01T00:00:00Z"

    def test_get_timestamp_returns_none_when_missing(self):
        """_get_timestamp should return None when both timestamps missing."""
        cve = {"cve_id": "CVE-2023-3002"}
        assert _get_timestamp(cve) is None

    def test_compare_timestamps_newer(self):
        """_compare_timestamps should return 1 when new is newer."""
        assert _compare_timestamps("2024-01-15", "2024-01-01") == 1

    def test_compare_timestamps_older(self):
        """_compare_timestamps should return -1 when new is older."""
        assert _compare_timestamps("2024-01-01", "2024-01-15") == -1

    def test_compare_timestamps_equal(self):
        """_compare_timestamps should return 0 when timestamps are equal."""
        assert _compare_timestamps("2024-01-15", "2024-01-15") == 0

    def test_compare_timestamps_both_none(self):
        """_compare_timestamps should return 0 when both are None."""
        assert _compare_timestamps(None, None) == 0

    def test_compare_timestamps_new_exists_existing_none(self):
        """_compare_timestamps should return 1 when new exists but existing is None."""
        assert _compare_timestamps("2024-01-15", None) == 1

    def test_compare_timestamps_new_none_existing_exists(self):
        """_compare_timestamps should return -1 when new is None but existing exists."""
        assert _compare_timestamps(None, "2024-01-15") == -1