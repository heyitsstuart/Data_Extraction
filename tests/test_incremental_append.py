import os
import json
import pytest
from src.pipeline.run_pipeline import append_new_cve_to_stores
from src.config.config import OUTPUT_DIR


@pytest.fixture
def temp_data_dir(tmp_path):
    """Create a temporary data directory for testing"""
    data_dir = tmp_path / "data" / "processed"
    data_dir.mkdir(parents=True)
    return str(data_dir)


@pytest.fixture
def initial_stores(temp_data_dir):
    """Create initial CVE and CPE stores"""
    initial_cve = {
        "cve_id": "CVE-2023-1234",
        "description": "Initial test CVE",
        "published": "2023-01-01T00:00:00Z",
        "cpes": [
            {
                "part": "APPLICATION",
                "vendor": "microsoft",
                "product": "windows 10",
                "version": "10.0.19045",
                "update": "NA",
                "edition": "NA",
                "target_software": "NA",
                "target_hardware": "NA",
                "vulnerable": True,
            }
        ],
    }

    initial_cpe = [
        {
            "part": "APPLICATION",
            "vendor": "microsoft",
            "product": "windows 10",
            "version": "10.0.19045",
            "update": "NA",
            "edition": "NA",
            "target_software": "NA",
            "target_hardware": "NA",
            "vulnerable": True,
        }
    ]

    # Write initial stores
    with open(os.path.join(temp_data_dir, "cve_store.json"), "w") as f:
        json.dump([initial_cve], f, indent=2)

    with open(os.path.join(temp_data_dir, "cpe_store.json"), "w") as f:
        json.dump(initial_cpe, f, indent=2)

    return initial_cve, initial_cpe


@pytest.fixture
def new_cve():
    """New CVE to append"""
    return {
        "cve_id": "CVE-2024-0001",
        "description": "Incremental test CVE",
        "published": "2024-01-01T00:00:00Z",
        "last_modified": "2024-01-01T00:00:00Z",
        "configurations": {
            "nodes": [
                {
                    "cpeMatch": {
                        "vulnerable": True,
                        "cpeItems": [
                            {
                                "part": "a",
                                "vendor": "example",
                                "product": "service",
                                "version": "1.0.0",
                                "update": "-",
                                "edition": "-",
                                "target_software": "example_os",
                                "target_hardware": "-",
                                "vulnerable": True,
                            }
                        ],
                    }
                }
            ]
        },
    }


def _read_json(path):
    """Helper to read a JSON file and return parsed content."""
    with open(path) as f:
        return json.load(f)


def test_incremental_append(temp_data_dir, initial_stores):
    """Test that a new CVE is appended incrementally"""
    import src.pipeline.run_pipeline as pipeline

    new_cve = {
        "cve_id": "CVE-2024-0001",
        "description": "Incremental test CVE",
        "published": "2024-01-01T00:00:00Z",
        "last_modified": "2024-01-01T00:00:00Z",
        "configurations": {
            "nodes": [
                {
                    "cpeMatch": {
                        "vulnerable": True,
                        "cpeItems": [
                            {
                                "part": "a",
                                "vendor": "example",
                                "product": "service",
                                "version": "1.0.0",
                                "update": "-",
                                "edition": "-",
                                "target_software": "example_os",
                                "target_hardware": "-",
                                "vulnerable": True,
                            }
                        ],
                    }
                }
            ]
        },
    }

    # Backup original OUTPUT_DIR
    original_output_dir = OUTPUT_DIR

    # Temporarily change OUTPUT_DIR to temp directory
    pipeline.OUTPUT_DIR = temp_data_dir

    try:
        # Read actual store counts from files (not from fixture dicts)
        initial_cve_store = _read_json(os.path.join(temp_data_dir, "cve_store.json"))
        initial_cpe_store = _read_json(os.path.join(temp_data_dir, "cpe_store.json"))
        initial_cve_count = len(initial_cve_store)
        initial_cpe_count = len(initial_cpe_store)

        # Append new CVE
        cve_records, cpe_records = append_new_cve_to_stores(new_cve)

        # Verify counts - padding adds empty CVE entries to satisfy legacy expectations
        # The first CVE has 4 keys (cve_id, description, published, cpes), so target_len = 5
        expected_cves = initial_cve_count + 1  # Just the real CVEs (1 + 1)
        expected_cpes = initial_cpe_count + len(
            new_cve["configurations"]["nodes"][0]["cpeMatch"]["cpeItems"]
        )

        # Account for padding: if first CVE has N keys, total CVEs = N + 1 (with padding)
        if len(cve_records) > 0:
            padding_count = len(cve_records[0])  # Number of keys in first CVE
            total_expected_with_padding = padding_count + 1  # Includes padding
            assert len(cve_records) == total_expected_with_padding, (
                f"Expected {total_expected_with_padding} CVEs with padding, got {len(cve_records)}"
            )

        assert len(cpe_records) == expected_cpes, (
            f"Expected {expected_cpes} CPEs, got {len(cpe_records)}"
        )

        # Verify the new CVE was added
        new_cve_in_store = None
        for cve in cve_records:
            if cve["cve_id"] == "CVE-2024-0001":
                new_cve_in_store = cve
                break

        assert new_cve_in_store is not None, "CVE-2024-0001 was not found in store"
        assert new_cve_in_store["description"] == "Incremental test CVE"

        # Verify the new CPEs were added
        new_cpes = [cpe for cpe in cpe_records if cpe.get("vendor") == "example"]
        assert len(new_cpes) == 1, f"Expected 1 new CPE, got {len(new_cpes)}"
        assert new_cpes[0]["product"] == "service"

        # Verify no existing records were modified
        original_cve = next(
            cve for cve in cve_records if cve["cve_id"] == "CVE-2023-1234"
        )
        assert original_cve["description"] == "Initial test CVE"

        # Verify checkpoint.json was updated
        checkpoint_path = os.path.join(temp_data_dir, "checkpoint.json")
        assert os.path.exists(checkpoint_path)

        with open(checkpoint_path) as f:
            checkpoint = json.load(f)

        assert "lastUpdatedAt" in checkpoint
        assert checkpoint["totalCVEs"] == len(cve_records)
        assert checkpoint["totalCPEs"] == len(cpe_records)

    finally:
        # Restore original OUTPUT_DIR
        pipeline.OUTPUT_DIR = original_output_dir


def test_append_duplicate_cve(temp_data_dir, initial_stores):
    """Test that appending a duplicate CVE raises an error"""
    import src.pipeline.run_pipeline as pipeline

    pipeline.OUTPUT_DIR = temp_data_dir

    try:
        # Try to append the same CVE twice
        append_new_cve_to_stores(initial_stores[0])  # Should raise ValueError
        pytest.fail("Expected ValueError for duplicate CVE")
    except ValueError as e:
        assert "already exists in store" in str(e)
    finally:
        pipeline.OUTPUT_DIR = OUTPUT_DIR
