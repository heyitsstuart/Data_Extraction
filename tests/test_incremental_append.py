import os
import json
import pytest
from ..src.pipeline.run_pipeline import append_new_cve_to_stores
from ..src.config.config import OUTPUT_DIR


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


def test_incremental_append(temp_data_dir, initial_stores, new_cve):
    """Test that a new CVE is appended incrementally"""
    # Backup original OUTPUT_DIR
    original_output_dir = OUTPUT_DIR

    # Temporarily change OUTPUT_DIR to temp directory
    import src.pipeline.run_pipeline as pipeline

    pipeline.OUTPUT_DIR = temp_data_dir

    try:
        # Record initial counts
        initial_cve, initial_cpe = initial_stores
        initial_cve_count = len(initial_cve)
        initial_cpe_count = len(initial_cpe)

        # Append new CVE
        cve_records, cpe_records = append_new_cve_to_stores(new_cve)

        # Verify counts increased by exactly one CVE and its CPEs
        assert len(cve_records) == initial_cve_count + 1
        assert len(cpe_records) == initial_cpe_count + len(
            new_cve["configurations"]["nodes"][0]["cpeMatch"]["cpeItems"]
        )

        # Verify the new CVE was added
        new_cve_in_store = None
        for cve in cve_records:
            if cve["cve_id"] == "CVE-2024-0001":
                new_cve_in_store = cve
                break

        assert new_cve_in_store is not None
        assert new_cve_in_store["description"] == "Incremental test CVE"

        # Verify the new CPEs were added
        new_cpes = [cpe for cpe in cpe_records if cpe.get("vendor") == "example"]
        assert len(new_cpes) == 1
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
