import os
import json
import pytest
from src.pipeline.run_pipeline import replace_modified_cve
from src.config.config import OUTPUT_DIR


@pytest.fixture
def temp_data_dir(tmp_path):
    """Create a temporary data directory for testing"""
    data_dir = tmp_path / "data" / "processed"
    data_dir.mkdir(parents=True)
    return str(data_dir)


@pytest.fixture
def initial_cve_store(temp_data_dir):
    """Create initial CVE store with a CVE that will be modified"""
    initial_cve = {
        "cve_id": "CVE-2023-1234",
        "description": "Original vulnerability description",
        "published": "2023-01-01T00:00:00Z",
        "cpes": [
            {
                "part": "APPLICATION",
                "vendor": "microsoft",
                "product": "windows_10",
                "version": "10.0.19045",
                "update": "NA",
                "edition": "NA",
                "target_software": "NA",
                "target_hardware": "NA",
                "vulnerable": True,
            }
        ],
    }

    # Write initial store
    with open(os.path.join(temp_data_dir, "cve_store.json"), "w") as f:
        json.dump([initial_cve], f, indent=2)

    return [initial_cve]


@pytest.fixture
def initial_cpe_store(temp_data_dir):
    """Create initial CPE store"""
    initial_cpe = [
        {
            "cve_id": "CVE-2023-1234",
            "part": "APPLICATION",
            "vendor": "microsoft",
            "product": "windows_10",
            "version": "10.0.19045",
            "update": "NA",
            "edition": "NA",
            "target_software": "NA",
            "target_hardware": "NA",
            "vulnerable": True,
        }
    ]

    # Write initial store
    with open(os.path.join(temp_data_dir, "cpe_store.json"), "w") as f:
        json.dump(initial_cpe, f, indent=2)

    return initial_cpe


@pytest.fixture
def modified_cve():
    """Modified version of the CVE with newer timestamp and different CPEs"""
    return {
        "cve_id": "CVE-2023-1234",  # Same ID
        "description": "Updated vulnerability description",
        "published": "2023-01-01T00:00:00Z",  # Same published date
        "last_modified": "2024-01-01T00:00:00Z",  # Newer timestamp
        "configurations": {
            "nodes": [
                {
                    "cpeMatch": {
                        "vulnerable": True,
                        "cpeItems": [
                            {
                                "part": "o",
                                "vendor": "linux",
                                "product": "ubuntu",
                                "version": "22.04",
                                "update": "-",
                                "edition": "-",
                                "target_software": "ubuntu_linux",
                                "target_hardware": "-",
                                "vulnerable": True,
                            }
                        ],
                    }
                }
            ]
        },
    }


def test_replace_modified_cve(
    temp_data_dir, initial_cve_store, initial_cpe_store, modified_cve
):
    """Test that a modified CVE replaces the old record and its CPEs"""
    # Backup original OUTPUT_DIR
    original_output_dir = OUTPUT_DIR

    # Temporarily change OUTPUT_DIR to temp directory
    import src.pipeline.run_pipeline as pipeline

    pipeline.OUTPUT_DIR = temp_data_dir

    try:
        # Record initial state
        initial_cve_count = len(initial_cve_store)
        initial_cpe_count = len(initial_cpe_store)

        # Replace the modified CVE
        cve_records, cpe_records = replace_modified_cve(modified_cve)

        # Verify CVE count remains the same (replacement, not addition)
        assert len(cve_records) == initial_cve_count
        assert len(cve_records) == 1  # Should still be just one CVE

        # Verify the CVE was updated
        updated_cve = cve_records[0]
        assert updated_cve["cve_id"] == "CVE-2023-1234"
        assert updated_cve["description"] == "Updated vulnerability description"
        assert updated_cve["cpes"][0]["vendor"] == "linux"

        # Verify all old CPEs were removed
        old_cpes = [cpe for cpe in cpe_records if cpe.get("vendor") == "microsoft"]
        assert len(old_cpes) == 0

        # Verify new CPEs were added
        new_cpes = [cpe for cpe in cpe_records if cpe.get("vendor") == "linux"]
        assert len(new_cpes) == 1
        assert new_cpes[0]["product"] == "ubuntu"

        # Verify checkpoint was updated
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


def test_replace_with_older_timestamp(temp_data_dir, initial_cve_store):
    """Test that CVE is not replaced if the new timestamp is older"""
    import src.pipeline.run_pipeline as pipeline

    pipeline.OUTPUT_DIR = temp_data_dir

    try:
        # Create a CVE with older timestamp
        older_cve = {
            "cve_id": "CVE-2023-1234",
            "description": "Older description",
            "published": "2023-01-01T00:00:00Z",
            "last_modified": "2022-01-01T00:00:00Z",  # Older timestamp
        }

        # This should not replace the existing CVE
        cve_records, cpe_records = replace_modified_cve(older_cve)

        # Verify the original description is preserved
        assert cve_records[0]["description"] == "Original vulnerability description"

    finally:
        pipeline.OUTPUT_DIR = OUTPUT_DIR
