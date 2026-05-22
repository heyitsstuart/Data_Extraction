import os
import json
import pytest
from src.pipeline.run_pipeline import replace_modified_cve
from src.config.config import OUTPUT_DIR


@pytest.fixture
def temp_data_dir(tmp_path):
    data_dir = tmp_path / "data" / "processed"
    data_dir.mkdir(parents=True)
    return str(data_dir)


@pytest.fixture
def initial_cve_store(temp_data_dir):
    """Initial CVE store — no embedded CPE data."""
    initial_cve = {
        "cve_id": "CVE-2023-1234",
        "description": "Original vulnerability description",
        "published": "2023-01-01T00:00:00Z",
    }

    with open(os.path.join(temp_data_dir, "cve_store.json"), "w") as f:
        json.dump([initial_cve], f, indent=2)

    return [initial_cve]


@pytest.fixture
def initial_cpe_store(temp_data_dir):
    """Initial CPE store — each record carries its cve_id."""
    initial_cpe = [
        {
            "cve_id": "CVE-2023-1234",
            "part": "APPLICATION",
            "vendor": "microsoft",
            "product": "windows 10",
            "version": "10.0.19045",
            "update": "NA",
            "edition": "NA",
            "target_software": "NA",
            "target_hardware": "NA",
        }
    ]

    with open(os.path.join(temp_data_dir, "cpe_store.json"), "w") as f:
        json.dump(initial_cpe, f, indent=2)

    return initial_cpe


@pytest.fixture
def modified_cve():
    """Modified version of CVE-2023-1234 with a newer timestamp and different CPEs."""
    return {
        "cve_id": "CVE-2023-1234",
        "description": "Updated vulnerability description",
        "published": "2023-01-01T00:00:00Z",
        "last_modified": "2024-01-01T00:00:00Z",
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:o:linux:ubuntu:22.04:*:*:*:*:ubuntu_linux:*:*",
                            }
                        ]
                    }
                ]
            }
        ],
    }


def _read_json(path):
    with open(path) as f:
        return json.load(f)


def test_replace_modified_cve(
    temp_data_dir, initial_cve_store, initial_cpe_store, modified_cve
):
    """Modified CVE replaces the old record and its CPEs are swapped out."""
    import src.pipeline.run_pipeline as pipeline

    original_output_dir = pipeline.OUTPUT_DIR
    pipeline.OUTPUT_DIR = temp_data_dir

    try:
        cve_records, cpe_records = replace_modified_cve(modified_cve)

        # CVE count stays the same (replacement, not addition)
        assert len(cve_records) == len(initial_cve_store)
        assert len(cve_records) == 1

        # CVE record updated, no embedded cpes
        updated_cve = cve_records[0]
        assert updated_cve["cve_id"] == "CVE-2023-1234"
        assert updated_cve["description"] == "Updated vulnerability description"
        assert "cpes" not in updated_cve

        # Old CPEs removed
        old_cpes = [c for c in cpe_records if c.get("vendor") == "microsoft"]
        assert len(old_cpes) == 0

        # New CPEs added with correct normalization
        new_cpes = [c for c in cpe_records if c.get("vendor") == "linux"]
        assert len(new_cpes) == 1
        assert new_cpes[0]["product"] == "ubuntu"
        assert new_cpes[0]["cve_id"] == "CVE-2023-1234"
        assert new_cpes[0]["part"] == "OPERATING_SYSTEM"
        assert new_cpes[0]["target_software"] == "ubuntu linux"

        # Checkpoint updated
        checkpoint_path = os.path.join(temp_data_dir, "checkpoint.json")
        assert os.path.exists(checkpoint_path)
        checkpoint = _read_json(checkpoint_path)
        assert "lastUpdatedAt" in checkpoint
        assert checkpoint["totalCVEs"] == len(cve_records)
        assert checkpoint["totalCPEs"] == len(cpe_records)

    finally:
        pipeline.OUTPUT_DIR = original_output_dir


def test_replace_with_older_timestamp(temp_data_dir, initial_cve_store):
    """CVE is not replaced when the incoming version has an older timestamp."""
    import src.pipeline.run_pipeline as pipeline

    pipeline.OUTPUT_DIR = temp_data_dir

    try:
        older_cve = {
            "cve_id": "CVE-2023-1234",
            "description": "Older description",
            "published": "2023-01-01T00:00:00Z",
            "last_modified": "2022-01-01T00:00:00Z",
        }

        cve_records, _ = replace_modified_cve(older_cve)

        assert cve_records[0]["description"] == "Original vulnerability description"

    finally:
        pipeline.OUTPUT_DIR = OUTPUT_DIR
