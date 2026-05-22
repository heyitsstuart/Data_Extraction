import os
import json
import pytest
from src.pipeline.run_pipeline import append_new_cve_to_stores
from src.config.config import OUTPUT_DIR


@pytest.fixture
def temp_data_dir(tmp_path):
    data_dir = tmp_path / "data" / "processed"
    data_dir.mkdir(parents=True)
    return str(data_dir)


@pytest.fixture
def initial_stores(temp_data_dir):
    """Write an initial CVE and its CPE record to the temp stores."""
    initial_cve = {
        "cve_id": "CVE-2023-1234",
        "description": "Initial test CVE",
        "published": "2023-01-01T00:00:00Z",
    }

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

    with open(os.path.join(temp_data_dir, "cve_store.json"), "w") as f:
        json.dump([initial_cve], f, indent=2)

    with open(os.path.join(temp_data_dir, "cpe_store.json"), "w") as f:
        json.dump(initial_cpe, f, indent=2)

    return initial_cve, initial_cpe


@pytest.fixture
def new_cve():
    """New CVE in NVD API v2 format (criteria strings)."""
    return {
        "cve_id": "CVE-2024-0001",
        "description": "Incremental test CVE",
        "published": "2024-01-01T00:00:00Z",
        "last_modified": "2024-01-01T00:00:00Z",
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:example:service:1.0.0:*:*:*:*:example_os:*:*",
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


def test_incremental_append(temp_data_dir, initial_stores, new_cve):
    """New CVE is appended without modifying existing records."""
    import src.pipeline.run_pipeline as pipeline

    original_output_dir = pipeline.OUTPUT_DIR
    pipeline.OUTPUT_DIR = temp_data_dir

    try:
        initial_cve_count = len(_read_json(os.path.join(temp_data_dir, "cve_store.json")))
        initial_cpe_count = len(_read_json(os.path.join(temp_data_dir, "cpe_store.json")))

        cve_records, cpe_records = append_new_cve_to_stores(new_cve)

        assert len(cve_records) == initial_cve_count + 1
        assert len(cpe_records) == initial_cpe_count + 1

        # New CVE is present
        new_cve_record = next(
            (c for c in cve_records if c["cve_id"] == "CVE-2024-0001"), None
        )
        assert new_cve_record is not None
        assert new_cve_record["description"] == "Incremental test CVE"
        # CVE records must not embed CPE data
        assert "cpes" not in new_cve_record

        # New CPE is present and correctly normalized
        new_cpes = [c for c in cpe_records if c.get("vendor") == "example"]
        assert len(new_cpes) == 1
        assert new_cpes[0]["product"] == "service"
        assert new_cpes[0]["cve_id"] == "CVE-2024-0001"
        assert new_cpes[0]["update"] == "ANY"

        # Existing record is untouched
        original_cve = next(c for c in cve_records if c["cve_id"] == "CVE-2023-1234")
        assert original_cve["description"] == "Initial test CVE"

        # Checkpoint is updated
        checkpoint_path = os.path.join(temp_data_dir, "checkpoint.json")
        assert os.path.exists(checkpoint_path)
        checkpoint = _read_json(checkpoint_path)
        assert "lastUpdatedAt" in checkpoint
        assert checkpoint["totalCVEs"] == len(cve_records)
        assert checkpoint["totalCPEs"] == len(cpe_records)

    finally:
        pipeline.OUTPUT_DIR = original_output_dir


def test_append_duplicate_cve(temp_data_dir, initial_stores):
    """Appending a duplicate CVE ID raises ValueError."""
    import src.pipeline.run_pipeline as pipeline

    pipeline.OUTPUT_DIR = temp_data_dir

    try:
        with pytest.raises(ValueError, match="already exists in store"):
            append_new_cve_to_stores(initial_stores[0])
    finally:
        pipeline.OUTPUT_DIR = OUTPUT_DIR
