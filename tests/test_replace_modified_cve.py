import json
import os

import pytest

from src.pipeline.run_pipeline import replace_modified_cve
from src.store.backends import FilesystemBackend
from src.store.cve_store import CVEStore


@pytest.fixture
def data_dir(tmp_path):
    d = tmp_path / "data" / "processed"
    d.mkdir(parents=True)
    return str(d)


@pytest.fixture
def initial_cve_store(data_dir):
    """Initial CVE store — no embedded CPE data."""
    initial_cve = {
        "cve_id": "CVE-2023-1234",
        "description": "Original vulnerability description",
        "published": "2023-01-01T00:00:00Z",
    }
    with open(os.path.join(data_dir, "cve_store.json"), "w") as f:
        json.dump([initial_cve], f, indent=2)
    return [initial_cve]


@pytest.fixture
def initial_cpe_store(data_dir):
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
    with open(os.path.join(data_dir, "cpe_store.json"), "w") as f:
        json.dump(initial_cpe, f, indent=2)
    return initial_cpe


@pytest.fixture
def modified_cve():
    """Modified version of CVE-2023-1234 with a newer timestamp and different CPEs."""
    return {
        "cve_id": "CVE-2023-1234",
        "descriptions": "Updated vulnerability description",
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
    data_dir, initial_cve_store, initial_cpe_store, modified_cve
):
    """Modified CVE replaces the old record and its CPEs are swapped out."""
    store = CVEStore(FilesystemBackend(data_dir))
    cve_records, cpe_records, _ = replace_modified_cve(modified_cve, store=store)

    assert len(cve_records) == len(initial_cve_store)
    assert len(cve_records) == 1

    updated_cve = cve_records[0]
    assert updated_cve["cve_id"] == "CVE-2023-1234"
    assert updated_cve["descriptions"] == "Updated vulnerability description"
    assert "cpes" not in updated_cve

    old_cpes = [c for c in cpe_records if c.get("vendor") == "microsoft"]
    assert len(old_cpes) == 0

    new_cpes = [c for c in cpe_records if c.get("vendor") == "linux"]
    assert len(new_cpes) == 1
    assert new_cpes[0]["product"] == "ubuntu"
    assert new_cpes[0]["cve_id"] == "CVE-2023-1234"
    assert new_cpes[0]["part"] == "OPERATING_SYSTEM"
    assert new_cpes[0]["target_software"] == "ubuntu linux"

    checkpoint_path = os.path.join(data_dir, "checkpoint.json")
    assert os.path.exists(checkpoint_path)
    checkpoint = _read_json(checkpoint_path)
    assert "lastUpdatedAt" in checkpoint
    assert checkpoint["totalCVEs"] == len(cve_records)
    assert checkpoint["totalCPEs"] == len(cpe_records)


def test_replace_with_older_timestamp(data_dir, initial_cve_store, initial_cpe_store):
    """CVE is not replaced when the incoming version has an older timestamp."""
    older_cve = {
        "cve_id": "CVE-2023-1234",
        "description": "Older description",
        "published": "2023-01-01T00:00:00Z",
        "last_modified": "2022-01-01T00:00:00Z",
    }
    store = CVEStore(FilesystemBackend(data_dir))
    cve_records, _, _ = replace_modified_cve(older_cve, store=store)
    assert cve_records[0]["description"] == "Original vulnerability description"
