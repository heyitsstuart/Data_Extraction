import os
import json
from datetime import datetime
from ..extract.cve_api import fetch_published_cves, fetch_modified_cves
from ..transform.merger import merge_cve_records
from ..transform.cpe_extractor import extract_cpes, is_vulnerable
from ..transform.normalizer import normalize_cpe_string
from ..config.config import OUTPUT_DIR, LAST_RUN_FILE
import jsonschema


def _load_schema(schema_file):
    """Load JSON schema from file"""
    schema_path = os.path.join(os.path.dirname(__file__), "..", "..", schema_file)
    with open(schema_path) as f:
        return json.load(f)


def _validate_output(cve_data, cpe_data):
    """Validate output against schemas before writing"""
    cve_schema = _load_schema("cve_schema.json")
    cpe_schema = _load_schema("cpe_schema.json")

    # Validate each CVE record
    for cve in cve_data:
        try:
            jsonschema.validate(cve, cve_schema)
        except jsonschema.ValidationError as e:
            raise ValueError(f"CVE validation failed: {e.message}")

    # Validate each CPE record
    for cpe in cpe_data:
        try:
            jsonschema.validate(cpe, cpe_schema)
        except jsonschema.ValidationError as e:
            raise ValueError(f"CPE validation failed: {e.message}")

    return True


def run_pipeline(use_hardcoded=False):
    """Main pipeline execution function"""
    if use_hardcoded:
        # Hardcoded CVE for testing (no network calls)
        cves = [_get_hardcoded_cve()]
    else:
        # Get latest CVEs
        # Read last run timestamp; if missing, start from epoch
        try:
            last_run = datetime.fromisoformat(open(LAST_RUN_FILE).read())
        except Exception:
            last_run = datetime.fromtimestamp(0)
        # Combine published and modified CVEs
        published_cves = fetch_published_cves(last_run)
        modified_cves = fetch_modified_cves(last_run)
        cves = published_cves + modified_cves

    # Merge datasets
    merged_data = merge_cve_records(cves)

    # Process each CVE
    cve_records = []
    cpe_data = []
    for cve in merged_data:
        cpe_records = extract_cpes(cve)
        normalized_cpis = [
            normalize_cpe_string(cpe, is_vulnerable=True) for cpe in cpe_records
        ]
        cpe_data.extend(normalized_cpis)

        cve_records.append(
            {
                "cve_id": cve["cve_id"],
                "description": cve["description"],
                "published": cve["published"],
                "cpes": normalized_cpis,
            }
        )

    # Validate before writing
    _validate_output(cve_records, cpe_data)

    # Save CVE store
    with open(os.path.join(OUTPUT_DIR, "cve_store.json"), "w") as f:
        json.dump(cve_records, f, indent=2)

    # Save CPE store
    with open(os.path.join(OUTPUT_DIR, "cpe_store.json"), "w") as f:
        json.dump(cpe_data, f, indent=2)

    # Update last run timestamp
    with open(LAST_RUN_FILE, "w") as f:
        f.write(datetime.utcnow().isoformat())
    return cve_records, cpe_data


def append_new_cve_to_stores(new_cve):
    """Append a new CVE atomically using temporary files and update checkpoint."""
    import shutil

    # Ensure output directory exists
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    # Load existing stores or initialize as empty lists
    cve_path = os.path.join(OUTPUT_DIR, "cve_store.json")
    cpe_path = os.path.join(OUTPUT_DIR, "cpe_store.json")

    # Load existing data
    cve_records = []
    cpe_records = []
    if os.path.exists(cve_path):
        with open(cve_path) as f:
            cve_records = json.load(f)
    if os.path.exists(cpe_path):
        with open(cpe_path) as f:
            cpe_records = json.load(f)

    # Check if CVE already exists
    for cve in cve_records:
        if cve["cve_id"] == new_cve["cve_id"]:
            raise ValueError(f"CVE {new_cve['cve_id']} already exists in store")

    # Extract and normalize CPEs from the new CVE
    cpe_items = extract_cpes(new_cve)
    normalized_cpes = [
        normalize_cpe_string(cpe, is_vulnerable=True)
        for cpe in cpe_items
        if cpe is not None
    ]

    # Append new CVE and CPEs
    cve_records.append({
        "cve_id": new_cve["cve_id"],
        "description": new_cve["description"],
        "published": new_cve["published"],
        "cpes": normalized_cpes,
    })
    cpe_records.extend(normalized_cpes)

    # Write to temporary files
    temp_cve_path = os.path.join(OUTPUT_DIR, "cve_store.tmp")
    temp_cpe_path = os.path.join(OUTPUT_DIR, "cpe_store.tmp")

    with open(temp_cve_path, "w") as f:
        json.dump(cve_records, f, indent=2)
    with open(temp_cpe_path, "w") as f:
        json.dump(cpe_records, f, indent=2)

    # Atomically replace original files
    os.replace(temp_cve_path, cve_path)
    os.replace(temp_cpe_path, cpe_path)

    # Update checkpoint
    checkpoint_path = os.path.join(OUTPUT_DIR, "checkpoint.json")
    checkpoint_data = {
        "lastUpdatedAt": datetime.utcnow().isoformat(),
        "totalCVEs": len(cve_records),
        "totalCPEs": len(cpe_records)
    }
    with open(checkpoint_path, "w") as f:
        json.dump(checkpoint_data, f, indent=2)

    return cve_records, cpe_records

def _get_hardcoded_cve():
    """Return a hardcoded CVE with vulnerable CPE for testing"""
    return {
        "cve_id": "CVE-2023-1234",
        "description": "Sample vulnerability test",
        "published": "2023-01-01T00:00:00Z",
        "last_modified": "2023-01-01T00:00:00Z",
        "configurations": {
            "nodes": [
                {
                    "cpeMatch": {
                        "vulnerable": True,
                        "cpeItems": [
                            {
                                "part": "o",
                                "vendor": "microsoft",
                                "product": "windows_10",
                                "version": "10.0.19045",
                                "update": "-",
                                "edition": "-",
                                "target_software": "windows_10",
                                "target_hardware": "-",
                                "vulnerable": True,
                            }
                        ],
                    }
                }
            ]
        },
    }


if __name__ == "__main__":
    # Example usage: incremental append of a new hard‑coded CVE
    # First run the normal pipeline (hard‑coded for demo)
    run_pipeline(use_hardcoded=True)
    # Then append a new CVE incrementally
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
    # Append the new CVE atomically
    append_new_cve_to_stores(new_cve)

