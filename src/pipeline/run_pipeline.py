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
    run_pipeline(use_hardcoded=True)
