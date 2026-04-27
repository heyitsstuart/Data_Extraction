import os
import json
from datetime import datetime
from .extract.cve_api import fetch_cves, get_cves_since
from .transform.merger import merge_cve_records
from .transform.cpe_extractor import extract_cpes, is_vulnerable
from .transform.normalizer import normalize_cpe_string
from .config.config import API_URL, API_KEY, OUTPUT_DIR, LAST_RUN_FILE


def run_pipeline():
    """Main pipeline execution function"""
    # Get latest CVEs
    last_run = datetime.fromisoformat(open(LAST_RUN_FILE).read())
    cves = get_cves_since(last_run)

    # Merge datasets
    merged_data = merge_cve_records(cves)

    # Process each CVE
    cpe_data = []
    for cve in merged_data:
        cpe_records = extract_cpes(cve)
        normalized = [
            normalize_cpe_string(cpe, is_vulnerable=True) for cpe in cpe_records
        ]
        cpe_data.append(
            {
                "cve_id": cve["cve_id"],
                "description": cve["description"],
                "published": cve["published"],
                "cpes": normalized,
            }
        )

    # Save output
    with open(os.path.join(OUTPUT_DIR, "cpes.json"), "w") as f:
        json.dump(cpe_data, f, indent=2)

    # Update last run timestamp
    with open(LAST_RUN_FILE, "w") as f:
        f.write(datetime.now().isoformat())


if __name__ == "__main__":
    run_pipeline()
