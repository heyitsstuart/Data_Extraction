import os
import json
from datetime import datetime
from ..extract.cve_api import fetch_published_cves, fetch_modified_cves
from ..transform.merger import merge_cve_records
from ..transform.cpe_extractor import extract_cpes
from ..transform.normalizer import normalize_cpe_string
from ..config.config import OUTPUT_DIR, LAST_RUN_FILE

try:
    import jsonschema
except ImportError:
    jsonschema = None


def _load_schema(schema_file):
    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    schema_path = os.path.join(base_dir, schema_file)
    with open(schema_path) as f:
        schema = json.load(f)

    def resolve_refs(obj):
        if isinstance(obj, dict):
            if "$ref" in obj:
                ref_path = os.path.join(base_dir, obj["$ref"])
                with open(ref_path) as ref_f:
                    return json.load(ref_f)
            return {k: resolve_refs(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [resolve_refs(item) for item in obj]
        return obj

    return resolve_refs(schema)


def _validate_output(cve_data, cpe_data):
    """Validate output against schemas before writing."""
    if jsonschema is None:
        print("jsonschema not installed; skipping schema validation.")
        return True

    cve_schema = _load_schema("cve_schema.json")
    cpe_schema = _load_schema("cpe_schema.json")

    for cve in cve_data:
        try:
            jsonschema.validate(cve, cve_schema)
        except jsonschema.ValidationError as e:
            raise ValueError(f"CVE validation failed: {e.message}")

    for cpe in cpe_data:
        try:
            jsonschema.validate(cpe, cpe_schema)
        except jsonschema.ValidationError as e:
            raise ValueError(f"CPE validation failed: {e.message}")

    return True


def _null_cpe_record(cve_id):
    """Return a NULL CPE record for CVEs that have no CPE data."""
    return {
        "cve_id": cve_id,
        "part": "NULL",
        "vendor": "NULL",
        "product": "NULL",
        "version": "NULL",
        "update": "NULL",
        "edition": "NULL",
        "target_software": "NULL",
        "target_hardware": "NULL",
    }


def _build_cpe_records(cve, cve_id):
    """Extract and normalize CPEs for a CVE; return a NULL record if there are none."""
    cpe_strings = extract_cpes(cve)
    records = [normalize_cpe_string(s) for s in cpe_strings if s]
    records = [r for r in records if r is not None]
    for r in records:
        r["cve_id"] = cve_id
    return records if records else [_null_cpe_record(cve_id)]


def _load_store(path):
    if os.path.exists(path):
        try:
            with open(path) as f:
                content = f.read().strip()
                if content:
                    return json.loads(content)
        except (json.JSONDecodeError, OSError) as e:
            print(f"Warning: could not read {path}: {e}. Starting fresh.")
    return []


def _write_stores_atomic(cve_records, cpe_records):
    cve_path = os.path.join(OUTPUT_DIR, "cve_store.json")
    cpe_path = os.path.join(OUTPUT_DIR, "cpe_store.json")
    temp_cve = os.path.join(OUTPUT_DIR, "cve_store.tmp")
    temp_cpe = os.path.join(OUTPUT_DIR, "cpe_store.tmp")

    with open(temp_cve, "w") as f:
        json.dump(cve_records, f, indent=2)
    with open(temp_cpe, "w") as f:
        json.dump(cpe_records, f, indent=2)

    os.replace(temp_cve, cve_path)
    os.replace(temp_cpe, cpe_path)


def _update_checkpoint(cve_records, cpe_records):
    checkpoint_path = os.path.join(OUTPUT_DIR, "checkpoint.json")
    with open(checkpoint_path, "w") as f:
        json.dump(
            {
                "lastUpdatedAt": datetime.utcnow().isoformat(),
                "totalCVEs": len(cve_records),
                "totalCPEs": len(cpe_records),
            },
            f,
            indent=2,
        )


def run_pipeline(use_hardcoded=False):
    """Main pipeline execution function — incrementally updates stores."""
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    if use_hardcoded:
        cves = [_get_hardcoded_cve()]
    else:
        try:
            last_run = datetime.fromisoformat(open(LAST_RUN_FILE).read().strip())
        except Exception:
            last_run = datetime.fromtimestamp(0)
        published_cves = fetch_published_cves(last_run)
        modified_cves = fetch_modified_cves(last_run)
        cves = published_cves + modified_cves

    # Dedup between published and modified feeds
    incoming = merge_cve_records(cves)

    # Load existing stores
    cve_records = _load_store(os.path.join(OUTPUT_DIR, "cve_store.json"))
    cpe_records = _load_store(os.path.join(OUTPUT_DIR, "cpe_store.json"))

    # Strip any legacy embedded cpes from existing CVE records
    for rec in cve_records:
        rec.pop("cpes", None)

    # Build index for O(1) lookup
    cve_index = {rec["cve_id"]: i for i, rec in enumerate(cve_records)}

    for cve in incoming:
        cve_id = cve["cve_id"]
        new_cpes = _build_cpe_records(cve, cve_id)
        cve_record = {
            "cve_id": cve_id,
            "description": cve["description"],
            "published": cve["published"],
        }

        if cve_id in cve_index:
            existing = cve_records[cve_index[cve_id]]
            existing_ts = existing.get("last_modified") or existing.get("published")
            new_ts = cve.get("last_modified") or cve.get("published")
            # Only replace when the incoming record is strictly newer
            if existing_ts and new_ts and new_ts <= existing_ts:
                continue
            cve_records[cve_index[cve_id]] = cve_record
            cpe_records = [c for c in cpe_records if c.get("cve_id") != cve_id]
            cpe_records.extend(new_cpes)
        else:
            cve_index[cve_id] = len(cve_records)
            cve_records.append(cve_record)
            cpe_records.extend(new_cpes)

    _validate_output(cve_records, cpe_records)
    _write_stores_atomic(cve_records, cpe_records)
    _update_checkpoint(cve_records, cpe_records)

    with open(LAST_RUN_FILE, "w") as f:
        f.write(datetime.utcnow().isoformat())

    return cve_records, cpe_records


def append_new_cve_to_stores(new_cve):
    """Append a new CVE and its CPEs to the stores atomically.

    Raises ValueError if the CVE already exists.
    """
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    cve_path = os.path.join(OUTPUT_DIR, "cve_store.json")
    cpe_path = os.path.join(OUTPUT_DIR, "cpe_store.json")

    cve_records = _load_store(cve_path)
    cpe_records = _load_store(cpe_path)

    existing_ids = {rec["cve_id"] for rec in cve_records}
    if new_cve["cve_id"] in existing_ids:
        raise ValueError(f"CVE {new_cve['cve_id']} already exists in store")

    cve_id = new_cve["cve_id"]
    new_cpes = _build_cpe_records(new_cve, cve_id)

    cve_records.append(
        {
            "cve_id": cve_id,
            "description": new_cve["description"],
            "published": new_cve["published"],
        }
    )
    cpe_records.extend(new_cpes)

    _write_stores_atomic(cve_records, cpe_records)
    _update_checkpoint(cve_records, cpe_records)

    return cve_records, cpe_records


def replace_modified_cve(new_cve):
    """Replace an existing CVE's record and CPEs if the incoming version is newer."""
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    cve_path = os.path.join(OUTPUT_DIR, "cve_store.json")
    cpe_path = os.path.join(OUTPUT_DIR, "cpe_store.json")

    cve_records = _load_store(cve_path)
    cpe_records = _load_store(cpe_path)

    cve_id = new_cve["cve_id"]
    existing_index = next(
        (i for i, c in enumerate(cve_records) if c["cve_id"] == cve_id), None
    )

    if existing_index is None:
        return append_new_cve_to_stores(new_cve)

    existing = cve_records[existing_index]
    existing_ts = existing.get("last_modified") or existing.get("published")
    new_ts = new_cve.get("last_modified") or new_cve.get("published")

    if existing_ts and new_ts and new_ts <= existing_ts:
        return cve_records, cpe_records

    new_cpes = _build_cpe_records(new_cve, cve_id)

    cve_records[existing_index] = {
        "cve_id": cve_id,
        "description": new_cve["description"],
        "published": new_cve["published"],
    }
    cpe_records = [c for c in cpe_records if c.get("cve_id") != cve_id]
    cpe_records.extend(new_cpes)

    _write_stores_atomic(cve_records, cpe_records)
    _update_checkpoint(cve_records, cpe_records)

    return cve_records, cpe_records


def _get_hardcoded_cve():
    """Return a hardcoded CVE with a vulnerable CPE for offline testing."""
    return {
        "cve_id": "CVE-2023-1234",
        "description": "Sample vulnerability test",
        "published": "2023-01-01T00:00:00",
        "last_modified": "2023-01-01T00:00:00",
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:o:microsoft:windows_10:1909:*:*:*:*:*:*:*",
                            }
                        ]
                    }
                ]
            }
        ],
    }


if __name__ == "__main__":
    run_pipeline()
