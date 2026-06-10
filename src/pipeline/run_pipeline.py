import os
import json
from datetime import datetime, timezone
from ..extract.cve_api import fetch_published_cves, fetch_modified_cves
from ..transform.merger import merge_cve_records
from ..transform.cpe_extractor import extract_cpes
from ..transform.cvss_extractor import extract_cvss
from ..transform.normalizer import normalize_cpe_string
from ..config.config import OUTPUT_DIR, LAST_RUN_FILE
from ..store.cve_store import CVEStore
from ..store.backends import FilesystemBackend
from ..store.cpe_dictionary_store import CPEDictionaryStore, to_dictionary_record
from ..extract.cpe_dictionary import harvest_cpe_names
from ..logging_config import get_logger

logger = get_logger(__name__)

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


def _validate_output(cve_data, cpe_data, cvss_data):
    """Validate output against schemas before writing."""
    if jsonschema is None:
        logger.warning("jsonschema not installed; skipping schema validation.")
        return True

    cve_schema = _load_schema("cve_schema.json")
    cpe_schema = _load_schema("cpe_schema.json")
    cvss_schema = _load_schema("cvss_schema.json")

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

    for cvss in cvss_data:
        try:
            jsonschema.validate(cvss, cvss_schema)
        except jsonschema.ValidationError as e:
            raise ValueError(f"CVSS validation failed: {e.message}")

    return True


def _build_cpe_records(cve, cve_id):
    """Extract and normalize CPEs for a CVE; returns empty list if there are none.

    Each extracted match carries the CPE criteria, its version-window bounds, and
    the vulnerable flag. The criteria is normalized into the 8 identity fields and
    merged with the version windows (which live on the bridge, not the dim) and
    ``is_vulnerable``. Distinct raw CPE strings can collapse to identical records
    because the normalizer drops fields (language, sw_edition, other) and folds
    version variants; when their windows match too, duplicates are removed while
    preserving first-seen order.
    """
    seen = set()
    unique = []
    for match in extract_cpes(cve):
        identity = normalize_cpe_string(match["criteria"])
        if identity is None:
            continue
        record = {
            "cve_id": cve_id,
            **identity,
            "version_start_including": match.get("version_start_including"),
            "version_start_excluding": match.get("version_start_excluding"),
            "version_end_including": match.get("version_end_including"),
            "version_end_excluding": match.get("version_end_excluding"),
            "is_vulnerable": match.get("vulnerable", True),
        }
        key = tuple(sorted((k, v) for k, v in record.items()))
        if key not in seen:
            seen.add(key)
            unique.append(record)
    return unique


def _harvest_cpe_titles(cves, dict_store, harvester=harvest_cpe_names, batch_size=200):
    """Pipeline-triggered CPE dictionary harvest (referenced-only).

    Collects the raw CPE criteria of the incoming CVEs, queries the NVD CPE API for
    only the names not already in ``dict_store`` (slow-changing reference data; we
    never re-harvest a known name or pull the full dictionary), and upserts the
    resulting ``{title, is_deprecated}`` records. The warehouse load reads the
    persisted store and never calls the API. Returns the records written.

    The harvest is paced by NVD's rate limit, so on a clean reload it is long. It
    persists in batches of ``batch_size`` rather than once at the very end, so an
    interrupted harvest keeps its progress: a re-run skips everything already in
    the store (``known_names``) and resumes with the remaining names.
    """
    names = [
        match["criteria"]
        for cve in cves
        for match in extract_cpes(cve)
        if match.get("criteria")
    ]
    known = dict_store.known_names()
    new_names = [n for n in dict.fromkeys(names) if n not in known]
    if not new_names:
        return []

    logger.info("harvesting CPE titles for %d new names (rate-limited)", len(new_names))
    written = []
    for start in range(0, len(new_names), batch_size):
        chunk = new_names[start:start + batch_size]
        records = []
        for name, info in harvester(chunk).items():
            record = to_dictionary_record(name, info.get("title"), info.get("deprecated", False))
            if record is not None:
                records.append(record)
        if records:
            dict_store.upsert(records)
            written.extend(records)
        logger.info(
            "harvest progress: %d/%d names processed, %d titles persisted",
            min(start + batch_size, len(new_names)), len(new_names), len(written),
        )
    return written


def _build_cve_record(cve):
    """Build the cve_store record from an internal CVE dict."""
    cve_id = cve["cve_id"]
    record = {
        "cve_id": cve_id,
        "descriptions": cve.get("descriptions", ""),
        "published": cve["published"],
        "references": cve.get("references", []),
        "cwe": cve.get("cwe", []),
    }
    if cve.get("last_modified"):
        record["last_modified"] = cve["last_modified"]
    if cve.get("vuln_status"):
        record["vuln_status"] = cve["vuln_status"]
    if cve.get("source_identifier"):
        record["source_identifier"] = cve["source_identifier"]
    return record


def run_pipeline(use_hardcoded=False, store=None):
    """Main pipeline execution function — incrementally updates stores."""
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    if store is None:
        store = CVEStore(FilesystemBackend(OUTPUT_DIR))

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

    incoming = merge_cve_records(cves)
    logger.info("merged into %d unique incoming CVEs", len(incoming))

    batch = []
    for cve in incoming:
        cve_id = cve["cve_id"]
        cve_record = _build_cve_record(cve)
        cpe_records = _build_cpe_records(cve, cve_id)
        cvss_record = extract_cvss(cve)
        batch.append((cve_record, cpe_records, cvss_record))

    # Validate the incoming records BEFORE persisting them (PRD #28: malformed
    # data must never reach the stores). A failure here aborts with nothing
    # written, instead of the old order which saved first and validated after.
    _validate_output(
        [cve_record for cve_record, _, _ in batch],
        [cpe for _, cpe_records, _ in batch for cpe in cpe_records],
        [cvss for _, _, cvss_records in batch for cvss in cvss_records],
    )

    cve_records, cpe_records, cvss_records = store.bulk_update(batch)
    logger.info(
        "stores saved: %d CVEs, %d CPEs, %d CVSS",
        len(cve_records), len(cpe_records), len(cvss_records),
    )

    # Pipeline-triggered CPE dictionary harvest: enrich newly-seen products with
    # titles/deprecation. Best-effort — a dictionary API failure must never fail the
    # core ingest, and the offline (hardcoded) path skips it entirely.
    if not use_hardcoded:
        try:
            _harvest_cpe_titles(incoming, CPEDictionaryStore(OUTPUT_DIR))
        except Exception as e:  # noqa: BLE001 - enrichment is non-critical
            logger.warning("CPE title harvest skipped: %s", e)

    with open(LAST_RUN_FILE, "w") as f:
        f.write(datetime.now(timezone.utc).isoformat())

    logger.info("pipeline run complete")
    return cve_records, cpe_records, cvss_records


def append_new_cve_to_stores(new_cve, store=None):
    """Append a new CVE and its CPEs+CVSS to the stores atomically.

    Raises ValueError if the CVE already exists.
    """
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    if store is None:
        store = CVEStore(FilesystemBackend(OUTPUT_DIR))
    cve_id = new_cve["cve_id"]
    cve_record = _build_cve_record(new_cve)
    return store.append(cve_record, _build_cpe_records(new_cve, cve_id), extract_cvss(new_cve))


def replace_modified_cve(new_cve, store=None):
    """Replace an existing CVE's record, CPEs, and CVSS if the incoming version is newer."""
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    if store is None:
        store = CVEStore(FilesystemBackend(OUTPUT_DIR))
    cve_id = new_cve["cve_id"]
    cve_record = _build_cve_record(new_cve)
    return store.replace(cve_record, _build_cpe_records(new_cve, cve_id), extract_cvss(new_cve))


def _get_hardcoded_cve():
    """Return a hardcoded CVE with a vulnerable CPE for offline testing."""
    return {
        "cve_id": "CVE-2023-1234",
        "descriptions": "Sample vulnerability test",
        "published": "2023-01-01T00:00:00",
        "last_modified": "2023-01-01T00:00:00",
        "references": [],
        "cwe": [],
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
        "metrics": {},
    }


if __name__ == "__main__":
    from ..logging_config import configure_logging

    configure_logging()
    run_pipeline()
