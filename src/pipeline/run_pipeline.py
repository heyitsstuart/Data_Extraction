import os
import json
from datetime import datetime, timezone, timedelta
from ..extract.cve_api import iter_published_pages, iter_modified_pages, _transform_cve
from ..transform.merger import merge_cve_records
from ..transform.cpe_extractor import extract_cpes
from ..transform.cvss_extractor import extract_cvss
from ..transform.normalizer import normalize_cpe_string
from ..config.config import OUTPUT_DIR, LAST_RUN_FILE
from ..store.cve_store import CVEStore
from ..store.backends import FilesystemBackend
from ..store.cpe_dictionary_store import CPEDictionaryStore, to_dictionary_record
from ..extract.cpe_dictionary import harvest_cpe_names, HarvestAborted
from ..logging_config import get_logger

logger = get_logger(__name__)

# Resumable-fetch tuning. The window between runs is split into date chunks no
# larger than CHUNK_DAYS (NVD caps a single query window at 120 days); last_run
# advances per completed chunk. Within a chunk, pages are ingested in batches of
# PAGE_BATCH and the durable cursor advances only after each batch is safely in
# the stores — so an abort resumes mid-feed instead of restarting from page 0.
CHUNK_DAYS = int(os.getenv("PIPELINE_CHUNK_DAYS", "30"))
PAGE_BATCH = int(os.getenv("PIPELINE_PAGE_BATCH", "5"))
FETCH_STATE_FILE = os.path.join(OUTPUT_DIR, "fetch_state.json")

# The CPE-title harvest is best-effort, rate-limited enrichment — it is NOT on the
# ingest critical path. Running it inline gates the cursor/last_run advance behind
# thousands of slow per-name lookups, which is crippling when NVD mass-modifies its
# whole catalog (a tiny date window then returns ~all CVEs). So it is OFF by default:
# a run does only fetch→transform→validate→store and advances promptly, and titles
# are filled by the standalone, resumable `backfill_cpe_dictionary` job on its own
# schedule. Set PIPELINE_HARVEST_TITLES=1 to re-enable the inline per-batch harvest.
HARVEST_TITLES = os.getenv("PIPELINE_HARVEST_TITLES", "0").strip().lower() in ("1", "true", "yes")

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
            logger.error("CVE schema validation failed for %s: %s — batch not written",
                         cve.get("cve_id", "<unknown>"), e.message)
            raise ValueError(f"CVE validation failed: {e.message}")

    for cpe in cpe_data:
        try:
            jsonschema.validate(cpe, cpe_schema)
        except jsonschema.ValidationError as e:
            logger.error("CPE schema validation failed for %s: %s — batch not written",
                         cpe.get("cve_id", "<unknown>"), e.message)
            raise ValueError(f"CPE validation failed: {e.message}")

    for cvss in cvss_data:
        try:
            jsonschema.validate(cvss, cvss_schema)
        except jsonschema.ValidationError as e:
            logger.error("CVSS schema validation failed for %s: %s — batch not written",
                         cvss.get("cve_id", "<unknown>"), e.message)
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

    def persist(harvested):
        """Build dictionary records from a name->info map and upsert them."""
        records = []
        for name, info in harvested.items():
            record = to_dictionary_record(name, info.get("title"), info.get("deprecated", False))
            if record is not None:
                records.append(record)
        if records:
            dict_store.upsert(records)
            written.extend(records)

    for start in range(0, len(new_names), batch_size):
        chunk = new_names[start:start + batch_size]
        try:
            harvested = harvester(chunk)
        except HarvestAborted as e:
            # Breaker tripped (NVD down): persist what this chunk gathered before the
            # abort so those successes aren't wasted, then propagate so we stop
            # hammering NVD. The pipeline path swallows this; backfill exits gracefully.
            persist(e.harvested)
            logger.warning(
                "CPE title harvest aborted at %d/%d names; %d titles persisted before stopping",
                min(start + batch_size, len(new_names)), len(new_names), len(written),
            )
            raise
        persist(harvested)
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


def _read_last_run():
    """Return the high-water mark timestamp, or the epoch on first run."""
    try:
        return datetime.fromisoformat(open(LAST_RUN_FILE).read().strip())
    except Exception:
        return datetime.fromtimestamp(0, timezone.utc)


def _write_last_run(value):
    """Advance the high-water mark. ``value`` is a datetime or ISO string."""
    text = value.isoformat() if isinstance(value, datetime) else value
    with open(LAST_RUN_FILE, "w") as f:
        f.write(text)


def _load_fetch_state():
    """Return the persisted in-flight fetch cursor, or ``None`` if there is none."""
    try:
        with open(FETCH_STATE_FILE) as f:
            return json.load(f)
    except Exception:
        return None


def _save_fetch_state(state):
    """Persist the fetch cursor atomically (tmp + replace) so a crash mid-write
    never leaves a torn cursor that would mis-resume."""
    tmp = FETCH_STATE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f)
    os.replace(tmp, FETCH_STATE_FILE)


def _clear_fetch_state():
    """Remove the cursor once a campaign has fully completed."""
    try:
        os.remove(FETCH_STATE_FILE)
    except FileNotFoundError:
        pass


def _ingest_batch(cves, store):
    """Transform → validate → persist one batch of internal CVE dicts.

    Returns the full ``(cves, cpes, cvss)`` store snapshot from ``bulk_update``.
    Validation runs BEFORE the write (PRD #28: malformed data must never reach the
    stores); a failure aborts the batch with nothing written.
    """
    incoming = merge_cve_records(cves)
    batch = []
    for cve in incoming:
        cve_id = cve["cve_id"]
        batch.append((
            _build_cve_record(cve),
            _build_cpe_records(cve, cve_id),
            extract_cvss(cve),
        ))
    _validate_output(
        [cve_record for cve_record, _, _ in batch],
        [cpe for _, cpe_records, _ in batch for cpe in cpe_records],
        [cvss for _, _, cvss_records in batch for cvss in cvss_records],
    )
    snapshot = store.bulk_update(batch)
    logger.info(
        "stores saved: %d CVEs, %d CPEs, %d CVSS (this batch: %d incoming)",
        len(snapshot[0]), len(snapshot[1]), len(snapshot[2]), len(incoming),
    )
    return snapshot, incoming


def _drain_feed(iter_pages, start, end, state, feed, store, dict_store):
    """Page through one feed from its persisted cursor, ingesting in batches.

    The cursor (``state[feed + "_index"]``) is advanced and persisted only *after*
    a batch is durably in the stores, so an abort mid-feed resumes at the last
    persisted page rather than restarting at 0. Re-ingesting the partial trailing
    batch on resume is harmless: ``bulk_update`` dedupes by ``cve_id`` + newer
    timestamp. Returns the latest store snapshot (or ``None`` if no page yielded).
    """
    idx_key, done_key = f"{feed}_index", f"{feed}_done"
    buffer, snapshot, pages = [], None, 0
    for raw_entries, next_index, total in iter_pages(start, end, state[idx_key]):
        # The fetch layer now yields raw NVD envelopes; the legacy store path wants
        # the internal schema, so transform here at the consumption boundary.
        buffer.extend(_transform_cve(entry) for entry in raw_entries if entry)
        pages += 1
        at_end = next_index >= total
        if pages >= PAGE_BATCH or at_end:
            if buffer:
                snapshot, incoming = _ingest_batch(buffer, store)
                if HARVEST_TITLES:  # opt-in; off the critical path by default
                    _harvest_titles(incoming, dict_store)  # best-effort enrichment
                buffer = []
            state[idx_key] = next_index  # advance only after the batch is persisted
            _save_fetch_state(state)
            pages = 0
        if at_end:
            break
    state[done_key] = True
    _save_fetch_state(state)
    return snapshot


def _harvest_titles(incoming, dict_store):
    """Pipeline-triggered CPE dictionary harvest for the batch's newly-seen
    products (best-effort). ``incoming`` still carries raw ``configurations``, so
    titles/deprecation can be looked up. A dictionary API failure must never fail
    the core ingest, which is already durably persisted at this point."""
    try:
        _harvest_cpe_titles(incoming, dict_store)
    except Exception as e:  # noqa: BLE001 - enrichment is non-critical
        logger.warning("CPE title harvest skipped: %s", e)


def run_pipeline(use_hardcoded=False, store=None):
    """Main pipeline execution — resumable, chunked incremental store update.

    The window between ``last_run`` and now is processed in date chunks; each
    chunk's published + modified feeds are paged and ingested in batches, with a
    durable ``fetch_state.json`` cursor. ``last_run`` advances only once a chunk is
    fully ingested, so an abort never skips data: the next run re-fetches from the
    last completed boundary and the stores' dedup absorbs any overlap.
    """
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    if store is None:
        store = CVEStore(FilesystemBackend(OUTPUT_DIR))

    # Offline path: a single hardcoded CVE, no network, no fetch-state, no harvest.
    if use_hardcoded:
        snapshot, _ = _ingest_batch([_get_hardcoded_cve()], store)
        logger.info("pipeline run complete")
        return snapshot

    # Resume an in-flight campaign if one exists, else open a fresh one. Pinning
    # ``window_end`` once keeps NVD's startIndex paging stable across resumes.
    state = _load_fetch_state()
    if state is None:
        state = _new_chunk_state(_read_last_run(), datetime.now(timezone.utc))
        _save_fetch_state(state)

    dict_store = CPEDictionaryStore(OUTPUT_DIR)
    window_end = datetime.fromisoformat(state["window_end"])
    snapshot = None
    try:
        while state is not None:
            chunk_start = datetime.fromisoformat(state["chunk_start"])
            chunk_end = datetime.fromisoformat(state["chunk_end"])
            logger.info("processing chunk %s..%s", state["chunk_start"], state["chunk_end"])

            if not state["published_done"]:
                snap = _drain_feed(
                    iter_published_pages, chunk_start, chunk_end, state, "published", store, dict_store
                )
                snapshot = snap or snapshot
            if not state["modified_done"]:
                snap = _drain_feed(
                    iter_modified_pages, chunk_start, chunk_end, state, "modified", store, dict_store
                )
                snapshot = snap or snapshot

            # Chunk fully ingested: advance the high-water mark, then roll the cursor
            # to the next chunk (or finish the campaign).
            _write_last_run(chunk_end)
            state = _advance_chunk(state, window_end)
            if state is None:
                _clear_fetch_state()
            else:
                _save_fetch_state(state)
    except Exception:
        # Surface a clear, actionable recovery message (the root cause — exhausted
        # fetch retries, a validation error, etc. — is already logged above). Durable
        # progress is preserved, so re-running resumes rather than restarting.
        logger.error(
            "pipeline run aborted; durable progress is preserved — last_run.txt (per-chunk "
            "high-water mark) and data/processed/fetch_state.json (within-chunk page cursor) "
            "mark exactly what was ingested. Re-run to resume from the last persisted batch; "
            "dedup absorbs any overlap. If a schema-validation error is logged above, fix the "
            "data first — that batch was not written.",
            exc_info=True,
        )
        raise

    logger.info("pipeline run complete")
    if snapshot is None:  # nothing new in the window — return the current snapshot
        snapshot = store.bulk_update([])
    return snapshot


def _new_chunk_state(start, window_end):
    """Build a fresh fetch-state cursor positioned on the first chunk."""
    first_end = min(start + timedelta(days=CHUNK_DAYS), window_end)
    return {
        "window_start": start.isoformat(),
        "window_end": window_end.isoformat(),
        "chunk_start": start.isoformat(),
        "chunk_end": first_end.isoformat(),
        "published_index": 0,
        "published_done": False,
        "modified_index": 0,
        "modified_done": False,
    }


def _advance_chunk(state, window_end):
    """Roll the cursor to the next chunk, or return ``None`` when the window is done."""
    next_start = datetime.fromisoformat(state["chunk_end"])
    if next_start >= window_end:
        return None
    next_end = min(next_start + timedelta(days=CHUNK_DAYS), window_end)
    state.update(
        chunk_start=next_start.isoformat(),
        chunk_end=next_end.isoformat(),
        published_index=0,
        published_done=False,
        modified_index=0,
        modified_done=False,
    )
    return state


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
