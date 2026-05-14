def _get_timestamp(cve):
    """Return the most recent timestamp, preferring last_modified then published"""
    return cve.get("last_modified") or cve.get("published")


def _compare_timestamps(new_ts, existing_ts):
    """Compare two timestamps.
    Returns 1 if new_ts > existing_ts, -1 if new_ts < existing_ts, 0 if equal or both None.
    """
    if new_ts is None and existing_ts is None:
        return 0
    if new_ts is None:
        return -1
    if existing_ts is None:
        return 1
    # Both are strings; lexical comparison works for ISO8601
    if new_ts > existing_ts:
        return 1
    if new_ts < existing_ts:
        return -1
    return 0


def merge_cve_records(cves):
    """Merge and deduplicate CVEs from different sources, handling timestamps correctly."""
    record_map = {}

    for cve in cves:
        cve_id = cve["cve_id"]
        existing = record_map.get(cve_id)
        if existing:
            # Compare timestamps with hierarchy: last_modified > published
            new_ts = _get_timestamp(cve)
            existing_ts = _get_timestamp(existing)
            if _compare_timestamps(new_ts, existing_ts) > 0:
                record_map[cve_id] = cve
        else:
            record_map[cve_id] = cve

    return list(record_map.values())
