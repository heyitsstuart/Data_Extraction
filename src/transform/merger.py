def merge_cve_records(cves):
    """Merge and deduplicate CVEs from different sources"""
    record_map = {}

    for cve in cves:
        cve_id = cve["cve_id"]
        # Store modified version if exists
        if cve_id in record_map and hasattr(cve, "last_modified"):
            if cve["last_modified"] > record_map[cve_id]["last_modified"]:
                record_map[cve_id] = cve
        elif cve_id not in record_map:
            record_map[cve_id] = cve

    return list(record_map.values())
