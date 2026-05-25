def extract_cvss(cve):
    """Extract CVSS v3.1 metrics from a CVE record.
    Prefers the Primary entry; falls back to the first available v3.1 entry.
    Returns a record with "NULL" for missing string fields and null for base_score.
    """
    v31_list = cve.get("metrics", {}).get("cvssMetricV31", [])
    entry = next((m for m in v31_list if m.get("type") == "Primary"), None)
    if entry is None and v31_list:
        entry = v31_list[0]

    cve_id = cve.get("cve_id")

    if entry is None:
        return {
            "cve_id": cve_id,
            "base_score": None,
            "base_severity": "NULL",
            "attack_vector": "NULL",
            "attack_complexity": "NULL",
            "privileges_required": "NULL",
            "user_interaction": "NULL",
        }

    data = entry.get("cvssData", {})
    return {
        "cve_id": cve_id,
        "base_score": data.get("baseScore"),
        "base_severity": data.get("baseSeverity") or "NULL",
        "attack_vector": data.get("attackVector") or "NULL",
        "attack_complexity": data.get("attackComplexity") or "NULL",
        "privileges_required": data.get("privilegesRequired") or "NULL",
        "user_interaction": data.get("userInteraction") or "NULL",
    }
