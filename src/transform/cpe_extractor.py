def extract_cpes(cve):
    """Extract all vulnerable CPEs from a CVE.
    The NVD v2 ``configurations`` field is a list; each configuration contains ``nodes``.
    For each node we look at the top‑level ``vulnerable`` flag (if present) and fall back to the
    per‑item ``vulnerable`` flag (defaulting to ``True``)."""
    cpes = []
    try:
        # ``configurations`` is a list in the NVD response
        for cfg in cve.get("configurations", []):
            for node in cfg.get("nodes", []):
                # ``cpeMatch`` is always a list of dicts in NVD v2 responses
                matches = node.get("cpeMatch", [])
                for cpe_match in matches:
                    # ``cpe_match`` may contain a ``criteria`` string (the CPE) and a ``vulnerable`` flag.
                    # If the top‑level ``vulnerable`` flag is present, use it; otherwise default to True.
                    top_vuln = cpe_match.get("vulnerable", True)
                    if top_vuln:
                        # The CPE string is stored under ``criteria`` in NVD v2 responses.
                        cpe_str = cpe_match.get("criteria")
                        if cpe_str:
                            cpes.append(cpe_str)
    except Exception as e:
        print(f"Error extracting CPEs: {e}")
    return cpes


def is_vulnerable(cpe_item):
    """Check if a CPE item is marked as vulnerable."""
    return cpe_item.get("vulnerable", False)
