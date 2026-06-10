from ..logging_config import get_logger

logger = get_logger(__name__)


def extract_cpes(cve):
    """Extract vulnerable CPE matches from a CVE, with their version windows.

    The NVD v2 ``configurations`` field is a list; each configuration contains
    ``nodes``, each with a ``cpeMatch`` list. For each match we read the
    ``vulnerable`` flag (defaulting to ``True`` when absent) and, per the existing
    rule, drop non-vulnerable matches. Each kept match is returned as a record
    combining the ``criteria`` string with the four version-window bounds
    (``versionStartIncluding/Excluding``, ``versionEndIncluding/Excluding``,
    ``None`` when absent — never a sentinel) and the ``vulnerable`` flag.
    """
    cpes = []
    try:
        # ``configurations`` is a list in the NVD response
        for cfg in cve.get("configurations", []):
            for node in cfg.get("nodes", []):
                # ``cpeMatch`` is always a list of dicts in NVD v2 responses
                matches = node.get("cpeMatch", [])
                for cpe_match in matches:
                    # If the ``vulnerable`` flag is present, use it; otherwise default to True.
                    vulnerable = cpe_match.get("vulnerable", True)
                    if not vulnerable:
                        continue
                    # The CPE string is stored under ``criteria`` in NVD v2 responses.
                    cpe_str = cpe_match.get("criteria")
                    if not cpe_str:
                        continue
                    cpes.append({
                        "criteria": cpe_str,
                        "vulnerable": bool(vulnerable),
                        "version_start_including": cpe_match.get("versionStartIncluding"),
                        "version_start_excluding": cpe_match.get("versionStartExcluding"),
                        "version_end_including": cpe_match.get("versionEndIncluding"),
                        "version_end_excluding": cpe_match.get("versionEndExcluding"),
                    })
    except Exception as e:
        logger.error("error extracting CPEs: %s", e)
    return cpes


def is_vulnerable(cpe_item):
    """Check if a CPE item is marked as vulnerable."""
    return cpe_item.get("vulnerable", False)
