def extract_cpes(cve):
    """Extract all CPEs from CVE configuration nodes, handling both top-level and item-level vulnerability flags."""
    cpes = []

    try:
        configurations = cve.get("configurations", {})
        nodes = configurations.get("nodes", [])

        for node in nodes:
            try:
                cpe_match = node.get("cpeMatch", {})
                # If the top-level "vulnerable" flag exists and is True, include all items
                top_vuln = cpe_match.get("vulnerable", None)
                items = cpe_match.get("cpeItems", [])
                for item in items:
                    # Determine vulnerability: use top-level flag if present, otherwise respect item-level flag (default True)
                    if top_vuln is not None:
                        vulnerable = top_vuln
                    else:
                        vulnerable = item.get("vulnerable", True)
                    if vulnerable:
                        cpes.append(item)
            except Exception as e:
                print(f"Error processing node: {e}")
    except Exception as e:
        print(f"Error extracting CPEs: {e}")

    return cpes


def is_vulnerable(cpe_item):
    """Check if CPE is marked as vulnerable"""
    return cpe_item.get("vulnerable", False)
