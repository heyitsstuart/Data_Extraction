def extract_cpes(cve):
    """Extract CPEs from CVE configuration nodes"""
    cpes = []

    try:
        configurations = cve.get("configurations", {})
        nodes = configurations.get("nodes", [{}])

        for node in nodes:
            try:
                cpe_match = node.get("cpeMatch", {})
                if cpe_match.get("vulnerable", False):
                    cpes.extend(cpe_match.get("cpeItems", []))
            except Exception as e:
                print(f"Error processing node: {e}")
    except Exception as e:
        print(f"Error extracting CPEs: {e}")

    return cpes


def is_vulnerable(cpe_item):
    """Check if CPE is marked as vulnerable"""
    return cpe_item.get("vulnerable", False)
