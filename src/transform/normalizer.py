import re

from ..logging_config import get_logger

logger = get_logger(__name__)

_PART_CODES = {"a": "APPLICATION", "o": "OPERATING_SYSTEM", "h": "HARDWARE"}


def _normalize_field(value):
    if value == "*":
        return "ANY"
    if value == "-":
        return "NA"
    # Unescape CPE 2.3 backslash escape sequences (e.g. \/ → /)
    value = re.sub(r"\\(.)", r"\1", value)
    return value.replace("_", " ")


def normalize_cpe_string(cpe_data, is_vulnerable=False):
    """Parse and normalize a CPE criteria string into a structured dict."""
    try:
        if not isinstance(cpe_data, str):
            return None

        parts = cpe_data.split(":")
        # Expected format: cpe:2.3:part:vendor:product:version:update:edition:
        #                  language:sw_edition:target_sw:target_hw:other
        field_indices = {
            2: "part",
            3: "vendor",
            4: "product",
            5: "version",
            6: "update",
            7: "edition",
            10: "target_software",
            11: "target_hardware",
        }

        normalized = {}
        for idx, field in field_indices.items():
            raw = parts[idx] if idx < len(parts) else "-"
            if field == "part":
                normalized[field] = _PART_CODES.get(raw, _normalize_field(raw))
            else:
                normalized[field] = _normalize_field(raw)

        return normalized

    except Exception as e:
        logger.error("error normalizing CPE: %s", e)
        return None
