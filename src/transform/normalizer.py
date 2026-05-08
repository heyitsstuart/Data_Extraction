NORMALIZATION_RULES = {"*": "ANY", "-": "NA", "_": " "}


def normalize_cpe_string(cpe_data, is_vulnerable=False):
    """Normalize CPE data to structured format"""
    try:
        if isinstance(cpe_data, dict):
            # Handle CPE dictionary (from cpeItems)
            normalized = {}

            # Map fields with normalization
            field_mapping = {
                "part": cpe_data.get("part", ""),
                "vendor": cpe_data.get("vendor", ""),
                "product": cpe_data.get("product", ""),
                "version": cpe_data.get("version", ""),
                "update": cpe_data.get("update", "-"),
                "edition": cpe_data.get("edition", "-"),
                "target_software": cpe_data.get("target_sw", "-"),
                "target_hardware": cpe_data.get("target_hw", "-"),
            }

            # Apply normalization rules
            for field, value in field_mapping.items():
                if value == "*":
                    normalized[field] = "ANY"
                elif value == "-":
                    normalized[field] = "NA"
                else:
                    normalized[field] = value.replace("_", " ")

            # Special handling for part field
            if normalized["part"] == "a":
                normalized["part"] = "APPLICATION"
            elif normalized["part"] == "o":
                normalized["part"] = "OPERATING_SYSTEM"
            elif normalized["part"] == "h":
                normalized["part"] = "HARDWARE"

            # Set vulnerable status
            normalized["vulnerable"] = is_vulnerable

            return normalized
        else:
            # Handle CPE string (legacy support)
            cpe = [part for part in cpe_data.split(":") if part]
            normalized = {}

            mapping = {
                2: "part",
                3: "vendor",
                4: "product",
                5: "version",
                6: "update",
                7: "edition",
                10: "target_software",
                11: "target_hardware",
            }

            for index, value in enumerate(cpe):
                if index in mapping:
                    normalized[mapping[index]] = value
                    if index == 2 and value == "*":
                        normalized[mapping[index]] = "APPLICATION"

            # Set vulnerable status
            normalized["vulnerable"] = is_vulnerable

            return normalized

    except Exception as e:
        print(f"Error normalizing CPE: {e}")
        return None
