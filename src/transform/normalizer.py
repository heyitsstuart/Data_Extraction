NORMALIZATION_RULES = {"*": "ANY", "-": "NA", "_": " "}


def normalize_cpe_string(cpe, is_vulnerable=False):
    """Normalize CPE string to structured format"""
    try:
        cpe = [part for part in cpe.split(":") if part]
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
                    # Additional validation needed here

        # Set vulnerable status
        normalized["vulnerable"] = is_vulnerable

        return normalized

    except Exception as e:
        print(f"Error normalizing CPE: {e}")
        return None
