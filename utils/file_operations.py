import os
import json
from datetime import datetime


def generate_timestamp(filename_suffix=""):
    return datetime.now().strftime("%Y%m%d_%H%M%S") + filename_suffix


def write_json(data, data_type, timestamp):
    # Determine subdirectory based on data_type
    if data_type.upper() == "CVE":
        subdir = "CVEs"
    elif data_type.upper() == "CPE":
        subdir = "CPEs"
    else:
        subdir = ""

    # Create full directory path
    dir_path = os.path.join("data", subdir)
    if not os.path.exists(dir_path):
        os.makedirs(dir_path)

    filename = f"{data_type}_{timestamp}.json"
    filepath = os.path.join(dir_path, filename)

    with open(filepath, "w") as f:
        json.dump(data, f, indent=4)

    print(f"Saved {len(data)} records to {filepath}")
    return filepath


def read_json(filename):
    with open(filename, "r") as f:
        return json.load(f)
