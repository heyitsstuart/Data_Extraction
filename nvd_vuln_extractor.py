import os
import requests
import time
import json
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

# NVD API Configuration
NVD_API_KEY = os.getenv("NVD_API_KEY")
BASE_URL_CVE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
BASE_URL_CPE = "https://services.nvd.nist.gov/rest/json/cpes/2.0"


def get_headers():
    """Returns headers with API key if available."""
    headers = {"User-Agent": "NVD-Extractor-App"}
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY
    return headers


def fetch_data(url, params=None):
    """Generic fetch function with error handling and rate limit awareness."""
    try:
        response = requests.get(url, headers=get_headers(), params=params)
        if response.status_code == 200:
            return response.json()
        elif response.status_code == 403:
            print("Error 403: Forbidden. Check your API key or rate limits.")
        elif response.status_code == 429:
            print("Error 429: Rate limit exceeded. Sleeping...")
            time.sleep(10)
            return fetch_data(url, params)
        else:
            print(f"Error {response.status_code}: {response.text}")
    except Exception as e:
        print(f"Exception occurred: {e}")
    return None


def extract_cves(limit=100):
    """Extracts CVE data from NVD."""
    print(f"Extracting up to {limit} CVEs...")
    params = {"resultsPerPage": limit}
    data = fetch_data(BASE_URL_CVE, params)
    if data:
        filename = "nvd_cve_data.json"
        with open(filename, "w") as f:
            json.dump(data, f, indent=4)
        print(f"Successfully saved CVE data to {filename}")
        return data
    return None


def extract_cpes(limit=100):
    """Extracts CPE data from NVD."""
    print(f"Extracting up to {limit} CPEs...")
    params = {"resultsPerPage": limit}
    data = fetch_data(BASE_URL_CPE, params)
    if data:
        filename = "nvd_cpe_data.json"
        with open(filename, "w") as f:
            json.dump(data, f, indent=4)
        print(f"Successfully saved CPE data to {filename}")
        return data
    return None


def main():
    print("--- NVD Vulnerability & Product Extractor ---")

    # Extract CVE Data
    cve_results = extract_cves(limit=50)

    # Respect NVD rate limits (0.6s with key, 6s without)
    delay = 1 if NVD_API_KEY else 6
    print(f"Waiting {delay}s for rate limit compliance...")
    time.sleep(delay)

    # Extract CPE Data (New Functionality)
    cpe_results = extract_cpes(limit=50)

    print("Extraction complete.")
