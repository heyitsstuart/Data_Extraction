# NVD Vulnerability Data Extractor
# This script will be implemented to extract vulnerability data from NVD API

import requests
import json
import os
from dotenv import load_dotenv
from datetime import datetime

# Load environment variables from .env file
load_dotenv()


class NVDVulnExtractor:
    def __init__(self, api_key=None):
        # If no API key is provided, try to get it from environment variables
        self.api_key = api_key or os.getenv("NVD_API_KEY")
        self.base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def get_cves(
        self,
        results_per_page=2000,
        start_index=0,
        start_date=None,
        end_date=None,
        keyword=None,
    ):
        """
        Fetch CVE data from NVD API

        Args:
            results_per_page (int): Number of results per page
            start_index (int): Starting index for pagination
            start_date (datetime): Start date for filtering
            end_date (datetime): End date for filtering
            keyword (str): Keyword to search for

        Returns:
            dict: JSON response from NVD API or None if error
        """
        headers = {"User-Agent": "NVDVulnExtractor/1.0"}

        if self.api_key:
            headers["apiKey"] = self.api_key

        params = {"resultsPerPage": results_per_page, "startIndex": start_index}

        if start_date:
            params["pubStartDate"] = start_date.strftime("%Y-%m-%dT%H:%M:%S")
        if end_date:
            params["pubEndDate"] = end_date.strftime("%Y-%m-%dT%H:%M:%S")
        if keyword:
            params["keywordSearch"] = keyword

        try:
            response = requests.get(self.base_url, headers=headers, params=params)

            if response.status_code == 200:
                return response.json()
            else:
                print(f"Error: {response.status_code} - {response.text}")
                return None

        except requests.exceptions.RequestException as e:
            print(f"Request failed: {e}")
            return None

    def save_to_file(self, data, filename):
        """
        Save data to a JSON file

        Args:
            data (dict): Data to save
            filename (str): Output filename
        """
        with open(filename, "w") as f:
            json.dump(data, f, indent=2)
        print(f"Data saved to {filename}")

    def get_all_cves_in_date_range(self, start_date, end_date, results_per_page=2000):
        """
        Get all CVEs in a date range

        Args:
            start_date (datetime): Start date for filtering
            end_date (datetime): End date for filtering
            results_per_page (int): Number of results per page

        Returns:
            list: List of all CVEs in the date range
        """
        all_cves = []
        start_index = 0

        while True:
            cve_data = self.get_cves(
                results_per_page=results_per_page,
                start_date=start_date,
                end_date=end_date,
                start_index=start_index,
            )

            if not cve_data:
                break

            all_cves.extend(cve_data.get("vulnerabilities", []))

            # Check if we've retrieved all results
            total_results = cve_data.get("totalResults", 0)
            start_index += results_per_page

            if start_index >= total_results:
                break

        return all_cves


def main():
    """Example usage of the NVDVulnExtractor class"""

    try:
        extractor = NVDVulnExtractor()

        # Check if API key is being used
        if extractor.api_key:
            print("Using API key - higher rate limits")
        else:
            print("No API key - lower rate limits")

        # Example 1: Get recent CVEs
        print("Fetching recent CVEs...")
        recent_cves = extractor.get_cves(results_per_page=5)
        if recent_cves:
            extractor.save_to_file(recent_cves, "recent_cves.json")

        # Example 2: Search for CVEs with specific keyword
        print("Searching for Microsoft CVEs...")
        keyword_cves = extractor.get_cves(keyword="Microsoft", results_per_page=5)
        if keyword_cves:
            extractor.save_to_file(keyword_cves, "microsoft_cves.json")

        # Example 3: Get CVEs in a date range (uncomment to use)
        # print("Fetching CVEs from the last 7 days...")
        # end_date = datetime.now()
        # start_date = datetime.now().replace(day=end_date.day-7)
        # cves_in_range = extractor.get_all_cves_in_date_range(start_date, end_date)
        # print(f"Found {len(cves_in_range)} vulnerabilities")
        # extractor.save_to_file({'vulnerabilities': cves_in_range}, 'cves_in_range.json')

    except Exception as e:
        print(f"An error occurred: {e}")


if __name__ == "__main__":
    main()
