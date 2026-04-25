import argparse
from utils.nvd_library import NVDExtractor
from utils.file_operations import generate_timestamp
from datetime import datetime, timedelta
from config.app_config import AppConfig  # <-- now imported and used


def main():
    # Parse CLI arguments -------------------------------------------------
    parser = argparse.ArgumentParser(description="NVD Data Extractor")
    parser.add_argument(
        "--cve-limit",
        type=int,
        default=50,
        help="Number of CVE entries to extract per page (default: 50)",
    )
    parser.add_argument(
        "--keywords",
        type=str,
        default="",
        help='Comma-separated keywords for filtering (e.g., "Microsoft,Red Hat")',
    )
    parser.add_argument(
        "--exact-match", action="store_true", help="Require exact keyword match"
    )
    parser.add_argument(
        "--cve-date",
        type=str,
        default="",
        help="Date range for CVEs published date (YYYY-MM-DD,YYYY-MM-DD) (default: last 30 days)",
    )
    parser.add_argument(
        "--venv-upgrade", action="store_true", help="Create/update virtual environment"
    )
    args = parser.parse_args()

    # Upgrade virtual environment -----------------------------------------
    if args.venv_upgrade:
        NVDExtractor.create_venv_if_not_exists()
        return

    # --------------------------------------------------------------------
    # CPE date range is automatically derived from CVE date range
    # No need for separate CPE date validation
    # --------------------------------------------------------------------

    # Validate API key ----------------------------------------------------
    # Using AppConfig guarantees the key is read from .env and is accessible
    app_cfg = AppConfig()
    if not app_cfg.NVD_API_KEY:
        print("Error: NVD_API_KEY not set in .env file")
        return

    extractor = NVDExtractor()

    # --------------------------------------------------------------------
    # Process optional date‑range arguments (default last 30 days)
    # --------------------------------------------------------------------
    cve_date_range = None
    cpe_date_range = None

    if args.cve_date:
        cve_date_range = args.cve_date.split(",")
        if len(cve_date_range) != 2:
            print("Invalid CVE date range format. Use YYYY-MM-DD,YYYY-MM-DD")
            return


    # Set default to last 30 days if no date specified
    if cve_date_range is None:
        end_date = datetime.now()
        start_date = end_date - timedelta(days=30)
        cve_date_range = [start_date.strftime("%Y-%m-%dT%H:%M:%S"), end_date.strftime("%Y-%m-%dT%H:%M:%S")]

    if cpe_date_range is None:
        end_date = datetime.now()
        start_date = end_date - timedelta(days=30)
        cpe_date_range = [start_date.strftime("%Y-%m-%dT%H:%M:%S"), end_date.strftime("%Y-%m-%dT%H:%M:%S")]

    # --------------------------------------------------------------------
    # Extract CVE data -----------------------------------------------------
    # --------------------------------------------------------------------
    cve_data = extractor.get_cves(args.cve_limit, cve_date_range)
    if cve_data:
        # Create a timestamped filename and save the JSON file
        timestamp_cve = generate_timestamp("_cve")
        cve_file = extractor.save_data(cve_data, "CVE", timestamp_cve)
        # cve_file now holds the path of the written file (accessed above)
    else:
        cve_file = None

    # --------------------------------------------------------------------
    # Extract CPE data from CVE data (not direct API) ---------------------
    # --------------------------------------------------------------------
    cpe_data = []
    if cve_file:
        print("Extracting CPE data from CVE records...")
        cpe_data = NVDExtractor.extract_cpes_from_cve_file(cve_file)
        if cpe_data:
            timestamp_cpe = generate_timestamp("_cpe")
            cpe_file = extractor.save_data(cpe_data, "CPE", timestamp_cpe)
        else:
            print("No CPE data found in CVE records.")
            cpe_file = None
    else:
        cpe_file = None

    # --------------------------------------------------------------------
    # Summary output (optional – demonstrates that the variables are used)
    # --------------------------------------------------------------------
    if cve_file or cpe_file:
        print("\n--- Extraction Summary ---")
        if cve_file:
            print(f"CVE data saved to : {cve_file}")
        if cpe_file:
            print(f"CPE data saved to : {cpe_file}")
        else:
            print("No CPE data extracted.")
    else:
        print("\nNo data was extracted.")


if __name__ == "__main__":
    main()