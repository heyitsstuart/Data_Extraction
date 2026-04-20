#!/usr/bin/env python3
import argparse
import json
import sqlite3
from datetime import datetime


class DatabaseHelper:
    def __init__(self, db_name="nvd_data.db"):
        self.db_name = db_name
        self.conn = sqlite3.connect(db_name, check_same_thread=False)
        self.cursor = self.conn.cursor()
        self._initialize_tables()

    def _initialize_tables(self):
        # Create CVE table if not exists
        self.cursor.execute("""CREATE TABLE IF NOT EXISTS cve (
            id INTEGER PRIMARY KEY,
            cve_id TEXT UNIQUE,
            description TEXT,
            references TEXT,
            published_date TIMESTAMP,
            cwe_id TEXT,
            last_modified INTEGER,
            metadata JSON
        )""")

        # Create CPE table if not exists
        self.cursor.execute("""CREATE TABLE IF NOT EXISTS cpe (
            id INTEGER PRIMARY KEY,
            cpe_id TEXT UNIQUE,
            name TEXT,
            version TEXT,
            vendor_id TEXT,
            cpe_uri TEXT,
            published_date TIMESTAMP,
            last_modified INTEGER,
            metadata JSON
        )""")

    def validate_date_format(self, date_str, field_name):
        """Validate date format in JSON data"""
        try:
            datetime.strptime(date_str, "%Y-%m-%d")
            return True
        except ValueError:
            print(f"Invalid {field_name} date format: {date_str}")
            return False

    def normalize_date(self, date_str):
        """Convert date string to SQLite timestamp"""
        return datetime.strptime(date_str, "%Y-%m-%d").strftime("%Y-%m-%d")

    def normalize_data(self, data_type, raw_data):
        """Normalize JSON data for database insertion"""
        normalized = []
        for item in raw_data:
            try:
                if data_type == "CVE":
                    normalized.append(
                        {
                            "cve_id": item["CVE"]["CVE_data_meta"]["ID"],
                            "description": item["CVE"]["description"][
                                "description_data"
                            ][0]["text"],
                            "references": json.dumps(
                                item["CVE_data_meta"]["References"]
                            ),
                            "published_date": item["CVE_data_meta"]["Published"],
                            "cwe_id": item["CVE_data_meta"].get("CWE_ID", ""),
                            "last_modified": self.normalize_date(
                                item["CVE"]["last_modified"]
                            ),
                            "metadata": json.dumps(item.get("metadata", {})),
                        }
                    )
                elif data_type == "CPE":
                    normalized.append(
                        {
                            "cpe_id": item["cpe"]["CPE_ID"],
                            "name": item["cpe_element"][0]["name"]["content"],
                            "version": item["cpe_element"][0]["version"]["content"],
                            "vendor_id": item["cpe_element"][0]["vendor"]["vendorName"],
                            "cpe_uri": item["cpe"]["cpeIdentifier"][0]["content"],
                            "published_date": item["cpe"]["datePublished"],
                            "last_modified": self.normalize_date(item["last_modified"]),
                            "metadata": json.dumps(item.get("metadata", {})),
                        }
                    )
                else:
                    raise ValueError(f"Unsupported data type: {data_type}")
            except KeyError as e:
                print(f"Error processing {data_type} record: Missing field {e}")
                continue
            return normalized

        def bulk_insert(self, table, items):
            """Insert multiple records into a table"""
            if not items:
                return 0

            columns = ", ".join(item.keys())
            placeholders = ", ".join("?" for _ in item)
            query = f"INSERT INTO {table} ({columns}) VALUES ({placeholders})"

            try:
                self.cursor.executemany(query, [list(item.values()) for item in items])
                self.conn.commit()
                return len(items)
            except sqlite3.Error as e:
                print(f"Database error during insertion: {e}")
                self.conn.rollback()
                return 0

    def close(self):
        """Close database connection"""
        self.conn.close()


def parse_arguments():
    """Parse CLI arguments"""
    parser = argparse.ArgumentParser(
        description="Migrate NVD JSON data to SQLite database"
    )
    parser.add_argument(
        "--db-name", default="nvd_data.db", help="SQLite database file name"
    )
    parser.add_argument("--cve-file", required=True, help="Path to CVE JSON file")
    parser.add_argument("--cpe-file", required=True, help="Path to CPE JSON file")
    return parser.parse_args()


def main():
    """Entry point of the script"""
    try:
        args = parse_arguments()

        # Validate that required file arguments were provided
        if not args.cve_file or not args.cpe_file:
            raise ValueError("Both --cve-file and --cpe-file arguments are required")

        # Initialize database helper
        db = DatabaseHelper(args.db_name)

        # Process CVE data
        print("\nProcessing CVE data...")
        with open(args.cve_file, "r") as f:
            cve_data = json.load(f)

        normalized_cve = db.normalize_data("CVE", cve_data)
        if not normalized_cve:
            print("No valid CVE data to insert")
            return

        inserted_cve = db.bulk_insert("cve", normalized_cve)
        print(f"Inserted {inserted_cve} CVE records\n")

        # Process CPE data
        print("\nProcessing CPE data...")
        with open(args.cpe_file, "r") as f:
            cpe_data = json.load(f)

        normalized_cpe = db.normalize_data("CPE", cpe_data)
        if not normalized_cpe:
            print("No valid CPE data to insert")
            return

        inserted_cpe = db.bulk_insert("cpe", normalized_cpe)
        print(f"Inserted {inserted_cpe} CPE records\n")

        # Generate summary statistics
        print("Data Migration Summary:")
        print(f"Database: {args.db_name}")
        print(f"CVE records inserted: {inserted_cve}")
        print(f"CPE records inserted: {inserted_cpe}")
        print(f"Total records: {inserted_cve + inserted_cpe}")

    except Exception as e:
        print(f"\nError during migration: {str(e)}")
        raise
    finally:
        # Ensure database connection is closed even if an error occurs
        db.close()


if __name__ == "__main__":
    main()
