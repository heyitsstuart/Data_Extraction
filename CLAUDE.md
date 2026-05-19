# CVE Extraction & CPE Transformation Pipeline — CLAUDE.md

## 1. Overview

This module implements an **incremental cybersecurity data pipeline** that ingests vulnerability data and transforms it into structured, analysis-ready format.

The pipeline must:

1. Fetch **newly published CVEs**
2. Fetch **recently modified CVEs**
3. Merge and **deduplicate records**
4. Extract and **transform CPE data**

The system must maintain a **current, accurate, and continuously updated dataset**.

---

## 2. Tech Stack

* Python 3.10+
* requests (API calls)
* json (data handling)
* datetime (incremental windows)

---

## 3. Architecture

### Pipeline Flow

```id="k5l4s2"
NVD API 
   → Fetch Published CVEs
   → Fetch Modified CVEs
   → Merge + Deduplicate
   → Transform CVE + Extract CPEs
   → Parse & Normalize CPEs
   → Output Structured JSON
```

---

## 4. Extraction Strategy (CRITICAL)

### 4.1 Fetch Newly Published CVEs

Use:

```
last run date of the pipeline → most recent pubStartDate
```

### 4.2 Fetch Recently Modified CVEs

Use:

```
last run date of the pipeline → most recent lastModStartDate
```

### 4.3 Incremental Processing

* Maintain a stored `last_run_timestamp`
* Each pipeline run:

  * Fetch data from last run → now
* This avoids reprocessing entire datasets

---

## 5. Merge & Deduplication Logic

### Rules:

* Combine results from:

  * Published CVEs
  * Modified CVEs
* Deduplicate using:

  ```
  cve_id
  ```
* If duplicates exist:

  * Keep the **latest version** (modified data overrides published)

### Implementation Requirement:

* Use dictionary/hash map keyed by `cve_id`
* Ensure no duplicate CVEs in final dataset

---

## 6. CVE Transformation Rules

Each CVE record must include:

* `cve_id`
* `description`
* `published_date`

Handle:

* Missing fields safely
* Nested JSON structures

---

## 7. CPE Extraction Rules

Extract CPEs from:

```
cve → configurations → nodes → cpeMatch
```

### Conditions:

* Only include entries where:

  ```
  cve → configurations → nodes → cpeMatch → vulnerable == true
  ```
* Extract **ALL valid CPEs per CVE**

---

## 8. CPE Parsing & Normalization

### CPE Format:

```
cve → configurations → nodes → cpeMatch → "criteria":
"cpe:2.3:part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other"
```

### Extract Fields:

* part
* vendor
* product
* version
* update
* edition
* target_software
* target_hardware

---

### Normalization Rules:

| Symbol | Replace With | Meaning            |
| ------ | ------------ | ------------------ |
| `*`    | "ANY"        | All values         |
| `-`    | "NA"         | Not applicable     |
| `_`    | " "          | Replace with space |

Example:

```
windows_10 → windows 10
```

---

## 9. Output Data Structure

Each CVE must be structured as:

```
{
  "cve_id": "...",
  "description": "...",
  "published": "...",
  "cpes": [
    {
      "part": "...",
      "vendor": "...",
      "product": "...",
      "version": "...",
      "update": "...",
      "edition": "...",
      "target_software": "...",
      "target_hardware": "..."
    }
  ]
}
```

---

## 10. File & Component Placement

```
/project_root
│
├── /data
│   ├── /raw
│   └── /processed
│
├── /src
│   ├── extract/
│   │   └── cve_api.py
│   │
│   ├── transform/
│   │   └── cpe_parser.py
│   │
│   └── pipeline/
│       └── run_pipeline.py
│
├── /tests
│   └── test_pipeline.py
│
└── CLAUDE.md 
│ 
└──.venv/
│
└──.env
│
└──.gitignore
│
└──.python-version
│
└──pyproject.toml
│
└──README.md
│
└──uv.lock

```

---

## 11. Coding Conventions

* Use snake_case
* Use modular functions:

  * `fetch_published_cves()`
  * `fetch_modified_cves()`
  * `merge_cve_records()`
  * `extract_cpes()`
  * `parse_cpe_string()`
* Avoid duplication of logic
* Use constants for API configuration

---

## 12. Testing & Quality Bar

### Must Handle:

* CVEs with no CPEs
* CVEs with multiple CPEs
* Missing JSON fields
* Duplicate CVEs across API calls

### Validation:

* No duplicate `cve_id`
* All parsed CPE fields normalized
* Output is valid JSON

---

## 13. Safe-Change Rules

The agent MUST NOT:

* Remove deduplication logic
* Ignore modified CVEs
* Change normalization rules without explicit instruction
* Alter schema without validation

Before changes:

* Validate against sample API responses
* Ensure no data loss or duplication

---

## 14. Performance Guidelines

* Use pagination (`startIndex`)
* Limit `resultsPerPage` (50–200)
* Avoid redundant API calls
* Minimize memory usage during merging

---

## 15. Commands

### Run Pipeline:

```
python src/pipeline/run_pipeline.py
```

### Install Dependencies:

```id="w8c4p9"
pip install requests
```

---

## 16. Expected Outcome

A production-like pipeline that:

* Continuously ingests **new and updated CVEs**
* Maintains a **deduplicated, up-to-date dataset**
* Produces clean, structured CPE data for downstream storage and analysis

---

## End of File
