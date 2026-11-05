# CPE Extraction and Parsing Instructions for CVE Data Pipeline

## Objective

Implement robust extraction and parsing of **CPE (Common Platform Enumeration)** data from CVE records. The goal is to correctly identify all affected products for each CVE and transform raw CPE strings into structured, analyzable fields.

---

## 1. Source of CPE Data

CPE data must be extracted **directly from the CVE JSON response**, specifically from:

```
cve → configurations → nodes → cpeMatch → criteria
```

### Key Rules:

* Only process entries where:

  ```
  cve → configurations → nodes → cpeMatch → "vulnerable": true
  ```
* A CVE may contain:

  * No CPEs
  * One CPE
  * Multiple CPEs
* Ensure extraction captures **ALL CPEs associated with each CVE**

---

## 2. Extraction Logic

For each CVE:

1. Access `configurations.nodes`
2. Iterate through each node
3. Check if `cpeMatch` exists
4. Loop through each `cpeMatch` entry
5. If `vulnerable == true`, extract:

   ```
   criteria (this is the CPE string)
   ```
6. Store all valid CPEs linked to that CVE

---

## 3. CPE String Format

CPE strings follow this structure:

```
cpe:2.3:part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other
```

Example:

```
cpe:2.3:a:microsoft:windows_10:1909:*:*:*:*:*:*:*
```

---

## 4. Parsing the CPE String

Split the string using `:` as the delimiter.

Map the components as follows:

| Index | Field Name      | Description                                             |
| ----- | --------------- | ------------------------------------------------------- |
| 2     | part            | Type of product (`a`=application, `o`=OS, `h`=hardware) |
| 3     | vendor          | Organization or manufacturer                            |
| 4     | product         | Product name                                            |
| 5     | version         | Product version                                         |
| 6     | update          | Update or patch level                                   |
| 7     | edition         | Product edition                                         |
| 10    | target_software | Target software environment                             |
| 11    | target_hardware | Target hardware                                         |

---

## 5. Data Normalization Rules

When parsing each component, apply the following transformations:

### Asterisk (`*`)

* Replace with:

  ```
  "ANY"
  ```
* Meaning: applies to all possible values

---

### Hyphen (`-`)

* Replace with:

  ```
  "NA"
  ```
* Meaning: value not applicable

---

### Underscore (`_`)

* Replace with:

  ```
  space (" ")
  ```
* Example:

  ```
  windows_10 → windows 10
  ```
* This improves readability and consistency for analysis

---

## 6. Output Data Structure

Create a structured list (or table-ready format) where each record represents **a CPE linked to a CVE**.

Each record must contain:

```
{
  "cve_id": <CVE ID>,
  "part": <parsed part>,
  "vendor": <parsed vendor>,
  "product": <parsed product>,
  "version": <parsed version>,
  "update": <parsed update>,
  "edition": <parsed edition>,
  "target_software": <parsed target software>,
  "target_hardware": <parsed target hardware>
}
```

---

## 7. Relationship Handling

* One CVE → Many CPEs
* Ensure:

  * Each CPE is stored as a separate record
  * All records retain the associated `cve_id`
* For CVEs without CPE information:  
Create a CPE record with "NULL" as a value of the different cpe fields from the cpe string - the cve_id can never be NULL.
---

## 8. Error Handling

The extraction logic must:

* Handle missing keys safely (use `.get()` or try/except)

* Avoid pipeline crashes due to unexpected JSON structure

---

## 9. Expected Outcome

The final result should be:

* A clean, structured dataset of CPE records
* Fully normalized fields
* Ready for:

  * Data warehouse ingestion
  * Dimension table creation
  * Analytical queries

---

## 10. Notes

* Do NOT store raw CPE strings only — always parse and structure them
* Ensure consistency across all records
* Prioritize correctness over completeness in early iterations

---

## End of Instructions
