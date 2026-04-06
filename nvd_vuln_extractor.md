# NVD API Integration Guide for Code Agent

## 1. Legal and Usage Requirements

All NIST publications are in the public domain under Title 17 of the United States Code.

However, any application that uses or accesses the NVD must display the following notice prominently:

> "This product uses data from the NVD API but is not endorsed or certified by the NVD."

### Naming Usage Rules
- You **may** use the name "NVD" to identify the data source.
- You **may NOT** use "NVD" to imply endorsement of your product, service, or organization.

### Citation Guidance
For proper citation, including the NVD Digital Object Identifier (DOI), refer to:
- NIST Public Data Repository

---

## 2. Technical Assumptions

This system assumes:
- Familiarity with at least one programming language
- Understanding of:
  - JSON (data format)
  - RESTful APIs (HTTP-based communication)

---

## 3. API Fundamentals

### Request Structure
- All API requests use **HTTP GET**
- Each API has a **base URL**
- Query parameters are appended to filter results

### Parameter Rules
- Case-insensitive (names and values)
- Similar to filters used in:
  - NVD Advanced CVE Search
  - CVE/CPE detail pages

---

## 4. Authentication

### API Key Usage
- Passed in the request header:
apiKey:{your_key_value}


- Key is **case-sensitive**
- Benefits:
  - Higher rate limits

---

## 5. Response Format

### Encoding
- UTF-8

### Date Format
- ISO-8601
- UTC (zero offset)

---

## 6. HTTP Status Codes

### Success
- `2xx`: Request successful

### Client Errors
- `4xx`: Problem with request
  - Missing parameters
  - Invalid or mistyped parameters

### Debugging Errors
- Check response header field:
  - `message`

---

## 7. Empty Response Handling

A `200 OK` response may still return **no data** if:
- Filters are too restrictive
- Requested data did not exist at the specified time

---

## 8. JSON Response Structure

### Required Objects
- Always present
- May contain empty fields

### Optional Objects
- Only included when data exists

#### Example:
- `cvssMetricV3`:
  - Not present in most CVEs before 2016
  - May appear if older CVEs were updated

---

## 9. Rate Limits

### Without API Key
- 5 requests per 30 seconds

### With API Key
- 50 requests per 30 seconds

### Recommendation
- Sleep between requests (recommended: **6 seconds**)

---

## 10. Best Practices

### 10.1 Initial Data Population

1. Start with:
startIndex = 0

2. Increment:

startIndex += resultsPerPage

3. Continue until:

startIndex > totalResults


---

### 10.2 Maintaining Data

- Run updates **no more than once every 2 hours**

#### Use:
- `lastModStartDate` = last retrieved record timestamp
- `lastModEndDate` = current timestamp

---

### 10.3 Request Optimization

- Use default `resultsPerPage` (optimized)
- Implement request delays (~6 seconds)
- Avoid excessive parallel requests

---

### 10.4 Enterprise Implementation

- Use a **single centralized requestor**
- Ensure all systems remain synchronized with:
- CVE data
- CPE data
- Change history
- Match criteria

---

## 11. Implementation Summary

Your system must:
- Respect rate limits
- Handle pagination correctly
- Implement incremental updates
- Gracefully handle empty responses
- Log and debug using response messages
- Display required legal notice
- Avoid implying NVD endorsement

---

## 12. Compliance Checklist

- [ ] Display NVD disclaimer
- [ ] Use API key in headers
- [ ] Implement retry + sleep logic
- [ ] Handle pagination
- [ ] Support incremental updates
- [ ] Validate and handle errors
- [ ] Respect naming restrictions
- [ ] Optimize request frequency

---
