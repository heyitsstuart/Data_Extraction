
## CPE API
The CPE API is used to easily retrieve information on a single CPE record or a collection of CPE records from the Official CPE Dictionary . The dictionary contains 1,651,361 CPE Names and more than 420,000 match strings. Because of this, the NVD enforces offset-based pagination to answer requests for large collections. Through a series of smaller “chunked” responses controlled by an offset startIndex and a page limit resultsPerPage users may page through all the records in the dictionary. For more information on the full CPE specification please refer to the Computer Security Resource Center.

The URL stem for retrieving CPE information is shown below.
Base URL
`https://services.nvd.nist.gov/rest/json/cpes/2.0`
 
### Parameters
**cpeNameId** optional
`{uuid}`
This parameter returns a specific CPE record identified by a Universal Unique Identifier (UUID). Please note, `cpeNameId` only checks whether a `{uuid}` is correctly formatted. Requests for properly formatted `{uuid}` that have not been assigned to a product in the Official CPE Dictionary will return a successful response without results.

The CPE Match Criteria API response provides valid `{uuid}` values under the `cpeNameId` field.

*cpeNameId*
`https://services.nvd.nist.gov/rest/json/cpes/2.0?cpeNameId=87316812-5F2C-4286-94FE-CC98B9EAEF53`

**cpeMatchString**   optional
`{match string}`
This parameter returns CPE Names that exist in the Official CPE Dictionary, based on the value of `{match string}`.

A CPE Name is a string of characters comprised of 13 colon separated values that describe a product. In CPEv2.3 the first two values are always “cpe” and “2.3”. The 11 values that follow are referred to as the CPE components.

A CPE Match string is a single CPE string that correlates to one or many CPE Names in the Official CPE Dictionary. Because the NVD publishes CPE applicability statements for thousands of CVE each year, match strings are made to withstand changes to the Official CPE Dictionary, without requiring consistent maintenance.

*Request CPE names for Microsoft Windows 10*
`https://services.nvd.nist.gov/rest/json/cpes/2.0?cpeMatchString=cpe:2.3:o:microsoft:windows_10`

*Request CPE names for Microsoft Windows 10, version 1511*
`https://services.nvd.nist.gov/rest/json/cpes/2.0?cpeMatchString=cpe:2.3:o:microsoft:windows_10:1511`

*Request all CPE names with the vendor "Microsoft"*
`https://services.nvd.nist.gov/rest/json/cpes/2.0?cpeMatchString=cpe:2.3:*:Microsoft`

**keywordExactMatch**   optional
By default, `keywordSearch` returns any CPE record where a word or phrase is found in the metadata title or reference links.

If the value of `keywordSearch` is a phrase, i.e., contains more than one term, including `keywordExactMatch` returns only the CPE matching the phrase exactly. Otherwise, the results will contain records having any of the terms. If filtering by `keywordExactMatch`, `keywordSearch` is required. Please note, this parameter should be provided without a parameter value.

*Request all exact matches of "Microsoft Windows"*
`https://services.nvd.nist.gov/rest/json/cpes/2.0?keywordSearch=Microsoft Windows&keywordExactMatch`
Please note, the example above would not return a CPE unless the exact phrase "Microsoft Windows" appears in the metadata title or reference links.

**keywordSearch**   optional
`{keyword(s)}`
This parameter returns only the CPE records where a word or phrase is found in the metadata title or reference links.

*Request all mentions of "Red" and "Hat"*
`https://services.nvd.nist.gov/rest/json/cpes/2.0?keywordSearch=Red Hat`

*Request any CPE mentioning both "Java" and "Oracle"*
`https://services.nvd.nist.gov/rest/json/cpes/2.0?keywordSearch=Java Oracle` 
Please note, multiple `{keywords}` function like an 'AND' statement. This returns results where all keywords exist somewhere in the metadata title or reference links, though not necessarily together. Keyword search operates as though a wildcard is placed after each keyword provided. For example, providing "circle" will return results such as "circles" but not "encircle".

**lastModStartDate** & **lastModEndDate optional**
- `{start date}`
- `{end date}`    

These parameters return only the CPE records that were last modified during the specified period. If a CPE record has been modified more recently than the specified period, it will not be included in the response. If filtering by the last modified date, both `lastModStartDate` and `lastModEndDate` are required. The maximum allowable range when using any date range parameters is 120 consecutive days.

A CPE record is considered "modified" when any of the follow actions occur:

- A new CPE record is created
- An existing CPE record is modified
- An existing CPE is deprecated  

Values must be entered in the extended ISO-8601 date/time format:

[YYYY][“-”][MM][“-”][DD][“T”][HH][“:”][MM][“:”][SS][Z]  
The "T" is a literal to separate the date from the time. The Z indicates an optional offset-from-UTC. Please note, if a positive Z value is used (such as +01:00 for Central European Time) then the "+" should be encoded in the request as "%2B". The user agent may handle this automatically.

*Request all CPE records modified between the start and end datetimes*
`https://services.nvd.nist.gov/rest/json/cpes/2.0/?lastModStartDate=2021-08-04T13:00:00.000%2B01:00&lastModEndDate=2021-10-22T13:36:00.000%2B01:00`  


**matchCriteriaId**  optional
`{uuid}`  
This parameter returns all CPE records associated with a match string identified by its `{uuid}`. `matchCriteriaId` will only accept a properly formatted {uuid}.

CPE Match Criteria comes in two forms: CPE Match Strings and CPE Match String Ranges. Both are abstract concepts that are then correlated to CPE URIs in the Official CPE Dictionary. Unlike a CPE Name, match strings and match string ranges do not require a value in the part, vendor, product, or version components. The CVE API returns valid `{uuid}` within the configurations object. The Match Criteria API returns valid `{uuid}` within the `matchCriteriaId` object.

*Request all CPE names that match a uuid*
`https://services.nvd.nist.gov/rest/json/cpes/2.0?matchCriteriaId=36FBCF0F-8CEE-474C-8A04-5075AF53FAF4`  

**resultsPerPage**   optional
`{page limit}`  
This parameter specifies the maximum number of CPE records to be returned in a single API response. For network considerations, the default value and maximum allowable limit is 10,000.
  
**startIndex**    optional
`{offset}`
This parameter specifies the index of the first CPE to be returned in the response data. The index is zero-based, meaning the first CPE is at index zero.

The CPE API returns four primary objects in the response body that are used for pagination: `resultsPerPage`, `startIndex`, `totalResults`, and `products`. `totalResults` indicates the total number of CPE records that match the request parameters. If the value of `totalResults` is greater than the value of `resultsPerPage` there are more records than could be returned by a single API response and additional requests must update the `startIndex` to get the remaining records.

The best, most efficient, practice for keeping up to date with the NVD is to use the date range parameters to request only the CPE that have been modified since your last request.

*Request 20 CPE records, beginning at index 0 and ending at index 19*
`https://services.nvd.nist.gov/rest/json/cpes/2.0/?resultsPerPage=20&startIndex=0`

*Request the CPE records, beginning at index 20 and ending at index 39*
`https://services.nvd.nist.gov/rest/json/cpes/2.0/?resultsPerPage=20&startIndex=20`  


### Response
CPE API JSON Schema
This API response includes only one JSON schema for defining the structure of the response data. The following document includes information on data types, regex patterns, maximum character length, and other information that can support developers and database administrators looking to create their own local repository.

#### CPE Schema
**Response Details**  
The CPE API returns seven primary objects in the body of the response: `resultsPerPage`, `startIndex`, `totalResults`, `format`, `version`, `timestamp`, and `products`.


The `totalResults` object indicates the number of CPE records that match the request criteria, including all parameters. If the value of `totalResults` is greater than the value of `resultsPerPage`, then additional requests are necessary to return the remaining records. The parameter `startIndex` may be used in subsequent requests to identify the starting point for the next request. More information and the best practices for using `resultsPerPage` and `startIndex` are described above.

The `format` and `version` objects identify the format and version of the API response.  

`timestamp` identifies when the response was generated.

The `products` object contains an array of objects equal to the number of records returned in the response and is sorted in ascending order by the created property of the `cpe` object. The `cpe` object is explained in more detail below.

`cpe`  required  
This object contains a boolean flag indicating whether the CPE is deprecated, the `cpeName` (including the reverse solidus escape character \), the `cpeNameId`, the date and time that the CPE was added to the Official CPE Dictionary, the date and time that the CPE was last modified, as well as additional metadata under the `titles` object. If the CPE is deprecated an optional `deprecatedBy` field will provide the CPE Name that that replaces it.

## Create a local repository for the CVE & CPE records
The CPE API uses a single JSON schema to define the structure of the response data while the more complex CVE API response may contain up to four schemas. 
Each of the documents below describe a different aspect of the response but all include information on data types, regex patterns, maximum character length, and similar information that can support developers and database administrators looking to create their own local repository.

### CVE API schema
```json
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "title": "JSON Schema for NVD Common Product Enumeration (CPE) API version 2.0",
  "$id": "https://csrc.nist.gov/schema/nvd/api/2.0/cpe_api_json_2.0.schema",
  "definitions": {
    "defTitle": {
      "description": "Human readable title for CPE",
      "type": "object",
      "properties": {
        "title": {"type": "string"},
        "lang": {"type": "string"}
      },
      "required": ["title", "lang"],
	  "additionalProperties": false
    },
    "defReference": {
      "description": "Internet resource for CPE",
      "type": "object",
      "properties": {
		"ref": {
          "type": "string",
          "pattern": "^([A-Za-z][A-Za-z0-9+.-]+):(\\/\\/([^@]+@)?([A-Za-z0-9.\\-_~]+)(:\\d+)?)?((?:[A-Za-z0-9-._~]|%[A-Fa-f0-9]|[!$&'\\[\\]()*+,;=:@])+(?:\\/(?:[A-Za-z0-9-._~]|%[A-Fa-f0-9]|[!$&'\\[\\]()*+,;=:@])*)*|(?:\\/(?:[A-Za-z0-9-._~]|%[A-Fa-f0-9]|[!$&'()*+,;=:@])+)*)?(\\?(?:[A-Za-z0-9-._~]|%[A-Fa-f0-9]|[!$&'\\[\\]()*+,;=:@]|[/?])*)?(\\#(?:[A-Za-z0-9-._~]|%[A-Fa-f0-9]|[!$&'\\[\\]()*+,;=:@]|[/?])*)?$"
        },
        "type": {
          "type": "string",
          "enum": [
            "Advisory",
            "Change Log",
            "Product",
            "Project",
            "Vendor",
            "Version"
          ]
        }
      },
      "required": ["ref"],
	  "additionalProperties": false
    },
	
	"defCpe": {
		"type": "object",
		"properties": {
			"cpe": {
			  "type": "object",
			  "properties": {
				"deprecated" : {"type" : "boolean"},
				"cpeName": {"type": "string"},
				"cpeNameId": {"type": "string", "format": "uuid"},
				"created": {"type": "string", "format": "date-time"},
				"lastModified": {"type": "string", "format": "date-time"},
				"titles": {
				  "type": "array",
				  "items": {"$ref": "#/definitions/defTitle"}
				},
				"refs": {
				  "type": "array",
				  "items": {"$ref": "#/definitions/defReference"}
				},
				"deprecatedBy": {
				  "type": "array",
				  "items": {
					"type": "object",
					"properties": {
						"cpeName": {"type": "string"},
						"cpeNameId": {"type": "string", "format": "uuid"}
					}
				  }
				},
				"deprecates": {
				  "type": "array",
				  "items": {
					"type": "object",
					"properties": {
						"cpeName": {"type": "string"},
						"cpeNameId": {"type": "string", "format": "uuid"}
					}
				  }
				}
			  },
			  "required": ["cpeName", "cpeNameId", "deprecated", "lastModified", "created"],
			  "additionalProperties": false
			}
		},
		"required": ["cpe"],
		"additionalProperties": false
	}

  },
  "type": "object",
  "properties": {
	"resultsPerPage": {"type": "integer"},
	"startIndex": {"type": "integer"},
	"totalResults": {"type": "integer"},
    "format": {"type": "string"},
    "version": {"type": "string"},
    "timestamp": {"type": "string", "format": "date-time"},
    "products": {
      "description": "NVD feed array of CPE",
      "type": "array",
      "items": {"$ref": "#/definitions/defCpe"}
    }
  },
  "required": [
	"resultsPerPage",
	"startIndex",
	"totalResults",
    "format",
    "version",
	"timestamp",
    "products"
  ],
  "additionalProperties": false
}
```

### CVE API schema
```json
{
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "JSON Schema for NVD Vulnerability Data API version 2.2.3",
    "definitions": {
        "def_cve_item": {
            "properties": {
                "cve": {
                    "$ref": "#/definitions/cve_item"
                }
            },
            "required": [
                "cve"
            ],
            "additionalProperties": false
        },
        "cve_item": {
            "type": "object",
            "properties": {
                "id": {
                    "$ref": "#/definitions/cve_id"
                },
                "sourceIdentifier": {
                    "type": "string"
                },
                "vulnStatus": {
                    "type": "string"
                },
                "published": {
                    "type": "string",
                    "format": "date-time"
                },
                "lastModified": {
                    "type": "string",
                    "format": "date-time"
                },
                "evaluatorComment": {
                    "type": "string"
                },
                "evaluatorSolution": {
                    "type": "string"
                },
                "evaluatorImpact": {
                    "type": "string"
                },
                "cisaExploitAdd": {
                    "type": "string",
                    "format": "date"
                },
                "cisaActionDue": {
                    "type": "string",
                    "format": "date"
                },
                "cisaRequiredAction": {
                    "type": "string"
                },
                "cisaVulnerabilityName": {
                    "type": "string"
                },
                "cveTags": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "sourceIdentifier": {
                                "description": "The email address or UUID of the source that contributed the information",
                                "type": "string"
                            },
                            "tags": {
                                "type": "array",
                                "items": {
                                    "type": "string",
                                    "enum": [
                                        "unsupported-when-assigned",
                                        "exclusively-hosted-service",
                                        "disputed"
                                    ]
                                }
                            }
                        }
                    }
                },
                "descriptions": {
                    "type": "array",
                    "minItems": 1,
                    "items": {
                        "$ref": "#/definitions/lang_string"
                    }
                },
                "references": {
                    "type": "array",
                    "items": {
                        "$ref": "#/definitions/reference"
                    }
                },
                "metrics": {
                    "description": "Metric scores for a vulnerability as found on NVD.",
                    "type": "object",
                    "properties": {
                        "cvssMetricV40": {
                            "description": "CVSS V4.0 score.",
                            "type": "array",
                            "items": {
                                "$ref": "#/definitions/cvss-v40"
                            }
                        },
                        "cvssMetricV31": {
                            "description": "CVSS V3.1 score.",
                            "type": "array",
                            "items": {
                                "$ref": "#/definitions/cvss-v31"
                            }
                        },
                        "cvssMetricV30": {
                            "description": "CVSS V3.0 score.",
                            "type": "array",
                            "items": {
                                "$ref": "#/definitions/cvss-v30"
                            }
                        },
                        "cvssMetricV2": {
                            "description": "CVSS V2.0 score.",
                            "type": "array",
                            "items": {
                                "$ref": "#/definitions/cvss-v2"
                            }
                        }
                    }
                },
                "weaknesses": {
                    "type": "array",
                    "items": {
                        "$ref": "#/definitions/weakness"
                    }
                },
                "configurations": {
                    "type": "array",
                    "items": {
                        "$ref": "#/definitions/config"
                    }
                },
                "vendorComments": {
                    "type": "array",
                    "items": {
                        "$ref": "#/definitions/vendorComment"
                    }
                }
            },
            "required": [
                "id",
                "published",
                "lastModified",
                "references",
                "descriptions"
            ]
        },
        "cvss-v2": {
            "properties": {
                "source": {
                    "type": "string"
                },
                "type": {
                    "enum": [
                        "Primary",
                        "Secondary"
                    ]
                },
                "cvssData": {
                    "$ref": "https://csrc.nist.gov/schema/nvd/api/2.0/external/cvss-v2.0.json"
                },
                "baseSeverity": {
                    "type": "string"
                },
                "exploitabilityScore": {
                    "$ref": "#/definitions/def_subscore"
                },
                "impactScore": {
                    "$ref": "#/definitions/def_subscore"
                },
                "acInsufInfo": {
                    "type": "boolean"
                },
                "obtainAllPrivilege": {
                    "type": "boolean"
                },
                "obtainUserPrivilege": {
                    "type": "boolean"
                },
                "obtainOtherPrivilege": {
                    "type": "boolean"
                },
                "userInteractionRequired": {
                    "type": "boolean"
                }
            },
            "required": [
                "source",
                "type",
                "cvssData"
            ],
            "additionalProperties": false
        },
        "cvss-v30": {
            "properties": {
                "source": {
                    "type": "string"
                },
                "type": {
                    "enum": [
                        "Primary",
                        "Secondary"
                    ]
                },
                "cvssData": {
                    "$ref": "https://csrc.nist.gov/schema/nvd/api/2.0/external/cvss-v3.0.json"
                },
                "exploitabilityScore": {
                    "$ref": "#/definitions/def_subscore"
                },
                "impactScore": {
                    "$ref": "#/definitions/def_subscore"
                }
            },
            "required": [
                "source",
                "type",
                "cvssData"
            ],
            "additionalProperties": false
        },
        "cvss-v31": {
            "properties": {
                "source": {
                    "type": "string"
                },
                "type": {
                    "enum": [
                        "Primary",
                        "Secondary"
                    ]
                },
                "cvssData": {
                    "$ref": "https://csrc.nist.gov/schema/nvd/api/2.0/external/cvss-v3.1.json"
                },
                "exploitabilityScore": {
                    "$ref": "#/definitions/def_subscore"
                },
                "impactScore": {
                    "$ref": "#/definitions/def_subscore"
                }
            },
            "required": [
                "source",
                "type",
                "cvssData"
            ],
            "additionalProperties": false
        },
        "cvss-v40": {
            "properties": {
                "source": {
                    "type": "string"
                },
                "type": {
                    "enum": [
                        "Primary",
                        "Secondary"
                    ]
                },
                "cvssData": {
                    "$ref": "https://csrc.nist.gov/schema/nvd/api/2.0/external/cvss-v4.0.json"
                }
            },
            "required": [
                "source",
                "type",
                "cvssData"
            ],
            "additionalProperties": false
        },
        "cve_id": {
            "type": "string",
            "pattern": "^CVE-[0-9]{4}-[0-9]{4,}$"
        },
        "lang_string": {
            "type": "object",
            "properties": {
                "lang": {
                    "type": "string"
                },
                "value": {
                    "type": "string",
                    "maxLength": 4096
                }
            },
            "required": [
                "lang",
                "value"
            ],
            "additionalProperties": false
        },
        "reference": {
            "type": "object",
            "properties": {
                "url": {
					"type": "string",
					"format": "uri",
					"minLength": 1,
					"maxLength": 2048
                },
                "source": {
                    "type": "string"
                },
                "tags": {
                    "type": "array",
                    "items": {
                        "type": "string"
                    }
                }
            },
            "required": [
                "url"
            ]
        },
        "vendorComment": {
            "type": "object",
            "properties": {
                "organization": {
                    "type": "string"
                },
                "comment": {
                    "type": "string"
                },
                "lastModified": {
                    "type": "string",
                    "format": "date-time"
                }
            },
            "required": [
                "organization",
                "comment",
                "lastModified"
            ],
            "additionalProperties": false
        },
        "weakness": {
            "properties": {
                "source": {
                    "type": "string"
                },
                "type": {
                    "type": "string"
                },
                "description": {
                    "type": "array",
                    "minItems": 0,
                    "items": {
                        "$ref": "#/definitions/lang_string"
                    }
                }
            },
            "required": [
                "source",
                "type",
                "description"
            ],
            "additionalProperties": false
        },
        "config": {
            "properties": {
                "operator": {
                    "type": "string",
                    "enum": [
                        "AND",
                        "OR"
                    ]
                },
                "negate": {
                    "type": "boolean"
                },
                "nodes": {
                    "type": "array",
                    "items": {
                        "$ref": "#/definitions/node"
                    }
                }
            },
            "required": [
                "nodes"
            ]
        },
        "node": {
            "description": "Defines a configuration node in an NVD applicability statement.",
            "properties": {
                "operator": {
                    "type": "string",
                    "enum": [
                        "AND",
                        "OR"
                    ]
                },
                "negate": {
                    "type": "boolean"
                },
                "cpeMatch": {
                    "type": "array",
                    "items": {
                        "$ref": "#/definitions/cpe_match"
                    }
                }
            },
            "required": [
                "operator",
                "cpeMatch"
            ]
        },
        "cpe_match": {
            "description": "CPE match string or range",
            "type": "object",
            "properties": {
                "vulnerable": {
                    "type": "boolean"
                },
                "criteria": {
                    "type": "string"
                },
                "matchCriteriaId": {
                    "type": "string",
                    "format": "uuid"
                },
                "versionStartExcluding": {
                    "type": "string"
                },
                "versionStartIncluding": {
                    "type": "string"
                },
                "versionEndExcluding": {
                    "type": "string"
                },
                "versionEndIncluding": {
                    "type": "string"
                }
            },
            "required": [
                "vulnerable",
                "criteria",
                "matchCriteriaId"
            ]
        },
        "def_subscore": {
            "description": "CVSS subscore.",
            "type": "number",
            "minimum": 0,
            "maximum": 10
        }
    },
    "type": "object",
    "properties": {
        "resultsPerPage": {
            "type": "integer"
        },
        "startIndex": {
            "type": "integer"
        },
        "totalResults": {
            "type": "integer"
        },
        "format": {
            "type": "string"
        },
        "version": {
            "type": "string"
        },
        "timestamp": {
            "type": "string",
            "format": "date-time"
        },
        "vulnerabilities": {
            "description": "NVD feed array of CVE",
            "type": "array",
            "items": {
                "$ref": "#/definitions/def_cve_item"
            }
        }
    },
    "required": [
        "resultsPerPage",
        "startIndex",
        "totalResults",
        "format",
        "version",
        "timestamp",
        "vulnerabilities"
    ],
    "additionalProperties": false
}
```

## Make iterative requests to the CVE & CPE APIs
Start by calling the API beginning with a `startIndex` of 0. 
Successive requests should increment the `startIndex` by the value of resultsPerPage until the response's `startIndex` has exceeded the value in totalResults.

- All requests to the APIs use the HTTP GET method
- API keys are passed in the request header using `apiKey:{key value}`. Please note, the `{key value}` is case sensitive
- Note the time that each request is sent to the API.
- “Sleep” the script six seconds between requests.

## Best Practices
When properly implemented, the following practices enable users to efficiently download the complete NVD dataset and to accurately maintain this data using very few requests. 

### Initial Data Population
During initial dataset population, users should start by calling the API beginning with a `startIndex` of 0. 
Iterative requests should increment the `startIndex` by the value of `resultsPerPage` until the response's `startIndex` has exceeded the value in totalResults.

### Maintaining Data
- After initial data population has occurred, the last modified date parameters provide an efficient way to update a user's local repository and stay within the API rate limits. No more than once every two hours, automated requests should include a range where `lastModStartDate` equals the time of the last CVE or CPE received and `lastModEndDate` equals the current time.
- It is recommended that users "sleep" their scripts for six seconds between requests.
- It is recommended to use the default `resultsPerPage` value as this value has been optimized for the API response.
- Enterprise scale development should enforce these practices through a single requestor to ensure all users are in sync and have the latest CVE, Change History, CPE, and CPE match criteria information.
