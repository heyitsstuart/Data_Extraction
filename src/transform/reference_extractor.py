"""Reference extraction: NVD reference objects -> {url, source, tags} records.

Each NVD reference carries a ``url``, the ``source`` that contributed it, and a
list of ``tags`` (e.g. ``Patch``, ``Exploit``, ``Vendor Advisory``) that classify
what the link is. The old pipeline kept only the bare url; this extractor retains
the source and the tag list so "is there a patch / exploit / advisory" questions
are answerable downstream. References without a url are dropped; ``source`` is
``None`` (NULL) when absent and ``tags`` defaults to an empty list.
"""


def extract_references(references):
    """Map raw NVD reference dicts to ``{url, source, tags}`` records.

    ``references`` is the raw NVD ``references`` array (or ``None``). Entries
    without a url are skipped. Returns a list (possibly empty).
    """
    records = []
    for ref in references or []:
        url = ref.get("url")
        if not url:
            continue
        records.append(
            {
                "url": url,
                "source": ref.get("source"),
                "tags": list(ref.get("tags") or []),
            }
        )
    return records
