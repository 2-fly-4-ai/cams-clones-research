"""
CommonCrawl CDX index search — find URLs containing platform fingerprint strings.
Note: CDX API filters on URL patterns, not HTML body content.
For body content search use the columnar index (requires AWS Athena / S3).
This module queries the CDX API for domains that appear near known clone patterns.
"""
import requests
import time

CDX_API = "http://index.commoncrawl.org/CC-MAIN-2024-10-index"
TIMEOUT = 20


def cdx_search(url_pattern: str, limit: int = 100) -> list[dict]:
    """Query CommonCrawl CDX for a URL pattern. Returns list of records."""
    params = {
        "url": url_pattern,
        "output": "json",
        "limit": limit,
        "fl": "url,timestamp,statuscode",
    }
    try:
        r = requests.get(CDX_API, params=params, timeout=TIMEOUT)
        if r.status_code == 200 and r.text.strip():
            import json
            return [json.loads(line) for line in r.text.strip().splitlines()]
    except Exception as e:
        print(f"  [commoncrawl] Error: {e}")
    return []


def extract_domains_from_cdx(records: list[dict]) -> list[str]:
    from urllib.parse import urlparse
    domains = set()
    for rec in records:
        try:
            host = urlparse(rec.get("url", "")).netloc
            if host:
                domains.add(host.lstrip("www."))
        except Exception:
            pass
    return sorted(domains)


# Patterns to search for in CommonCrawl — domains known to embed affiliate JS
PLATFORM_CDX_PATTERNS = {
    "streamate":  ["*.streamate.com/*", "*.imlive.com/*"],
    "flirt4free": ["*.flirt4free.com/affiliates/*"],
    "chaturbate": ["*.chaturbate.com/affiliates/*"],
    "bongacams":  ["*.bongacams.com/tools/*"],
    "camscom":    ["*.friendfindernetworks.com/*"],
}


def discover_via_commoncrawl(platforms: list[str] = None) -> dict[str, list[str]]:
    targets = platforms or list(PLATFORM_CDX_PATTERNS.keys())
    results = {}
    for platform in targets:
        found = set()
        for pattern in PLATFORM_CDX_PATTERNS.get(platform, []):
            print(f"  [commoncrawl] Querying: {pattern}")
            records = cdx_search(pattern)
            found.update(extract_domains_from_cdx(records))
            time.sleep(2)
        results[platform] = sorted(found)
        print(f"  [commoncrawl] {platform}: {len(found)} domains found")
    return results
