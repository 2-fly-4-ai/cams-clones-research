"""
Validate candidate domains: fetch their homepage and check for platform fingerprints.
"""
import requests
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional

HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/122.0 Safari/537.36"
}
TIMEOUT = 10


def fetch_page(domain: str) -> Optional[str]:
    for scheme in ("https", "http"):
        try:
            r = requests.get(f"{scheme}://{domain}", headers=HEADERS,
                             timeout=TIMEOUT, allow_redirects=True)
            return r.text
        except Exception:
            continue
    return None


def validate_domain(domain: str, fingerprints: list[str]) -> dict:
    html = fetch_page(domain)
    if html is None:
        return {"domain": domain, "reachable": False, "matches": [], "confirmed": False}
    matches = [fp for fp in fingerprints if fp.lower() in html.lower()]
    return {
        "domain": domain,
        "reachable": True,
        "matches": matches,
        "confirmed": len(matches) > 0,
    }


def validate_batch(candidates: list[str], fingerprints: list[str],
                   workers: int = 10) -> list[dict]:
    results = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(validate_domain, d, fingerprints): d
                   for d in candidates}
        for fut in as_completed(futures):
            results.append(fut.result())
    return sorted(results, key=lambda x: (not x["confirmed"], x["domain"]))
