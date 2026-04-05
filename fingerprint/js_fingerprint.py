"""
JS/Asset fingerprinting: fetch a page and search for platform-specific strings.
"""
import requests
from typing import Optional

HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/122.0 Safari/537.36"
}
TIMEOUT = 10


def fetch_html(domain: str) -> Optional[str]:
    for scheme in ("https", "http"):
        try:
            r = requests.get(f"{scheme}://{domain}", headers=HEADERS,
                             timeout=TIMEOUT, allow_redirects=True)
            return r.text
        except Exception:
            continue
    return None


def check_fingerprints(domain: str, fingerprints: list[str]) -> dict:
    html = fetch_html(domain)
    if html is None:
        return {"domain": domain, "reachable": False, "matches": []}
    matches = [fp for fp in fingerprints if fp.lower() in html.lower()]
    return {
        "domain": domain,
        "reachable": True,
        "matches": matches,
        "confirmed": len(matches) > 0,
    }
