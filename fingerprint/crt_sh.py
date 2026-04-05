"""
Certificate Transparency via crt.sh — find domains containing platform name patterns.
"""
import requests
import time

CRT_URL = "https://crt.sh/"
TIMEOUT = 15


def search_crt(query: str, max_results: int = 200) -> list[str]:
    """Return unique domain names from crt.sh matching query (use % as wildcard)."""
    try:
        r = requests.get(CRT_URL, params={"q": query, "output": "json"},
                         timeout=TIMEOUT)
        r.raise_for_status()
        data = r.json()
    except Exception as e:
        print(f"  [crt.sh] Error for '{query}': {e}")
        return []

    domains = set()
    for entry in data[:max_results]:
        for name in entry.get("name_value", "").split("\n"):
            name = name.strip().lstrip("*.")
            if name:
                domains.add(name)
    return sorted(domains)


PLATFORM_QUERIES = {
    "streamate":  ["%streamate%", "%imlive%"],
    "flirt4free": ["%flirt4free%"],
    "chaturbate": ["%chaturbate%"],
    "bongacams":  ["%bongacam%"],
    "camscom":    ["%friendfindernetworks%"],
}


def discover_via_crt(platforms: list[str] = None) -> dict[str, list[str]]:
    targets = platforms or list(PLATFORM_QUERIES.keys())
    results = {}
    for platform in targets:
        found = set()
        for q in PLATFORM_QUERIES.get(platform, []):
            print(f"  [crt.sh] Querying: {q}")
            found.update(search_crt(q))
            time.sleep(1)
        results[platform] = sorted(found)
        print(f"  [crt.sh] {platform}: {len(found)} domains found")
    return results
