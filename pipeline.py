#!/usr/bin/env python3
"""
Clone Site Fingerprinting Pipeline
===================================
Discovers new white-label clone sites by fingerprinting known clones
across multiple vectors: JS strings, crt.sh, CommonCrawl, DNS/NS clustering.

Usage:
  python pipeline.py --help
  python pipeline.py --platform streamate --steps crt dns validate
  python pipeline.py --platform all --steps crt commoncrawl dns validate
  python pipeline.py --validate-known --platform chaturbate
"""
import argparse
import json
import os
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).parent
DATA_FILE = ROOT / "data" / "clones.json"
RESULTS_DIR = ROOT / "results"
RESULTS_DIR.mkdir(exist_ok=True)

sys.path.insert(0, str(ROOT))

from fingerprint.crt_sh import discover_via_crt
from fingerprint.commoncrawl import discover_via_commoncrawl
from fingerprint.dns_cluster import cluster_by_ns, cluster_by_ip, summarize_clusters
from fingerprint.validator import validate_batch


def load_clones() -> dict:
    with open(DATA_FILE) as f:
        return json.load(f)


def save_results(name: str, data: dict | list):
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out = RESULTS_DIR / f"{name}_{ts}.json"
    with open(out, "w") as f:
        json.dump(data, f, indent=2)
    print(f"  => Saved: {out}")
    return out


def run_validate_known(platform: str, clones_data: dict):
    """Validate that known clones actually have the expected fingerprints."""
    info = clones_data[platform]
    fps = info["fingerprints"]
    domains = info["clones"]
    print(f"\n[validate-known] {platform} — checking {len(domains)} known clones "
          f"for fingerprints: {fps}")
    results = validate_batch(domains, fps, workers=15)
    confirmed = [r for r in results if r["confirmed"]]
    unreachable = [r for r in results if not r["reachable"]]
    no_match = [r for r in results if r["reachable"] and not r["confirmed"]]
    print(f"  Confirmed:   {len(confirmed)}/{len(domains)}")
    print(f"  Unreachable: {len(unreachable)}")
    print(f"  Reachable but no fingerprint match: {len(no_match)}")
    if no_match:
        print("  Domains with no fingerprint match:")
        for r in no_match:
            print(f"    {r['domain']}")
    save_results(f"validate_known_{platform}", results)
    return results


def run_crt(platform: str, clones_data: dict) -> list[str]:
    """Discover candidates via certificate transparency."""
    print(f"\n[crt.sh] Searching cert transparency for: {platform}")
    results = discover_via_crt([platform])
    candidates = results.get(platform, [])
    known = set(clones_data[platform]["clones"])
    new = [d for d in candidates if d not in known]
    print(f"  Total found: {len(candidates)} | New (not in known list): {len(new)}")
    save_results(f"crt_{platform}", {"all": candidates, "new_candidates": new})
    return new


def run_commoncrawl(platform: str, clones_data: dict) -> list[str]:
    """Discover candidates via CommonCrawl CDX index."""
    print(f"\n[commoncrawl] Searching CommonCrawl for: {platform}")
    results = discover_via_commoncrawl([platform])
    candidates = results.get(platform, [])
    known = set(clones_data[platform]["clones"])
    new = [d for d in candidates if d not in known]
    print(f"  Total found: {len(candidates)} | New (not in known list): {len(new)}")
    save_results(f"commoncrawl_{platform}", {"all": candidates, "new_candidates": new})
    return new


def run_dns(platform: str, clones_data: dict) -> dict:
    """Cluster known clones by NS and IP to find shared infrastructure."""
    print(f"\n[dns] Clustering {platform} clones by NS + IP...")
    domains = clones_data[platform]["clones"]
    print(f"  Resolving NS for {len(domains)} domains...")
    ns_clusters = cluster_by_ns(domains)
    ns_summary = summarize_clusters(ns_clusters, min_size=2)
    print(f"  NS clusters (>=2 domains): {len(ns_summary)}")
    for ns, doms in list(ns_summary.items())[:5]:
        print(f"    {ns}: {len(doms)} domains")

    print(f"  Resolving IPs for {len(domains)} domains...")
    ip_clusters = cluster_by_ip(domains)
    ip_summary = summarize_clusters(ip_clusters, min_size=2)
    print(f"  IP clusters (>=2 domains): {len(ip_summary)}")
    for ip, doms in list(ip_summary.items())[:5]:
        print(f"    {ip}: {len(doms)} domains")

    result = {
        "ns_clusters": ns_summary,
        "ip_clusters": ip_summary,
        "top_nameservers": list(ns_summary.keys())[:10],
        "top_ips": list(ip_summary.keys())[:10],
    }
    save_results(f"dns_{platform}", result)
    return result


def run_validate_candidates(platform: str, candidates: list[str],
                            clones_data: dict):
    """Validate candidate domains against platform fingerprints."""
    if not candidates:
        print(f"  [validate] No candidates to validate for {platform}")
        return []
    fps = clones_data[platform]["fingerprints"]
    print(f"\n[validate] Checking {len(candidates)} candidates for {platform} "
          f"fingerprints: {fps}")
    results = validate_batch(candidates, fps, workers=10)
    confirmed = [r for r in results if r["confirmed"]]
    print(f"  Confirmed new clones: {len(confirmed)}")
    for r in confirmed:
        print(f"    + {r['domain']}  matches: {r['matches']}")
    save_results(f"validated_candidates_{platform}", results)
    return confirmed


def main():
    parser = argparse.ArgumentParser(
        description="Clone site fingerprinting pipeline"
    )
    parser.add_argument(
        "--platform", default="streamate",
        help="Platform to target: streamate, flirt4free, chaturbate, bongacams, camscom, all"
    )
    parser.add_argument(
        "--steps", nargs="+",
        choices=["crt", "commoncrawl", "dns", "validate", "validate-known"],
        default=["crt", "dns", "validate"],
        help="Pipeline steps to run"
    )
    parser.add_argument(
        "--validate-known", action="store_true",
        help="Validate that known clones have expected fingerprints"
    )
    args = parser.parse_args()

    clones_data = load_clones()
    platforms = list(clones_data.keys()) if args.platform == "all" else [args.platform]

    for platform in platforms:
        if platform not in clones_data:
            print(f"Unknown platform: {platform}. "
                  f"Choose from: {list(clones_data.keys())}")
            continue

        print(f"\n{'='*60}")
        print(f"  Platform: {platform.upper()}")
        print(f"  Steps:    {args.steps}")
        print(f"{'='*60}")

        candidates = []

        if args.validate_known or "validate-known" in args.steps:
            run_validate_known(platform, clones_data)

        if "crt" in args.steps:
            candidates += run_crt(platform, clones_data)

        if "commoncrawl" in args.steps:
            candidates += run_commoncrawl(platform, clones_data)

        if "dns" in args.steps:
            run_dns(platform, clones_data)

        if "validate" in args.steps and candidates:
            # Deduplicate
            candidates = list(set(candidates))
            run_validate_candidates(platform, candidates, clones_data)

    print("\nDone.")


if __name__ == "__main__":
    main()
