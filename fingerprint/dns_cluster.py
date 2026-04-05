"""
DNS fingerprinting: resolve NS records for known clones, cluster by nameserver,
then identify candidate new domains sharing the same NS infrastructure.
"""
import dns.resolver
import dns.exception
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional


def get_ns(domain: str) -> list[str]:
    try:
        answers = dns.resolver.resolve(domain, "NS", lifetime=5)
        return sorted(str(r).rstrip(".").lower() for r in answers)
    except Exception:
        return []


def get_a(domain: str) -> list[str]:
    try:
        answers = dns.resolver.resolve(domain, "A", lifetime=5)
        return sorted(str(r) for r in answers)
    except Exception:
        return []


def cluster_by_ns(domains: list[str], workers: int = 20) -> dict[str, list[str]]:
    """Returns {nameserver: [domains using it]}"""
    ns_map: dict[str, list[str]] = defaultdict(list)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(get_ns, d): d for d in domains}
        for fut in as_completed(futures):
            domain = futures[fut]
            for ns in fut.result():
                ns_map[ns].append(domain)
    return dict(ns_map)


def cluster_by_ip(domains: list[str], workers: int = 20) -> dict[str, list[str]]:
    """Returns {ip: [domains resolving to it]}"""
    ip_map: dict[str, list[str]] = defaultdict(list)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(get_a, d): d for d in domains}
        for fut in as_completed(futures):
            domain = futures[fut]
            for ip in fut.result():
                ip_map[ip].append(domain)
    return dict(ip_map)


def summarize_clusters(clusters: dict[str, list[str]], min_size: int = 2) -> dict:
    """Filter to clusters with at least min_size domains, sorted by size."""
    filtered = {k: v for k, v in clusters.items() if len(v) >= min_size}
    return dict(sorted(filtered.items(), key=lambda x: len(x[1]), reverse=True))
