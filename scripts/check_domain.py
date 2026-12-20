#!/usr/bin/env python3
"""
Check domain availability via RDAP (modern replacement for WHOIS).

RDAP returns structured JSON. A 404 from the authoritative RDAP server means
the domain is not registered. A 200 with an objectClassName of "domain" means
it is registered. Other responses are ambiguous and reported as such.

Usage:
    check_domain.py <name> [tld ...]      # check specific TLDs
    check_domain.py <name> --all          # iterate over every RDAP-capable TLD
    check_domain.py <name> --popular      # curated list of nice TLDs
"""

import argparse
import json
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional

IANA_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
USER_AGENT = "artemis-domain-check/1.0 (+local script)"
TIMEOUT = 8

POPULAR_TLDS = [
    # Classic / generic
    "com", "net", "org", "io", "co", "ai", "app", "dev", "sh", "xyz",
    # Tech-adjacent
    "tech", "tools", "run", "build", "cloud", "software", "systems",
    "computer", "codes", "engineer", "engineering", "studio", "works",
    # Short / branded
    "is", "to", "me", "so", "gg", "fm", "tv", "cc", "fyi", "new",
    # Security / defense (artemis = hunter/goddess, fits)
    "security", "guru", "expert", "ninja", "hunt",
    # Misc that occasionally look good
    "one", "site", "space", "world", "day", "live", "zone", "link",
    "wiki", "pro", "plus",
]


def fetch_rdap_bootstrap() -> dict:
    req = urllib.request.Request(IANA_BOOTSTRAP_URL, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return json.loads(resp.read())


def build_tld_map(bootstrap: dict) -> dict[str, list[str]]:
    """Return {tld: [rdap_base_url, ...]}."""
    out: dict[str, list[str]] = {}
    for entry in bootstrap.get("services", []):
        tlds, urls = entry[0], entry[1]
        for tld in tlds:
            out[tld.lower()] = urls
    return out


def rdap_query(base: str, domain: str, max_retries: int = 4) -> tuple[str, Optional[int], Optional[dict]]:
    """Return (status_text, http_code, body_json_or_none).

    Retries on 429/5xx with exponential backoff; honors Retry-After when present.
    """
    url = base.rstrip("/") + "/domain/" + domain
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/rdap+json"})
    backoff = 1.0
    for attempt in range(max_retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                data = resp.read()
                try:
                    body = json.loads(data)
                except Exception:
                    body = None
                return ("registered", resp.status, body)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return ("available", 404, None)
            if e.code in (429, 500, 502, 503, 504) and attempt < max_retries:
                retry_after = e.headers.get("Retry-After") if e.headers else None
                try:
                    wait = float(retry_after) if retry_after else backoff
                except ValueError:
                    wait = backoff
                time.sleep(min(wait, 30))
                backoff *= 2
                continue
            return (f"http-{e.code}", e.code, None)
        except (urllib.error.URLError, socket.timeout, ssl.SSLError, ConnectionError) as e:
            if attempt < max_retries:
                time.sleep(backoff)
                backoff *= 2
                continue
            return (f"error:{type(e).__name__}", None, None)
        except Exception as e:
            return (f"error:{type(e).__name__}", None, None)
    return ("error:exhausted", None, None)


def dns_has_ns(domain: str) -> Optional[bool]:
    """
    Fallback signal: if a domain resolves or has any A/AAAA record, it's registered.
    Returns True/False/None (None = unknown).
    Uses getaddrinfo which covers A and AAAA.
    """
    try:
        socket.getaddrinfo(domain, None)
        return True
    except socket.gaierror:
        return False
    except Exception:
        return None


def check_one(domain: str, rdap_bases: list[str]) -> dict:
    if not rdap_bases:
        dns = dns_has_ns(domain)
        if dns is True:
            return {"domain": domain, "status": "registered", "via": "dns"}
        if dns is False:
            return {"domain": domain, "status": "unknown-no-rdap", "via": "dns"}
        return {"domain": domain, "status": "unknown-no-rdap", "via": "none"}

    last = None
    for base in rdap_bases:
        status, code, body = rdap_query(base, domain)
        last = (status, code, base)
        if status in ("registered", "available"):
            return {"domain": domain, "status": status, "via": "rdap", "server": base}
        # otherwise try the next base url
    status, code, base = last
    return {"domain": domain, "status": status, "via": "rdap", "server": base, "http_code": code}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("name", help="the domain label to check (e.g. artemis)")
    ap.add_argument("tlds", nargs="*", help="specific TLDs to check")
    ap.add_argument("--all", action="store_true", help="check every TLD in the IANA RDAP bootstrap")
    ap.add_argument("--popular", action="store_true", help="check a curated list of popular/nice TLDs")
    ap.add_argument("--workers", type=int, default=12, help="parallel workers (default 12)")
    ap.add_argument("--json", action="store_true", help="emit JSON instead of a table")
    ap.add_argument("--confirm", action="store_true",
                    help="second-opinion check on 'available' results via python-whois + DNS")
    args = ap.parse_args()

    print(f"[+] fetching IANA RDAP bootstrap...", file=sys.stderr)
    bootstrap = fetch_rdap_bootstrap()
    tld_map = build_tld_map(bootstrap)
    print(f"[+] {len(tld_map)} TLDs have RDAP service entries", file=sys.stderr)

    if args.all:
        tlds = sorted(tld_map.keys())
    elif args.popular:
        tlds = POPULAR_TLDS
    elif args.tlds:
        tlds = [t.lstrip(".").lower() for t in args.tlds]
    else:
        tlds = POPULAR_TLDS

    print(f"[+] checking '{args.name}' across {len(tlds)} TLDs with {args.workers} workers", file=sys.stderr)

    results: list[dict] = []
    start = time.time()
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futs = {
            pool.submit(check_one, f"{args.name}.{tld}", tld_map.get(tld, [])): tld
            for tld in tlds
        }
        for fut in as_completed(futs):
            r = fut.result()
            results.append(r)
            if not args.json:
                status = r["status"]
                marker = {"available": "YES", "registered": " . ", }.get(status, " ? ")
                print(f"  [{marker}] {r['domain']:40s} {status}", file=sys.stderr)
    elapsed = time.time() - start

    if args.confirm:
        try:
            import whois  # python-whois; pip install python-whois
        except ImportError:
            print("[!] --confirm requires 'pip install python-whois' (skipping)", file=sys.stderr)
            whois = None
        if whois is not None:
            for r in results:
                if r["status"] != "available":
                    continue
                d = r["domain"]
                dns = dns_has_ns(d)
                r["dns_resolves"] = dns
                try:
                    w = whois.whois(d)
                    created = getattr(w, "creation_date", None)
                    r["whois_creation_date"] = str(created) if created else None
                    # If whois reports a creation date, the RDAP 404 was wrong.
                    if created:
                        r["status"] = "registered-per-whois"
                    elif dns:
                        r["status"] = "registered-per-dns"
                except Exception as e:
                    r["whois_error"] = f"{type(e).__name__}: {e}"

    results.sort(key=lambda r: r["domain"])

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        avail = [r for r in results if r["status"] == "available"]
        taken = [r for r in results if r["status"] == "registered"]
        other = [r for r in results if r["status"] not in ("available", "registered")]

        print()
        print(f"=== AVAILABLE ({len(avail)}) ===")
        for r in avail:
            print(f"  {r['domain']}")
        print()
        print(f"=== REGISTERED ({len(taken)}) ===")
        for r in taken:
            print(f"  {r['domain']}")
        print()
        if other:
            print(f"=== INCONCLUSIVE ({len(other)}) ===")
            for r in other:
                print(f"  {r['domain']:40s} {r['status']}")
        print()
        print(f"[done in {elapsed:.1f}s]")

    return 0


if __name__ == "__main__":
    sys.exit(main())
