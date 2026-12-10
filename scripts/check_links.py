"""Check every URL in resources.yml and every external link in docs/**/*.md.

Usage:  uv run python scripts/check_links.py [--only-resources] [--workers 16]

Exit 1 only on hard failures (404/410, DNS / connection errors). Sites that block
bots (401/403/429/503 and similar) are reported as WARN so you can check them by hand.
Once a WARN has been checked by hand and found live, add its host or URL prefix to KNOWN_BLOCKED:
it is then reported as KNOWN and left out of the WARN count. A 404/410 from it still FAILs.
"""

from __future__ import annotations

import argparse
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from _resources import ROOT, load

UA = "Mozilla/5.0 (X11; Linux x86_64) cyber-cookbook-linkcheck/1.0"
HARD = {404, 410}
# Sites that refuse this checker (403 or a bot challenge) but were confirmed live by hand in a browser,
# a fetch tool or a recent Wayback 200. Re-check them by hand now and then and update the date.
# Prefix -> date last confirmed. sec.gov wants a declared contact address in the User-Agent, which a
# shared script shouldn't carry, so its filings are confirmed by hand instead.
KNOWN_BLOCKED = {
    "https://genai.owasp.org/": "2026-12-10",
    "https://sec.gov/Archives/edgar/": "2026-12-10",
    "https://www.sec.gov/Archives/edgar/": "2026-12-10",
    "https://horizon3.ai/attack-research/": "2026-12-10",
    "https://www.horizon3.ai/attack-research/": "2026-12-10",
    "https://www.cisco.com/c/en/us/support/docs/csa/": "2026-12-10",
    "https://www.gao.gov/products/": "2026-12-10",
    "https://www.intel.com/content/www/us/en/security-center/": "2026-12-10",
    "https://www.splunk.com/en_us/": "2026-12-10",
    "https://www.hhs.gov/hipaa/": "2026-12-10",
    "https://www.iso.org/standard/": "2026-12-10",
}
LINK_RE = re.compile(r"\]\((https?://[^)\s]+)\)|<(https?://[^>\s]+)>")


def collect(only_resources: bool) -> dict[str, set[str]]:
    urls: dict[str, set[str]] = {}
    _, resources = load()
    for r in resources:
        for key in ("url", "repo"):
            if r.get(key):
                urls.setdefault(r[key].split("#")[0], set()).add(f"resources.yml: {r['name']}")
    if not only_resources:
        for md in (ROOT / "docs").rglob("*.md"):
            if md.parent.name in ("resources", "note-templates"):  # generated / placeholders
                continue
            for m in LINK_RE.finditer(md.read_text(encoding="utf-8")):
                url = (m.group(1) or m.group(2)).split("#")[0]
                urls.setdefault(url, set()).add(str(md.relative_to(ROOT)))
    return urls


def probe(url: str) -> tuple[str, str]:
    ctx = ssl.create_default_context()
    for method in ("HEAD", "GET"):
        req = urllib.request.Request(url, method=method, headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=20, context=ctx) as resp:
                final = resp.geturl()
                note = f" -> {final}" if final.rstrip("/") != url.rstrip("/") else ""
                return "OK", f"{resp.status}{note}"
        except urllib.error.HTTPError as e:
            if method == "HEAD" and e.code in (400, 403, 404, 405, 429, 501):
                continue  # many servers mishandle HEAD; retry with GET
            return ("FAIL" if e.code in HARD else "WARN"), str(e.code)
        except Exception as e:  # DNS, TLS, timeout, connection reset
            if method == "HEAD":
                continue
            if "timed out" in str(e) or isinstance(e, TimeoutError):
                return "WARN", "timeout"  # often network/geo blocking, not a dead site
            if "Network is unreachable" in str(e):
                return "WARN", "network unreachable"  # no route from this machine (e.g. IPv6-only fallback)
            return "FAIL", type(e).__name__ + ": " + str(e)[:80]
    return "FAIL", "unreachable"


def probe_with_retry(url: str) -> tuple[str, str]:
    # Hosts such as web.archive.org refuse or reset connections when many arrive at once; a refusal
    # from a host that is up is rate limiting, not a dead link, so back off and try again.
    for attempt in range(3):
        status, detail = probe(url)
        if status != "FAIL" or not any(s in detail for s in ("refused", "reset")):
            break
        time.sleep(10 * (attempt + 1))
    return status, detail


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only-resources", action="store_true")
    ap.add_argument("--workers", type=int, default=16)
    args = ap.parse_args()

    urls = collect(args.only_resources)
    with ThreadPoolExecutor(args.workers) as pool:
        results = dict(zip(urls, pool.map(probe_with_retry, urls)))
    # Retries inside the burst can still hit a host that is throttling; re-probe those one at a
    # time once the pool has finished, so the host has calmed down.
    for url, (status, detail) in list(results.items()):
        if status == "FAIL" and any(s in detail for s in ("refused", "reset")):
            time.sleep(5)
            results[url] = probe(url)

    counts = {"OK": 0, "WARN": 0, "KNOWN": 0, "FAIL": 0}
    for url in sorted(urls):
        status, detail = results[url]
        if status == "WARN" and any(url.startswith(k) for k in KNOWN_BLOCKED):
            status = "KNOWN"
        counts[status] += 1
        if status != "OK" or "->" in detail:
            where = ", ".join(sorted(urls[url]))
            print(f"{status:5} {detail:>8}  {url}  [{where}]")
    print(f"\n{len(urls)} URLs: {counts['OK']} ok, {counts['WARN']} warn, "
          f"{counts['KNOWN']} known-blocked (checked by hand), {counts['FAIL']} fail")
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
