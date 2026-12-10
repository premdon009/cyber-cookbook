"""attack_redirects.py REPO - find ATT&CK technique IDs in REPO/docs/ whose attack.mitre.org page is now
a redirect (renumbered). Skips docs/dev/, whose rename table cites old IDs on purpose."""
import re, sys, urllib.request, concurrent.futures as cf
from pathlib import Path
UA = "Mozilla/5.0 (X11; Linux x86_64) cyber-cookbook-linkcheck/1.0"  # same as scripts/check_links.py
root = Path(sys.argv[1])
ids = {}
for md in (root / "docs").rglob("*.md"):
    if (root / "docs" / "dev") in md.parents:
        continue
    for m in re.finditer(r"\bT(1\d{3})(?:[./](\d{3}))?\b", md.read_text(encoding="utf-8")):
        tid = "T" + m.group(1) + ("." + m.group(2) if m.group(2) else "")
        ids.setdefault(tid, set()).add(str(md.relative_to(root)))
def check(tid):
    url = "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        html = urllib.request.urlopen(req, timeout=30).read().decode("utf-8", "replace")
    except Exception as e:
        return tid, "ERROR " + str(e), ""
    r = re.search(r'http-equiv="refresh" content="0; url=/techniques/([^"]+)"', html)
    if r:
        new = r.group(1).strip("/").replace("/", ".")
        return tid, "REDIRECT", new
    t = re.search(r"<title>([^<,]*)", html)
    return tid, "OK", t.group(1) if t else ""
with cf.ThreadPoolExecutor(8) as ex:
    for tid, status, info in sorted(ex.map(check, ids)):
        if status != "OK":
            print(f"{status}\t{tid}\t-> {info}\t{', '.join(sorted(ids[tid]))}")
        else:
            print(f"OK\t{tid}\t{info}")
