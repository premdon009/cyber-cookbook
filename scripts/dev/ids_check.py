"""ids_check.py ATTACK_IDS_TSV FILE... - check every ATT&CK technique ID linked in the files against
the TSV from build_attack_ids.py. Flags unknown, revoked or deprecated IDs."""
import re, sys, pathlib
if len(sys.argv) < 3:
    sys.exit(__doc__)
T = {}
for l in open(sys.argv[1], encoding="utf-8"):
    tid, st, new, name = l.rstrip("\n").split("\t"); T[tid] = (st, new, name)
bad = 0
for f in sys.argv[2:]:
    t = pathlib.Path(f).read_text()
    ids = set(re.findall(r"attack\.mitre\.org/techniques/(T1\d{3})(?:/(\d{3}))?", t))
    for a, b in sorted(ids):
        tid = a + ("." + b if b else "")
        st, new, name = T.get(tid, ("UNKNOWN", "", ""))
        if st != "active":
            bad += 1; print(f"{pathlib.Path(f).name}: {tid} {st} {('-> ' + new) if new else ''}")
    print(f"{pathlib.Path(f).name}: {len(ids)} IDs checked") if True else None
sys.exit(1 if bad else 0)
