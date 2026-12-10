#!/usr/bin/env python3
"""atlas_check.py ATLAS-<release>.yaml FILE.md...  - every AML.T/M/CS id cited must exist in the release.
Run: uvx --with pyyaml python -I atlas_check.py atlas.yaml docs/80-ai/*.md
Get the YAML from raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ (ATLAS-latest.yaml names it)."""
import re, sys, yaml
found = {}
def walk(o):
    if isinstance(o, dict):
        if str(o.get("id", "")).startswith("AML.") and "name" in o:
            found[o["id"]] = o["name"]
        for v in o.values(): walk(v)
    elif isinstance(o, list):
        for v in o: walk(v)
walk(yaml.safe_load(open(sys.argv[1], encoding="utf-8")))
bad = 0
for f in sys.argv[2:]:
    for i in sorted(set(re.findall(r"AML\.(?:T|M|CS)\d{4}(?:\.\d{3})?", open(f, encoding="utf-8").read()))):
        if i not in found:
            bad += 1; print(f"MISSING  {i}  {f}")
print(f"{len(found)} ids in release; {bad} missing citations")
sys.exit(1 if bad else 0)
