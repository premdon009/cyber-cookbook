#!/usr/bin/env python3
"""build_attack_ids.py enterprise-attack.json > attack_ids.tsv - ID, status, replacement, name.
Get the JSON from github.com/mitre-attack/attack-stix-data (enterprise-attack/enterprise-attack.json)."""
import json, sys

objs = json.load(open(sys.argv[1], encoding="utf-8"))["objects"]
ext = lambda o: next((r["external_id"] for r in o.get("external_references", [])
                      if r.get("source_name") == "mitre-attack"), None)
by_ref = {o["id"]: o for o in objs if o.get("type") == "attack-pattern" and ext(o)}
revoked_by = {r["source_ref"]: r["target_ref"] for r in objs
              if r.get("type") == "relationship" and r.get("relationship_type") == "revoked-by"}
for ref, o in sorted(by_ref.items(), key=lambda kv: ext(kv[1])):
    status = "revoked" if o.get("revoked") else "deprecated" if o.get("x_mitre_deprecated") else "active"
    new = ext(by_ref[revoked_by[ref]]) if ref in revoked_by and revoked_by[ref] in by_ref else ""
    print(f"{ext(o)}\t{status}\t{new}\t{o['name']}")
