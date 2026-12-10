# Caldera

**What:** automated adversary emulation — run ATT&CK techniques as chained abilities · **Team:** purple · **Platforms:** Linux / Windows / macOS agents · **Docs:** <https://caldera.readthedocs.io/en/latest/> · **Licence:** free, open source (MITRE)

## When to reach for it
- You want to test detections by emulating a technique chain end-to-end, safely and repeatably.
- You are building purple-team exercises mapped to ATT&CK.

## Core commands
```text
# Deploy the Sandcat agent on a lab host, then from the GUI/CLI:
#  - pick an adversary profile (ordered abilities, each an ATT&CK technique)
#  - run an operation; Caldera records which abilities succeeded
# REST API:
curl -s -H "KEY:ADMIN123" http://localhost:8888/api/v2/operations | jq '.[].name'
```

## Output: how to read it
Each operation logs per-ability success/failure and the command run — map those to the detections
that should have fired. Gaps are your coverage holes.

## Detection / footprint
By design it generates attacker telemetry; the agent and its C2 beacon are observable — that's the point. Run it only in your lab.

## Gotchas
- Change the default API key before exposing it anywhere.
- Abilities run real commands — scope profiles to the lab and review before running.

See the recipe: [Caldera (purple team)](../50-purple-team/caldera.md).
