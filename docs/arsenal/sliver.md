# Sliver

**What:** open-source, cross-platform C2 framework (BishopFox) · **Team:** red · **Platforms:** Linux / Windows / macOS · **Docs:** <https://sliver.sh/docs> · **Licence:** free, open source

## When to reach for it (in a lab)
- You want a free, modern C2 to learn how beacons, listeners and implants behave — and how to detect them.
- You are building a purple-team range to test C2 detections.

## Detection / footprint — read this first
- Implants beacon on an interval with jitter; the **periodic callback** to one host is the primary tell (Zeek `conn.log` regular intervals, long-lived flows).
- Default transports (mTLS, HTTP(S), DNS, WireGuard) each have fingerprints — DNS mode shows the long-query-name pattern covered in [egress controls](../40-blue-team/egress-controls-dns-web-filtering.md).
- Implant processes show unbacked/RWX memory and injected threads — EDR territory.

## Output: how to read it (defender view)
A host making evenly spaced connections to a single external endpoint, with little human-paced
variation, is beaconing — pivot to the process and its memory.

## Gotchas
- Run it **only** in an isolated lab — see [ethics & legal](../ethics-and-legal.md).
- Operators reshape traffic to blend in; detection should target the beacon *rhythm*, not a byte signature.

See the recipe: [C2 concepts & infrastructure](../30-red-team/c2-concepts.md).
