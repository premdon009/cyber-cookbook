# Cobalt Strike (concepts only)

**What:** commercial, licensed C2 — covered here as **concepts**, not a tool to download · **Team:** red · **Platforms:** n/a · **Docs:** vendor-gated · **Licence:** commercial (not linked)

!!! note "Why concepts only"
    Cobalt Strike is licensed software widely abused by criminals via cracked copies. This cookbook
    does not link it, host it, or show its configuration. To learn C2 hands-on, use the free,
    self-hosted [Sliver](sliver.md) and [Havoc](havoc.md) cards. See [ethics & legal](../ethics-and-legal.md).

## The concepts worth knowing (for detection)
- **Beacon** is the implant; it calls back on an interval with jitter — the beacon *rhythm* is the
  universal detection, independent of product.
- **Malleable C2** profiles reshape HTTP(S) traffic to imitate a benign site; this changes byte
  signatures, not the periodicity or the host-side injection.
- **Named-pipe** peer-to-pipe linking lets beacons relay internally — look for unusual `\\.\pipe\` names (Sysmon EID 17/18).
- Default **stagers, pipe names and JA3** fingerprints are public; detections and threat-intel feeds (e.g. abuse.ch) track known servers.

## How a defender catches it anyway
Target behaviour, not strings: periodic callbacks (Zeek `conn.log`), injected/unbacked memory and
remote threads ([EDR/XDR internals](../20-windows/edr-xdr-internals-and-detection.md)), and anomalous
named pipes. The product may change; the primitives don't.

See the recipe: [C2 concepts & infrastructure](../30-red-team/c2-concepts.md).
