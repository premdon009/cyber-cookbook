# Havoc

**What:** open-source C2 framework with a modern GUI (the Demon agent) · **Team:** red · **Platforms:** Linux teamserver, Windows agent · **Docs:** <https://havocframework.com/docs/welcome> · **Licence:** free, open source

## When to reach for it (in a lab)
- You want a second free C2 to compare traffic shapes and detection tells against Sliver.
- You are exercising EDR/network detections in a range.

## Detection / footprint — read this first
- The **Demon** agent beacons over HTTP(S); like any C2 the regular callback rhythm is the signal.
- Agent memory shows injection artifacts (sleep-obfuscated regions, RWX) that EDR can flag between beacons.
- Default listener profiles have network fingerprints; a Malleable-style profile reshapes them but not the *timing*.

## Output: how to read it (defender view)
Same shape as any beacon: periodic, low-variance callbacks to one endpoint, plus host-side injection.
Correlate Zeek `conn.log` intervals with Sysmon memory/thread events.

## Gotchas
- Isolated lab only — see [ethics & legal](../ethics-and-legal.md).
- Treat Havoc and Sliver as *detection practice*; the cookbook ships no implant configs or profiles.

See the recipe: [C2 concepts & infrastructure](../30-red-team/c2-concepts.md).
