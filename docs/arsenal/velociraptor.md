# Velociraptor

**What:** fleet-wide endpoint hunting and DFIR collection via the VQL query language · **Team:** blue · **Platforms:** Linux / Windows / macOS · **Docs:** <https://docs.velociraptor.app/> · **Licence:** free, open source

## When to reach for it
- You need to hunt an IOC or collect forensic artifacts across hundreds of hosts in minutes.
- You want live triage (processes, registry, prefetch, $MFT) without pulling full disk images.

## Core commands
```text
# VQL hunt (run from the GUI or velociraptor query)
SELECT Pid, Name, Exe, CommandLine FROM pslist() WHERE Exe =~ "Temp"
# Deploy a packaged artifact across a hunt, e.g. Windows.Detection.Amcache
# Collect triage with the offline collector on a host with no agent
```

## Output: how to read it
Results are tabular per client; a hunt fans one artifact across the fleet and aggregates hits. The
artifact's `precondition` decides which hosts run it.

## Detection / footprint
Defender/DFIR tool. The agent is a telemetry and collection source; attackers sometimes target it, so monitor its service.

## Gotchas
- VQL is lazy and plugin-based — learn `pslist()`, `glob()`, `read_file()` first.
- A broad hunt without a precondition can be heavy; scope it.

See the recipe: [Endpoint visibility with Velociraptor](../40-blue-team/endpoint-visibility-velociraptor.md).
