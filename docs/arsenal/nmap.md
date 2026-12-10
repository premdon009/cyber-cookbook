# Nmap

**What:** discover hosts, ports, services and versions; script with NSE · **Team:** both · **Platforms:** Linux / Windows / macOS · **Docs:** <https://nmap.org/book/man.html> · **Licence:** free, open source

## When to reach for it
- You need an inventory of what's listening before anything else.
- You want a scripted check (NSE) for a specific service or vuln class.

## Core commands
```bash
nmap -sS -p- --min-rate 1000 10.0.0.0/24      # fast SYN sweep, all ports
nmap -sV -sC -p 22,80,443 target              # version + default scripts
nmap -sU --top-ports 50 target                # UDP (slow, do sparingly)
nmap --script "safe and smb-*" -p445 target   # NSE category
```

## Output: how to read it
`open` vs `filtered` matters — filtered means a firewall dropped the probe. `-sV` confidence and the
CPE string feed later work; `-oA base` saves all three formats for tooling.

## Detection / footprint
A scan is **noisy**: bursts of SYNs to many ports/hosts show up as [T1046/T1595](https://attack.mitre.org/techniques/T1595/) in IDS (Zeek `scan`, Suricata rules) and as many half-open connections on the target. `-T4/5` and `--min-rate` trade stealth for speed.

## Gotchas
- `-sS` needs root; unprivileged falls back to a full-connect `-sT` (louder).
- `-p-` scans all 65535 ports — slow; pair with `--min-rate` and a reason.

See the recipe: [Scanning & enumeration](../30-red-team/scanning-enumeration.md).
