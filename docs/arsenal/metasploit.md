# Metasploit (footprint)

**What:** modular exploitation + post-exploitation framework · **Team:** red · **Platforms:** Linux / Windows · **Docs:** <https://docs.metasploit.com/> · **Licence:** Framework free, open source

!!! warning "Footprint-led"
    This card is about what Metasploit **leaves behind**, so you can detect it. Keep any hands-on use
    to your own lab and authorised engagements — see [ethics & legal](../ethics-and-legal.md).

## When to reach for it (in a lab)
- You are practising against an intentionally vulnerable target (Metasploitable, HTB retired boxes).
- You want to understand a public exploit's mechanics before you can detect it.

## Detection / footprint — read this first
- **Meterpreter** is classically **in-memory, injected into a host process** (`notepad.exe`,
  `rundll32.exe`) — Sysmon EID 8 (CreateRemoteThread) / EID 10 (process access to LSASS) and unbacked
  memory regions (RWX) are the tells; see [EDR/XDR internals](../20-windows/edr-xdr-internals-and-detection.md).
- Default **TLS C2** has recognisable certificate and JA3/JA3S fingerprints; Zeek/Suricata catch them.
- `msfvenom` stagers and default module artifacts are heavily signatured by AV/YARA.
- Post-ex modules touch LSASS, create services (EID 7045) and scheduled tasks — map to [persistence](../20-windows/persistence.md).

## Output: how to read it (defender view)
Look for the injection + network pair: an Office/utility process spawning a thread into another, then
a long-lived outbound TLS flow to a raw IP.

## Gotchas
- Defaults are noisy and signatured — real operators change them, which is exactly why detection must target behaviour, not strings.

Related: [Scanning & enumeration](../30-red-team/scanning-enumeration.md), [OPSEC & detection awareness](../30-red-team/opsec-detection-awareness.md).
