# Cisco ASA firewalls: a bootkit that outlives the patch (CVE-2025-20333 + CVE-2025-20362, 2025)

| | |
|---|---|
| **Date** | advisories, KEV entries and CISA Emergency Directive ED 25-03 all 2025-09-25; forced-action deadline 2025-09-26. Cisco says government IR agencies engaged it from 2025-05. A 2026 follow-on (FIRESTARTER) reopened the directive on 2026-04-23 |
| **CVE / CVSS** | **CVE-2025-20333** — VPN web-server buffer overflow (CWE-120), *authenticated* RCE as root, Cisco PSIRT CVSS 3.1 **9.9** (`AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H`), advisory `cisco-sa-asaftd-webvpn-z5xP8EUB`. **CVE-2025-20362** — VPN web-server missing authorization (CWE-862), *unauthenticated* access to restricted VPN URL endpoints, Cisco **6.5** (`S:U/C:L/I:L/A:N`) but NVD **8.6** (`A:H`), advisory `cisco-sa-asaftd-webvpn-YROOTUW`. Chained, they give an unauthenticated attacker full control. (CVE-2025-20363 is a separate 9.0 bug, not in KEV and not in this chain) |
| **CISA KEV** | both added 2025-09-25 (due 2025-09-26); each KEV note says it "could be chained with" the other |
| **Affected** | ASA and FTD software with the VPN web server enabled (IKEv2 client services, SSL VPN, or ASA-only Mobile User Security). Compromised hardware was ASA 5500-X (5512/5515/5525/5545/5555/5585-X) **without Secure Boot**, running 9.12 or 9.14. FMC is not affected. Fixed trains include ASA 9.12.4.72, 9.14.4.28, 9.16.4.85, 9.18.4.67, 9.20.4.10, 9.22.2.14, 9.23.1.19 and FTD 7.0.8.1, 7.2.10.2, 7.4.2.4, 7.6.2.1, 7.7.10.1 |
| **Bug class** | an auth-bypass (missing authorization) chained into a memory-corruption RCE on an internet-facing firewall, followed by a **firmware bootkit** for persistence |
| **Impact** | full control of the firewall as root, a reboot- and upgrade-surviving implant, packet capture, AAA bypass and syslog suppression. Cisco attributes it with high confidence to the ArcaneDoor actor (Talos label UAT4356) |

## Timeline
- **2024-04-24**: Talos discloses **ArcaneDoor** (CVE-2024-20353 and CVE-2024-20359) with the Line
  Runner/Line Dancer implants; CISA adds both to KEV. This is the same actor, two years earlier.
- **2025-05**: government incident-response agencies engage Cisco over new ASA activity (Cisco).
- **2025-09-25**: Cisco publishes the two advisories; CISA adds both CVEs to KEV and issues
  **Emergency Directive ED 25-03**; the UK NCSC publishes a malware analysis report on the implants.
- **2025-09-26**: ED 25-03 deadline for federal agencies to collect core dumps and patch or disconnect.
- **2025-11-05**: Cisco updates the advisories (v2.0) to add a denial-of-service exploitation variant.
- **2026-04-23**: CISA updates ED 25-03 ("V1") after Talos reports **FIRESTARTER**, a new persistence
  method; CISA publishes AR26-113A and Cisco publishes `cisco-sa-asaftd-persist-CISAED25-03`.

## How it works
The two 2025 bugs both live in the ASA/FTD VPN web server — the HTTPS service that serves the
remote-access VPN portal.

1. **Reach a restricted endpoint without logging in.** CVE-2025-20362 is a missing-authorization flaw:
   a URL that should require a session can be reached unauthenticated, which gets the attacker to code
   paths meant only for authenticated users.
2. **Overflow a buffer there.** CVE-2025-20333 is a buffer overflow in that web server. Reached through
   the first bug, it runs attacker code as **root** on the firewall. No primary source publishes the
   exact endpoints or parameters (see [what couldn't be verified](../verification-notes.md)).
3. **Install a bootkit.** On 5500-X models that lack Secure Boot, the actor modifies the bootloader —
   the NCSC calls the implant **RayInitiator**, a GRUB bootkit that survives a reboot *and* a firmware
   upgrade. (Cisco and CISA describe the change as to "ROMMON"; treating ROMMON and GRUB as the same
   thing is the cookbook's reading, not a stated fact.)
4. **Load the user-mode implant.** RayInitiator loads **LINE VIPER**, a shellcode loader that runs CLI
   commands, captures packets, bypasses AAA, and **suppresses syslog IDs 302013, 302014, 609002 and
   710005** so its connections leave no trace. It takes tasking over the HTTPS WebVPN channel or over
   ICMP, and it **reboots the device** if anyone tries a core dump or a `copy`/`verify` of
   `system:/text` — an anti-forensics trap.

```mermaid
flowchart LR
  A[Unauth request to restricted<br/>VPN endpoint<br/>CVE-2025-20362] --> B[Buffer overflow in<br/>VPN web server<br/>CVE-2025-20333]
  B --> C[Code execution as root]
  C --> D[RayInitiator GRUB bootkit<br/>survives reboot + upgrade]
  D --> E[LINE VIPER loader:<br/>packet capture, AAA bypass,<br/>syslog 302013/302014/609002/710005 off]
  E --> F[Tasked over WebVPN / ICMP;<br/>reboots on core-dump attempt]
```

!!! note "2026 update: FIRESTARTER"
    On 2026-04-23 CISA reopened ED 25-03 because Talos found **FIRESTARTER**, a UAT-4356 backdoor in
    the ASA `lina` process that persists through `CSP_MOUNT_LIST` as `/usr/bin/lina_cs`. It **survives
    patching to the September 2025 fixes and an ordinary reboot**; only a hard power cycle or a reimage
    clears it. Hunt for it with `show kernel process | include lina_cs`, the file `/usr/bin/lina_cs`,
    and entries in `/opt/cisco/platform/logs/var/log/svc_samcore.log`.

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Initial access | Chained auth-bypass + overflow on the VPN web server | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |
| Persistence | GRUB bootkit (RayInitiator) in the boot process | [T1542.003 Pre-OS Boot: Bootkit](https://attack.mitre.org/techniques/T1542/003/) |
| Defence evasion | User-mode implant hides itself | [T1014 Rootkit](https://attack.mitre.org/techniques/T1014/) |
| Blind the logs | Suppress specific syslog message IDs | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) (formerly T1562.001/.006) |
| Collection | On-device packet capture | [T1040 Network Sniffing](https://attack.mitre.org/techniques/T1040/) |
| Command & control | Tasking over HTTPS WebVPN | [T1071.001 Web Protocols](https://attack.mitre.org/techniques/T1071/001/) |
| Command & control | Tasking over ICMP | [T1095 Non-Application Layer Protocol](https://attack.mitre.org/techniques/T1095/) |
| Anti-forensics | Reboot the device on a core-dump attempt | [T1529 System Shutdown/Reboot](https://attack.mitre.org/techniques/T1529/) |

Most IDs are from the NCSC malware analysis report; T1190 is from CISA AR26-113A. CISA's AR26-113A
swaps the two CVEs' CWEs relative to Cisco and NVD — follow Cisco (see verification notes).

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). This is nation-state tradecraft against a firewall;
an authorised assessment checks exposure, version and integrity, and never touches a live implant.

- **Is the VPN web server on, and is the box internet-facing?** That is the precondition. A firewall
  with no remote-access VPN portal is not exposed to these bugs ([scanning](../../30-red-team/scanning-enumeration.md)).
- **Does the hardware have Secure Boot?** The firmware persistence only took hold on 5500-X models
  without it; EOL hardware that can't be patched has to come off the internet ([network attacks](../../30-red-team/network-attacks.md)).
- **Edge devices are a C2 foothold, not just a crossing point.** An implant on the firewall sees all
  the traffic and survives your patch ([pivoting & tunnelling](../../30-red-team/pivoting-tunnelling.md)).
- **The firewall is a logging blind spot.** If it suppresses its own syslog, the only truth is an
  integrity check of its memory and boot chain.

## Use case: defender side
- **Signals:**
  - **gaps** in syslog message IDs 302013/302014/609002/710005 where connections clearly happened —
    suppression leaves holes, not errors;
  - a device that **reboots** when you try to collect a core dump or read `system:/text`;
  - the LINE VIPER byte signature in the `system:/text` region (below);
  - FIRESTARTER artefacts: `/usr/bin/lina_cs`, a `lina_cs` kernel process, `svc_samcore.log`;
  - bootloader/ROMMON version strings or `firmware_update.log` entries that don't match a known-good
    build after an upgrade.
- **Ready-made content:** CISA's ED 25-03 supplemental guidance (the byte check and the core-dump
  procedure), Cisco's ASA forensic data-collection procedure and detection guide, and the NCSC's
  malware analysis report. **Collect forensics before you patch** — the fix removes LINE VIPER but not
  the evidence you need, and FIRESTARTER survives the fix.
- **Mitigation:**
  - upgrade to a fixed train, then **re-check** for FIRESTARTER, which the upgrade does not remove;
  - clear firmware persistence with a hard power cycle or a full reimage, not a soft reboot;
  - retire ASA hardware past end-of-support that can't run a fixed build — ED 25-03 ordered EOL 5500-X
    devices disconnected;
  - restrict and monitor management access; forward syslog off-box so suppression is visible as a gap.
- **Near the network edge:** mirror the firewall's own traffic so an on-box capture isn't your only
  record, and watch for unexpected ICMP tasking patterns at the perimeter ([NSM with Zeek/Suricata](../../40-blue-team/nsm-zeek-suricata.md)).

### Detection in practice
You cannot trust a compromised firewall to report on itself, and probing it live can trip LINE VIPER's
reboot trap. The safe check runs **offline** against a memory region you exported in the lab, looking
for the implant signature CISA published:

```python
"""asa_text_scan.py - scan a Cisco ASA memory-region dump for the LINE VIPER implant signature.
CISA ED 25-03's supplemental guidance checks the device's `system:/text` region for a 16-byte
sequence (its `more /binary ... | grep 55534154 41554156 41575756 488bb3a0`). This script runs the
same check offline against a dump you have already exported in the lab, so you never run commands at a
live, possibly-booby-trapped appliance (LINE VIPER reboots the device if it sees a core-dump attempt).
It prints each offset where the signature appears. Usage: python3 asa_text_scan.py system_text.bin ...
Exit status 1 if the signature is found."""
import sys

# The four 4-byte groups CISA lists, concatenated into one 16-byte needle.
SIG = bytes.fromhex("55534154" "41554156" "41575756" "488bb3a0")

any_found = False
for path in sys.argv[1:]:
    data = open(path, "rb").read()
    offsets = []
    i = data.find(SIG)
    while i >= 0:
        offsets.append(i)
        i = data.find(SIG, i + 1)
    if offsets:
        any_found = True
        for off in offsets:
            print(f"{path}: signature at offset 0x{off:x} ({off})")
    else:
        print(f"{path}: clean ({len(data)} bytes)")
sys.exit(1 if any_found else 0)
```

A hit means isolate the device and call in incident response; do not reboot it, because that destroys
the user-mode implant you need as evidence while leaving the firmware bootkit in place
([incident response](../../40-blue-team/incident-response-lifecycle.md)).

## Lab it
There is no ASA image to run the exploit against, and you must not look for one. Practise the offline
integrity check that keeps you away from a booby-trapped appliance.

1. **Make a clean dump.** Create a binary file of arbitrary bytes to stand in for an exported
   `system:/text` region with no implant.
2. **Make an infected dump.** Create a second file that embeds the 16-byte signature
   (`55534154 41554156 41575756 488bb3a0`) somewhere in the middle of similar noise.
3. **Scan both.** `python3 asa_text_scan.py clean.bin infected.bin`.
4. **Read the result.** The clean file reports `clean`; the infected file reports the signature and
   its offset, and the script exits non-zero.
5. **Write the response runbook.** Note the order: collect the core dump and logs first, *then* patch,
   *then* re-hunt for FIRESTARTER (`show kernel process | include lina_cs`), *then* hard power-cycle or
   reimage to clear firmware persistence.
6. **Expected output** (illustrative, from the synthetic dumps in steps 1–2):

    ```text
    clean.bin: clean (2048 bytes)
    infected.bin: signature at offset 0x400 (1024)
    ```

## Lessons
- A patch removes the user-mode implant but not a firmware bootkit or a `lina`-resident backdoor;
  plan for reimage, not just upgrade ([incident response](../../40-blue-team/incident-response-lifecycle.md)).
- A firewall that can edit its own logs is not a reliable witness; forward syslog off-box and watch
  for gaps, not just alerts ([log sources](../../40-blue-team/log-sources.md)).
- Edge appliances are prime persistence: they are exposed, rarely reimaged, and often lack endpoint
  telemetry ([EDR/XDR internals](../../20-windows/edr-xdr-internals-and-detection.md)).
- Collect forensics *before* remediating; anti-forensics traps (reboot on core dump) mean the order of
  operations is itself a control ([threat hunting](../../40-blue-team/threat-hunting.md)).
- Compare [Citrix Bleed 2](citrix-bleed-2.md), [Ivanti Connect Secure](ivanti-connect-secure.md) and
  [FortiJump](fortijump-fortimanager.md): edge and management appliances exploited before or around patch day by advanced actors ([threat intelligence](../../40-blue-team/threat-intelligence.md)).

## Sources
- [Cisco advisory cisco-sa-asaftd-webvpn-z5xP8EUB (CVE-2025-20333)](https://www.cisco.com/c/en/us/support/docs/csa/cisco-sa-asaftd-webvpn-z5xP8EUB.html): buffer overflow, CVSS 9.9, fixed releases
- [Cisco advisory cisco-sa-asaftd-webvpn-YROOTUW (CVE-2025-20362)](https://www.cisco.com/c/en/us/support/docs/csa/cisco-sa-asaftd-webvpn-YROOTUW.html): missing authorization, affected config
- [Cisco event response: continued attacks against Cisco firewalls](https://sec.cloudapps.cisco.com/security/center/resources/asa_ftd_continued_attacks): attribution to ArcaneDoor, fixed-release table, detection guide
- [CISA Emergency Directive ED 25-03](https://www.cisa.gov/news-events/directives/ed-25-03-identify-and-mitigate-potential-compromise-cisco-devices): required actions, core-dump procedure, the implant byte check
- [NVD: CVE-2025-20333](https://nvd.nist.gov/vuln/detail/CVE-2025-20333) and [CVE-2025-20362](https://nvd.nist.gov/vuln/detail/CVE-2025-20362): CVSS, CWE, KEV dates
- [NCSC malware analysis report: RayInitiator and LINE VIPER (PDF)](https://www.ncsc.gov.uk/static-assets/documents/malware-analysis-reports/RayInitiator-LINE-VIPER/ncsc-mar-rayinitiator-line-viper.pdf): GRUB bootkit, loader capabilities, syslog suppression, ATT&CK mapping (published 2025-09-25)
- [Talos: ArcaneDoor (2024)](https://blog.talosintelligence.com/arcanedoor-new-espionage-focused-campaign-found-targeting-perimeter-network-devices/): the earlier campaign and UAT4356 label
- [Cisco advisory: ASA/FTD persistence (CISA ED 25-03 follow-on)](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-persist-CISAED25-03): the 2026 FIRESTARTER persistence and detection
- [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog): both CVEs, added 2025-09-25
