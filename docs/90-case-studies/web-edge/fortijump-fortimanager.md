# FortiJump: one FortiManager, every firewall's configuration (CVE-2024-47575, 2024)

| | |
|---|---|
| **Date** | exploited from at least 2024-06-27 (Mandiant); Fortinet warned customers privately from 2024-10-13; advisory FG-IR-24-423, NVD record and CISA KEV entry all 2024-10-23 |
| **CVE / CVSS** | **CVE-2024-47575**, missing authentication for a critical function (CWE-306) in FortiManager's `fgfmd` daemon. CVSS 3.1 **9.8** from both Fortinet and NVD (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) |
| **CISA KEV** | added 2024-10-23, due 2024-11-13; known ransomware use "Unknown" |
| **Affected** | FortiManager 6.2.0–6.2.12, 6.4.0–6.4.14, 7.0.0–7.0.12, 7.2.0–7.2.7, 7.4.0–7.4.4 and 7.6.0; FortiManager Cloud 7.0, 7.2 and 7.4 (and every 6.4 release); older FortiAnalyzer models with the FortiManager feature turned on. Fixed in 6.2.13, 6.4.15, 7.0.13, 7.2.8, 7.4.5 and 7.6.1 |
| **Bug class** | missing authentication on the device-management channel (FGFM, TCP/541) that FortiGate firewalls use to report to FortiManager |
| **Impact** | Mandiant counted 50+ potentially compromised FortiManagers across industries. Their attacker copied the configuration of every FortiGate each one managed: IP addresses, credentials, VPN and RADIUS secrets, and admin password hashes. No malware, persistence or lateral movement was found at the time of publication |

## Timeline
- **2024-06-27**: Mandiant's earliest observed exploitation. Several FortiManagers receive FGFM
  connections on TCP/541 from the same address; an archive of configuration files is written to
  `/tmp/.tm`, and a similar amount of data leaves over HTTPS.
- **2024-09-22**: a second wave. Mandiant's timeline shows an inbound FGFM connection, then a new,
  unauthorised device registered in FortiManager seconds later; the archive is uploaded on
  **2024-09-23**.
- **2024-10-13**: Fortinet starts emailing FortiManager customers in advance. Some customers say
  they never got the notice. The same day, researcher Kevin Beaumont warns publicly about an
  exploited FortiManager flaw; he later calls it "FortiJump".
- **2024-10-23**: Fortinet publishes FG-IR-24-423 with fixes, workarounds and IOCs. NVD publishes the
  CVE, and CISA adds it to the Known Exploited Vulnerabilities catalog.
- **2024-10-24**: Mandiant publishes its investigation and names the actor UNC5820, a new cluster
  whose motive and location it can't assess. Fortinet adds workarounds for two more ways an
  unregistered device can be added (syslog and FortiGuard updates).
- **2024-11-07**: Fortinet adds a recommendation to change the credentials on managed devices.
- **2024-11-13**: the KEV deadline for US federal agencies.
- **2024-11-27**: Fortinet's last revision of the advisory, adding a final IOC.

## How it works
1. **The management channel.** FortiGate firewalls connect to FortiManager over FGFM on TCP/541 to
   receive policies and report status. Branch firewalls often sit on changing internet addresses,
   so FGFM is often reachable from the whole internet by design.
2. **The missing check.** `fgfmd`, the daemon behind FGFM, accepted certain requests without
   checking that they came from a device the administrator had approved. Fortinet's description
   is "execute arbitrary code or commands via specially crafted requests". Researchers quoted by
   the press add that the attacker needs a valid Fortinet device certificate, which can be taken
   from any Fortinet device; Fortinet doesn't say this.
3. **A rogue device joins.** In Mandiant's cases the attacker's own device, with a FortiManager
   virtual-machine serial number, registered as an "unregistered device". FortiManager logged it as
   added by `localhost`. Those log lines are the clearest evidence.
4. **Collect and send.** A script ran on the FortiManager, packed the managed devices'
   configurations, the device list (`devices.txt`) and the global policy database into a gzip
   archive at `/tmp/.tm`, and uploaded it over HTTPS: about 1.8 MB.
5. **Why that hurts.** Those configurations are a map of the network and the keys to it: every
   firewall's addresses, admin accounts with hashed passwords, VPN pre-shared keys and directory
   (LDAP, RADIUS, TACACS+) secrets. Fortinet's advice is to assume they were all taken and to change
   them.

```mermaid
flowchart LR
  A[Attacker's device<br/>with a Fortinet cert] -->|FGFM TCP/541| B[Internet-facing<br/>FortiManager]
  B -->|'Unregistered device<br/>localhost add succeeded'| C[Rogue device registered]
  C -->|crafted requests| D[Commands run on FortiManager]
  D --> E["/tmp/.tm: configs of<br/>every managed FortiGate"]
  E -->|HTTPS, ~1.8 MB| F[(Attacker server)]
  F -.-> G[Credentials, VPN keys,<br/>network map for later use]
```

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Resource development | A valid Fortinet device certificate (reported by researchers, not by Fortinet) | [T1588.004](https://attack.mitre.org/techniques/T1588/004/) |
| Initial access | Unauthenticated requests to `fgfmd` over FGFM (TCP/541) | [T1190](https://attack.mitre.org/techniques/T1190/) |
| Execution | Commands run on FortiManager; the exact requests weren't logged | [T1059](https://attack.mitre.org/techniques/T1059/) |
| Collection | Configurations of every managed FortiGate, the device list and policy database | [T1602.002](https://attack.mitre.org/techniques/T1602/002/), [T1005](https://attack.mitre.org/techniques/T1005/) |
| Credential access | Credentials, VPN keys and FortiOS password hashes inside those configs | [T1552.001](https://attack.mitre.org/techniques/T1552/001/) |
| Collection | Files packed with gzip into `/tmp/.tm` | [T1560.001](https://attack.mitre.org/techniques/T1560/001/), [T1074.001](https://attack.mitre.org/techniques/T1074/001/) |
| Exfiltration | The archive uploaded over HTTPS to an attacker server | [T1048.002](https://attack.mitre.org/techniques/T1048/002/) |

## Use case: attacker side
Read [Ethics & legal](../../ethics-and-legal.md) first: everything here is for defending systems you
own or are authorised to test.

- **Why the management server:** one FortiManager holds the configuration of tens or hundreds of
  firewalls. Breaking into it once is worth more than breaking into each firewall in turn.
- **Why it was quiet:** no malware, no persistence and a 1.8 MB upload. The attacker took data and
  left, so a host scan afterwards finds nothing; only the logs and the network show it happened.
- **Exposure by design:** FGFM has to be reachable by remote firewalls, so it is often open to the
  internet, and a protocol meant for devices is easy to forget when auditing exposed services.
- **Collect now, use later:** Mandiant saw no use of the stolen data at publication. Credentials and
  VPN keys keep their value until someone changes them, so the harm can come months later.

## Use case: defender side
- **Signals:**
  - FortiManager event log (`subtype=dvm`): `operation="Add device"` with `Unregistered device
    localhost add succeeded`, `Added unregistered device to unregistered table`, and `operation="Modify
    device"` editing a device with a FortiManager VM serial (`FMG-VM…`);
  - files: `/tmp/.tm` or `/var/tmp/.tm`; new lines in `/fds/data/unreg_devices.txt`; the device-list
    files Mandiant lists;
  - network: FGFM (TCP/541) from an address that isn't one of your FortiGates, followed by an HTTPS
    upload from the FortiManager to a host it doesn't normally contact;
  - inventory: a device name or serial in FortiManager that nobody added.
- **Ready-made content:** Fortinet's advisory lists the log lines, files, serial numbers and IP
  addresses. Mandiant's post lists its own IOCs and the names of its Google SecOps rules (for example
  *Suspicious FortiManager Inbound and Outbound Connection*), and suggests baselining "Add device" and
  "Modify device" events and checking the device list every day.
- **Mitigation:**
  - upgrade to a fixed release; Fortinet notes that a fixed FortiManager still *logs* the attempts;
  - `set fgfm-deny-unknown enable` (7.0.12+, 7.2.5+, 7.4.3+) so unknown devices can't register;
  - a local-in policy that accepts TCP/541 only from your FortiGates' addresses, then denies it;
  - a custom CA for FGFM (`fgfm-ca-cert`, `fgfm-cert-exclusive`), so a certificate from some other
    Fortinet device isn't enough;
  - management interfaces reachable only from an admin network, never from the internet;
  - if compromised: keep the old FortiManager offline for forensics, build a fresh one, and change
    every credential Fortinet lists (admin accounts, VPN keys, LDAP/RADIUS/TACACS+, SNMP, HA keys).
- **What would have broken the chain earliest:** TCP/541 open only to the company's own FortiGates.
  The June 2024 connections came from an attacker's address and would have been dropped.

### Detection in practice
Start with the FortiManager's own event log, which records the rogue device the moment it is added.
Send it to your SIEM as syslog and use this rule:

```yaml
title: FortiManager Unregistered Device Added or Edited
id: 8f3c2a71-6d5e-4b9a-a2c4-1e7f9d05b3c8
status: experimental
description: |
    FortiManager event-log entries that Fortinet and Mandiant list as signs of CVE-2024-47575
    (FortiJump): an unregistered device added to the device manager by "localhost", or a device
    edited with a FortiManager VM serial number. On a patched FortiManager the same entries mean a
    failed attempt, which still tells you someone is probing TCP/541.
references:
    - https://www.fortiguard.com/psirt/FG-IR-24-423
    - https://cloud.google.com/blog/topics/threat-intelligence/fortimanager-zero-day-exploitation-cve-2024-47575
author: cyber-cookbook
date: 2026-12-10
tags:
    - attack.initial-access
    - attack.t1190
logsource:
    product: fortimanager
    service: event
detection:
    selection_add:
        subtype: 'dvm'
        operation: 'Add device'
        changes|contains: 'Unregistered device'
    selection_table:
        subtype: 'dvm'
        changes|contains: 'unregistered table'
    selection_edit:
        subtype: 'dvm'
        operation: 'Modify device'
        changes|contains: 'SN FMG-VM'
    condition: 1 of selection_*
falsepositives:
    - Repeated attempts against a patched FortiManager (Fortinet says the entries can keep appearing)
    - A FortiManager VM genuinely managed by this one, which is rare
level: high
```

If the logs on the FortiManager can't be trusted, the network can still show the shape of the attack.
This hunt runs on Zeek connection logs:

```sql
-- fgfm_probe_then_upload.sql - DuckDB over Zeek conn.log written as JSON with ISO-8601 timestamps.
-- Mandiant's FortiJump hunt: a FortiManager receives FGFM (TCP/541) from an address that isn't one of
-- your FortiGates, and within two days uploads a megabyte or more over HTTPS to a host it doesn't
-- normally talk to. Edit the three lists. Run: duckdb < fgfm_probe_then_upload.sql
SET TimeZone = 'UTC';
CREATE OR REPLACE TEMP TABLE fmg AS SELECT unnest(['10.20.0.5']) AS ip;            -- FortiManager(s)
CREATE OR REPLACE TEMP TABLE approved AS SELECT unnest(['198.51.100.10']) AS ip;   -- FortiGates that may register
CREATE OR REPLACE TEMP TABLE known_out AS SELECT unnest(['192.0.2.8']) AS ip;      -- update servers you expect
WITH conn AS (
  SELECT ts::TIMESTAMP AS ts, "id.orig_h" AS src, "id.resp_h" AS dst, "id.resp_p" AS port, orig_bytes
  FROM read_json_auto('conn.json')),
probe AS (
  SELECT ts, src FROM conn
  WHERE dst IN (SELECT ip FROM fmg) AND port = 541 AND src NOT IN (SELECT ip FROM approved)),
upload AS (
  SELECT ts, dst, orig_bytes FROM conn
  WHERE src IN (SELECT ip FROM fmg) AND port = 443 AND orig_bytes > 500000
    AND dst NOT IN (SELECT ip FROM known_out))
SELECT strftime(p.ts, '%Y-%m-%d %H:%M') AS tcp541_at, p.src AS from_unknown,
       strftime(u.ts, '%Y-%m-%d %H:%M') AS upload_at, u.dst AS upload_to,
       round(u.orig_bytes / 1e6, 2) AS mb, date_diff('hour', p.ts, u.ts) AS hours_after,
       CASE WHEN u.ts IS NULL THEN 'probe only: check the device list'
            ELSE 'PROBE THEN UPLOAD: investigate' END AS verdict
FROM probe p
LEFT JOIN upload u ON u.ts BETWEEN p.ts AND p.ts + INTERVAL 48 HOUR
ORDER BY p.ts;
```

To check a FortiManager for the version and the three settings Fortinet recommends, save the CLI
output to a file and run this offline check:

```python
"""fmg_fgfm_check.py - offline check of a FortiManager against FortiJump (CVE-2024-47575).

Save the output of these CLI commands into one text file, then run: python fmg_fgfm_check.py fmg.txt
    get system status
    show system global
    show system local-in-policy
It reads the file only: it never connects to the FortiManager. Versions and settings come from
Fortinet's advisory FG-IR-24-423. Prints [OK], [RISK] or [CHECK] per item.
"""
import re
import sys

FIXED = {(7, 6): (7, 6, 1), (7, 4): (7, 4, 5), (7, 2): (7, 2, 8), (7, 0): (7, 0, 13),
         (6, 4): (6, 4, 15), (6, 2): (6, 2, 13)}
DENY_UNKNOWN_FROM = {(7, 0): (7, 0, 12), (7, 2): (7, 2, 5), (7, 4): (7, 4, 3)}  # not 7.6.0
CUSTOM_CA_FROM = {(7, 2): (7, 2, 2), (7, 4): (7, 4, 0), (7, 6): (7, 6, 0)}

text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
m = re.search(r"^Version\s*:.*?v?(\d+)\.(\d+)\.(\d+)", text, re.M)
ver = tuple(map(int, m.groups())) if m else None
branch = ver[:2] if ver else None
has = lambda setting: re.search(rf"^\s*set {setting}\s*$", text, re.M) is not None
shown = lambda v: ".".join(map(str, v))

if not ver:
    print("[CHECK] no 'Version:' line found; include 'get system status' in the file")
elif branch not in FIXED:
    print(f"[RISK]  {shown(ver)}: branch has no fix; upgrade to a supported release")
elif ver < FIXED[branch]:
    print(f"[RISK]  {shown(ver)} is vulnerable; fixed in {shown(FIXED[branch])} or later")
else:
    print(f"[OK]    {shown(ver)} includes the fix (still check the logs for earlier compromise)")

if has("fgfm-deny-unknown enable"):
    print("[OK]    fgfm-deny-unknown is enabled: unknown devices cannot register")
elif ver and branch in DENY_UNKNOWN_FROM and ver >= DENY_UNKNOWN_FROM[branch]:
    print("[RISK]  fgfm-deny-unknown is off: any device that reaches TCP/541 can try to register")
else:
    print("[CHECK] fgfm-deny-unknown not set; FG-IR-24-423 does not list it for this version")

if has("fgfm-cert-exclusive enable"):
    print("[OK]    FGFM accepts only certificates from your own CA (fgfm-cert-exclusive)")
elif ver and branch in CUSTOM_CA_FROM and ver >= CUSTOM_CA_FROM[branch]:
    print("[CHECK] FGFM accepts any Fortinet-issued certificate; a custom CA narrows who can register")

policies = re.findall(r"^\s*edit \d+\s*$(.*?)^\s*next\s*$", text, re.M | re.S)
fgfm = [p for p in policies if re.search(r"set dport 541\b", p)]
allow = [p for p in fgfm if "set action accept" in p and re.search(r"set src (?!0\.0\.0\.0 0\.0\.0\.0)", p)]
deny = [p for p in fgfm if "set action accept" not in p]
if allow and deny:
    print(f"[OK]    local-in policy limits TCP/541 to {len(allow)} allowed source rule(s), then denies the rest")
elif fgfm:
    print("[CHECK] a local-in policy mentions TCP/541 but there is no allow-then-deny pair")
else:
    print("[RISK]  no local-in policy for TCP/541: FGFM is open to every address that can reach it")
```

## Lab it
There's no exploit here and no FortiManager needed. The lab runs the three checks against synthetic
data.

1. **Build a log.** Write `elog.txt` with five FortiManager event lines in the advisory's format: the
   "Unregistered device localhost add succeeded" line, a "Modify device" with a made-up serial
   `FMG-VMTM00000000`, an "Added unregistered device to unregistered table" line, and an admin adding
   and editing a real FortiGate.
2. **Test the Sigma rule.** Run `uvx --from sigma-cli sigma check`, then convert it with
   `uvx --from sigma-cli --with pysigma-backend-sqlite sigma convert -t sqlite --without-pipeline`.
   Parse the key=value lines into a `logs` table (columns `subtype`, `user`, `operation`, `changes`)
   and run the SQL. Only the first three lines should match.
3. **Run the network hunt.** Write `conn.json` with Zeek-style rows (`ts`, `id.orig_h`, `id.resp_h`,
   `id.resp_p`, `orig_bytes`): an approved FortiGate on 541, an unknown source on 541 followed a day
   later by a 1.8 MB upload on 443, a large download from a known update server, and a later scan
   from another unknown address. Run `duckdb < fgfm_probe_then_upload.sql`.
4. **Check two configs.** Write `fmg_exposed.txt` (version 7.4.3, nothing set) and
   `fmg_hardened.txt` (7.4.5, the three settings and an allow-then-deny local-in policy) and run
   `python fmg_fgfm_check.py` on each.
5. **Tabletop.** The hunt reports "PROBE THEN UPLOAD". Write the next day: what you collect from the
   FortiManager before touching it, how you replace it, and which credentials you change on which
   firewalls first.
6. **Expected output** (illustrative, from the synthetic data):

    ```text
    2024-09-22 10:02:21 device,... | Add device | Unregistered device localhost add succeeded
    2024-09-22 10:02:22 System | Modify device | Edited device settings (SN FMG-VMTM00000000)
    2024-09-22 10:02:23 System | Add device | Added unregistered device to unregistered table.
    2024-09-22 10:01  203.0.113.77  2024-09-23 11:31  203.0.113.200  1.82  25  PROBE THEN UPLOAD: investigate
    2024-09-26 03:14  203.0.113.99          probe only: check the device list
    [RISK]  7.4.3 is vulnerable; fixed in 7.4.5 or later
    [RISK]  fgfm-deny-unknown is off: any device that reaches TCP/541 can try to register
    [CHECK] FGFM accepts any Fortinet-issued certificate; a custom CA narrows who can register
    [RISK]  no local-in policy for TCP/541: FGFM is open to every address that can reach it
    ```

## Lessons
- A management server is worth more than the devices it manages; its admin and device-facing ports
  belong on an allow-list, not the internet ([firewalling](../../10-linux/firewalling-nftables-ufw.md)).
- A theft with no malware leaves no trace on the host; network records of who connected and how much
  left are what show it ([network security monitoring](../../40-blue-team/nsm-zeek-suricata.md)).
- Patching closes the hole but doesn't return what was taken; after a config theft, every secret in
  those configs has to change ([incident response](../../40-blue-team/incident-response-lifecycle.md)).
- Watch the inventory itself: a device nobody added is a high-fidelity alert, and a daily diff of the
  device list catches it ([threat hunting](../../40-blue-team/threat-hunting.md)).
- Compare [Salt Typhoon](../nation-state/salt-typhoon.md), where network-device configs and
  credentials were the prize, and [Cisco ASA / ArcaneDoor](cisco-asa-arcanedoor.md), another edge device
  exploited before patch day ([threat intelligence](../../40-blue-team/threat-intelligence.md)).

## Sources
- [Fortinet PSIRT FG-IR-24-423: Missing authentication in fgfmsd](https://www.fortiguard.com/psirt/FG-IR-24-423) (2024-10-23, updated 2024-11-27): affected and fixed versions, workarounds, IOCs, recovery and credentials to change
- [NVD: CVE-2024-47575](https://nvd.nist.gov/vuln/detail/CVE-2024-47575): CVSS 9.8, CWE-306
- [CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog): added 2024-10-23, due 2024-11-13
- [Mandiant: Investigating FortiManager Zero-Day Exploitation (CVE-2024-47575)](https://cloud.google.com/blog/topics/threat-intelligence/fortimanager-zero-day-exploitation-cve-2024-47575) (2024-10-24): UNC5820, the exploitation timeline, staged files and hunting guidance
- [Tenable: Frequently asked questions about FortiJump](https://www.tenable.com/blog/cve-2024-47575-faq-about-fortijump-zero-day-in-fortimanager-fortimanager-cloud): the disclosure timeline and the "FortiJump" name
- [BleepingComputer: Fortinet warns of new critical FortiManager flaw used in zero-day attacks](https://www.bleepingcomputer.com/news/security/fortinet-warns-of-new-critical-fortimanager-flaw-used-in-zero-day-attacks/): the private customer notice from 2024-10-13
