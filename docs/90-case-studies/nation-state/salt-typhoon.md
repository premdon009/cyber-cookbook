# Salt Typhoon: inside the telecom backbone (2024–25)

| | |
|---|---|
| **Date** | active since at least 2019 (MITRE, US Treasury); AA25-239A's indicators span August 2021 to June 2025; public from October 2024 |
| **CVE / CVSS** | no zero-days observed. AA25-239A lists known edge-device bugs: CVE-2018-0171 (Cisco Smart Install, 9.8), CVE-2023-20198 (IOS XE web UI, 10.0), CVE-2023-20273 (IOS XE web UI, 7.2), CVE-2024-21887 (Ivanti Connect Secure, 9.1), CVE-2024-3400 (PAN-OS GlobalProtect, 10.0) |
| **CISA KEV** | all five are in KEV, added between 2021-11-03 (CVE-2018-0171) and 2024-04-12 (CVE-2024-3400) |
| **Affected** | telecom carriers' backbone, provider-edge and customer-edge routers in the US and abroad; also government, transport, lodging and military networks (AA25-239A) |
| **Bug class** | not one bug: old unpatched flaws, weak or stolen device credentials, then abuse of the routers' own features |
| **Impact** | call records for many customers, the calls or texts of a small number of people (mostly in government and politics), and copies of data tied to court-ordered law-enforcement requests (FBI and CISA, 2024-11-13) |

## Timeline
- **2019–2021**: earliest activity: MITRE and Treasury say since at least 2019, AA25-239A since at
  least 2021.
- **2024-10 (early)**: press reports, led by the Wall Street Journal, say the group is in AT&T, Verizon and
  Lumen, including systems used for court-ordered wiretaps. The US government names no carriers.
- **2024-10-25**: the FBI and CISA confirm they are investigating PRC-affiliated access to commercial
  telecom infrastructure.
- **2024-11-13**: their second statement calls it a "broad and significant cyber espionage campaign"
  and lists the data taken (see the card).
- **2024-12-03**: CISA, the NSA, the FBI and partners in Australia, Canada and New Zealand publish
  *Enhanced Visibility and Hardening Guidance for Communications Infrastructure* (CISA's page dates
  it 2024-12-04). The next day the White House says at least eight US telecom companies were hit
  (reported by AP; a ninth was named later in December).
- **2024-12-28 to 12-31**: AT&T, Verizon and Lumen tell reporters the intruders are no longer in
  their networks. None of the statements mentions wiretap systems.
- **2025-01-16**: the FCC rules that CALEA, the US wiretap-access law, requires carriers to secure
  their networks. It describes the wiretap access only as "reported". Around 2025-01-21 the new
  administration disbands the Cyber Safety Review Board, which had started a Salt Typhoon review,
  before it reports (press).
- **2025-01-17**: US Treasury sanctions Sichuan Juxinhe Network Technology, a company it says was
  directly involved.
- **2025-02-20**: Cisco Talos publishes its analysis. Valid, stolen credentials were used throughout
  the campaign, and in one case the access lasted over three years. It also describes a custom tool,
  JumbledPath, for capturing traffic across chains of devices.
- **2025-06**: the Canadian Cyber Centre and the FBI report that three devices at a Canadian telecom
  company were compromised in mid-February 2025 through CVE-2023-20198.
- **2025-08-27**: joint advisory AA25-239A, from agencies in 13 countries, sets out the techniques,
  indicators and hunting guidance, and names three Chinese companies that it says supply the
  intelligence services. The FBI says it has notified hundreds of US victims and counterparts in at
  least 80 countries. Press reports quote an FBI figure of more than 200 companies.
- **2025-11-21**: the FCC rescinds its January CALEA ruling, calling it "unlawful and ineffective"
  (one commissioner dissents).

## How it works
Salt Typhoon goes after the network itself rather than laptops and servers. Routers have little or no
endpoint detection, run for years without reboots, see every packet, and are trusted by the networks
around them.

1. **Getting in.** Exploit known bugs on internet-facing devices (the CVEs on the card), or log in with
   stolen or default credentials. Talos says stolen credentials were used throughout the campaign. It saw
   likely use of CVE-2018-0171 in only one case and found no evidence of the IOS XE bugs. The Canadian
   Cyber Centre and the FBI, however, report CVE-2023-20198 used against a Canadian telecom in 2025.
   AA25-239A lists all five CVEs for the group as a whole.
2. **Changing the router's config.** Add a local account, add an SNMP read-write community, add their own
   IP ranges to the ACL that guards the management lines (often `access-list 20`), and move SSH or the
   web UI to unusual ports.
3. **Hiding in the box.** Cisco Guest Shell is a Linux container on the router. Tools run there stay out
   of the normal CLI history. On IOS XR the attackers turned on a host-level SSH server (port 57722).
4. **Stealing more credentials.** Capture TACACS+ and RADIUS traffic on the router itself
   (`monitor capture`), point the router's TACACS+ server setting at a host they control, and crack weak
   Cisco password hashes (type 5 and type 7) copied from configs.
5. **Moving and leaving quietly.** GRE and IPsec tunnels between compromised devices, including
   across carrier boundaries; data leaves through those tunnels or over FTP and TFTP.
6. **Cleaning up.** Clear logs and shell history, and destroy the Guest Shell container.

```mermaid
flowchart LR
  A[Edge CVE or<br/>stolen login] --> B[Router config:<br/>user, SNMP, ACL]
  B --> C[Guest Shell<br/>tooling]
  C --> D[Capture TACACS+<br/>and RADIUS]
  D --> E[More devices,<br/>more carriers]
  E --> F[GRE/IPsec tunnels:<br/>call records out]
  C --> G[Destroy container,<br/>clear logs]
```

The lawful-intercept part comes from press reports and the government's phrase "information subject to
U.S. law enforcement requests pursuant to court orders"; the official statements don't name the
systems involved.

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Initial access | Known edge-device CVEs; valid or default credentials | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/), [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) |
| Persistence | New local accounts and SSH keys on routers | [T1136.001 Local Account](https://attack.mitre.org/techniques/T1136/001/), [T1098.004 SSH Authorized Keys](https://attack.mitre.org/techniques/T1098/004/) |
| Defence impairment | ACLs edited to admit attacker IPs | [T1686 Disable or Modify System Firewall](https://attack.mitre.org/techniques/T1686/) (formerly T1562.004) |
| Execution | Tools run inside Guest Shell | [T1609 Container Administration Command](https://attack.mitre.org/techniques/T1609/) |
| Credential access | On-box capture of TACACS+/RADIUS; AAA server redirected | [T1040 Network Sniffing](https://attack.mitre.org/techniques/T1040/), [T1556 Modify Authentication Process](https://attack.mitre.org/techniques/T1556/) |
| Collection | Device configs pulled | [T1602.002 Network Device Configuration Dump](https://attack.mitre.org/techniques/T1602/002/) |
| Command and control | GRE/IPsec tunnels, multi-hop through other routers | [T1572 Protocol Tunneling](https://attack.mitre.org/techniques/T1572/), [T1090.003 Multi-hop Proxy](https://attack.mitre.org/techniques/T1090/003/) |
| Clean-up | Guest Shell destroyed, logs cleared | [T1070.009 Clear Persistence](https://attack.mitre.org/techniques/T1070/009/) |

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). On an authorised network assessment, the questions
Salt Typhoon answered are the ones to ask about the client's gear:

- **Is the management plane reachable?** Can you reach SSH, SNMP or the web UI of routers from user
  networks or the internet? ([scanning](../../30-red-team/scanning-enumeration.md),
  [network attacks](../../30-red-team/network-attacks.md))
- **Are the credentials weak?** Default logins, SNMP `public`/`private`, type 7 passwords in configs
  backed up to file shares ([password attacks](../../30-red-team/password-attacks.md)).
- **Are devices patched?** A 2018 Smart Install bug was still useful in 2024; report device firmware age
  like you would server patch age.
- **Would anyone notice?** Agree in advance on one benign change, such as a new local account on a lab
  router, and check whether the SOC sees it ([pivoting and tunnelling](../../30-red-team/pivoting-tunnelling.md)
  explains why tunnels are hard to spot).

## Use case: defender side
- **Signals:**
  - config drift: new users, SNMP communities, ACL entries, tunnels, AAA server changes, HTTP/SSH
    on new ports;
  - AAA command accounting: `guestshell` commands, `monitor capture`, NX-OS `dohost` and `chvrf`;
  - flows: TACACS+ (TCP/49) or RADIUS to unapproved servers, inbound TCP/57722, GRE or IPsec to
    unknown peers, management sessions from outside admin networks;
  - gaps in syslog or AAA logs, which usually mean someone cleared them.
- **Ready-made content:** AA25-239A has YARA rules for two of the group's tools, a Snort rule for the
  CVE-2023-20198 account creation, and STIX indicators (vet them before blocking: some are old).
  SigmaHQ has `cisco_cli_*` rules for log clearing, local accounts, sniffing and config changes.
- **Mitigation:**
  - patch the five CVEs and retire end-of-life gear; disable Smart Install (`no vstack`) and the HTTP
    server where unused;
  - a separate management network: SSHv2 only, SNMPv3 with encryption, default-deny ACLs, MFA through
    central AAA;
  - strong password types (Cisco type 8 for local accounts, type 6 for TACACS+ keys), never 5 or 7;
  - send logs off the box, turn on AAA command accounting, and alert when logs stop;
  - disable Guest Shell where it isn't used; keep a golden config and diff against it on a schedule.
- **On Windows:** the devices aren't Windows, but the admin jump hosts usually are. Watch logons to
  them and their SSH clients ([event logs](../../20-windows/event-logs.md)).

### Detection in practice
Most of Salt Typhoon's footprint is in device configs. Keep a known-good copy of each router's
running-config and compare against it on a schedule. This script tags the changes AA25-239A and
Talos describe:

```python
"""ios_config_drift.py - diff a Cisco IOS/IOS XE running-config against a known-good baseline and tag the
changes Salt Typhoon made (AA25-239A, Cisco Talos): new local users, SNMP communities, edited ACLs,
web or SSH listeners, tunnels, AAA servers, Guest Shell and packet captures. Secrets are masked.
Usage: python3 ios_config_drift.py baseline.cfg current.cfg   (exit 1 if a tagged change is found)"""
import re, sys

TAGS = [  # (pattern on the stanza's first line, tag)
    (r"^username ", "local account"),
    (r"^snmp-server (community|user|group|host)", "SNMP"),
    (r"^(ip )?access-list ", "ACL"),
    (r"^ip http (secure-)?server|^ip http (secure-)?port", "web UI"),
    (r"^ip ssh .*port|^line vty", "SSH/VTY"),
    (r"^interface Tunnel", "tunnel (GRE/IPsec)"),
    (r"^crypto ", "IPsec"),
    (r"^(tacacs|radius) server|^(tacacs|radius)-server|^aaa ", "AAA"),
    (r"^iox|^app-hosting|guestshell", "container (Guest Shell/IOx)"),
    (r"^monitor (capture|session)", "packet capture/SPAN"),
    (r"^vstack", "Smart Install"),
    (r"^logging ", "logging"),
    (r"^(ip route|router |ip prefix-list|route-map)", "routing"),
]
VOLATILE = re.compile(r"^(!|Building configuration|Current configuration|ntp clock-period|end$)")
SECRET = re.compile(r"\b(secret|password|key|community)( \d)? \S+")

def stanzas(path):
    """Top-level line -> full stanza text (the line plus its indented children)."""
    out, head = {}, None
    for raw in open(path, encoding="utf-8", errors="replace"):
        line = raw.rstrip()
        if not line or VOLATILE.match(line):
            head = None
        elif line[0] != " ":
            head = line
            out[head] = [line]
        elif head:
            out[head].append(line)
    return {h: "\n".join(v) for h, v in out.items()}

def key(stanza_head):  # group lines that are "the same thing" so an edit shows as a change, not add + remove
    stanza_head = re.sub(r"^no ", "", stanza_head)
    m = re.match(r"^(username \S+|snmp-server community|(ip )?access-list (standard |extended )?\S+|interface \S+|"
                 r"(tacacs|radius) server \S+|ip http \S+|logging host)", stanza_head)
    return m[0] if m else stanza_head

def tag(head):
    head = re.sub(r"^no ", "", head)                # "no ip http server" -> "ip http server"
    return next((t for p, t in TAGS if re.search(p, head)), None)

base, cur = stanzas(sys.argv[1]), stanzas(sys.argv[2])
hits = 0
for h in sorted(set(base) | set(cur), key=lambda h: (tag(h) or "~", h)):
    if base.get(h) == cur.get(h):
        continue
    kind = "ADDED" if h not in base else "REMOVED" if h not in cur else "CHANGED"
    if kind == "ADDED" and any(key(b) == key(h) for b in base if b not in cur):
        kind = "CHANGED"
    elif kind == "REMOVED" and any(key(c) == key(h) for c in cur if c not in base):
        continue                                   # reported once, as CHANGED, on the new line
    t = tag(h)
    hits += t is not None
    body = SECRET.sub(lambda m: f"{m[1]}{m[2] or ''} *****", cur.get(h) or base[h])
    print(f"{kind:<8}[{t or 'other'}] " + body.replace("\n", "\n" + " " * 10))
sys.exit(1 if hits else 0)
```

AAA command accounting records every command an admin runs. Guest Shell and on-box packet capture are
rare in most networks, so this Sigma rule flags them:

```yaml
title: Cisco Guest Shell Use or On-Box Packet Capture
id: 2c527e2d-3667-44ef-bad9-0a3ae11c214f
status: experimental
description: |
    Commands that start, use or remove the Linux container on Cisco IOS XE and NX-OS (Guest Shell), or
    capture packets on the device. Salt Typhoon staged tools in Guest Shell, captured TACACS+ and RADIUS
    traffic on routers to steal credentials, and then destroyed the container to remove traces.
    Few networks use either feature day to day, so tie every hit to a change ticket.
references:
    - https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-239a
    - https://blog.talosintelligence.com/salt-typhoon-analysis/
author: cyber-cookbook
date: 2026-12-04
tags:
    - attack.execution
    - attack.t1609
    - attack.credential-access
    - attack.t1040
logsource:
    product: cisco
    service: aaa
detection:
    keywords:
        - 'guestshell enable'
        - 'guestshell run'
        - 'guestshell disable'
        - 'guestshell destroy'
        - 'dohost'
        - 'chvrf'
        - 'monitor capture'
        - 'tpacap'
        - 'sshd_operns'
    condition: keywords
falsepositives:
    - Engineers troubleshooting with a capture, or a platform team that really uses Guest Shell apps
level: high
```

Configs and command logs can be wiped on a compromised device; flow data from elsewhere in the network
can't. This DuckDB query looks for the traffic patterns in AA25-239A's hunting section:

```sql
-- device_flow_hunt.sql - DuckDB over a NetFlow/IPFIX CSV export (columns: ts,src,dst,sport,dport,proto,bytes).
-- Hunts the network-device traffic AA25-239A describes: AAA traffic to unknown servers, management listeners
-- on odd ports, and tunnels to peers nobody approved. Fill in the four lists, then: duckdb < device_flow_hunt.sql
SET TimeZone = 'UTC';
CREATE OR REPLACE MACRO devices()    AS ['192.0.2.1', '192.0.2.2'];          -- router/switch management IPs
CREATE OR REPLACE MACRO aaa_servers() AS ['192.0.2.20', '192.0.2.21'];       -- approved TACACS+/RADIUS servers
CREATE OR REPLACE MACRO admin_nets(ip) AS ip LIKE '192.0.2.%';              -- where admins log in from
CREATE OR REPLACE MACRO tunnel_peers() AS ['198.51.100.10'];                 -- approved GRE/IPsec peers

CREATE OR REPLACE TEMP VIEW f AS SELECT * FROM read_csv_auto('flows.csv');

SELECT 'AAA to unapproved server' AS finding, src, dst, dport, proto, count(*) AS flows, sum(bytes) AS bytes, min(ts) AS first
FROM f WHERE list_contains(devices(), src) AND NOT list_contains(aaa_servers(), dst)
  AND ((proto = 'TCP' AND dport = 49) OR (proto = 'UDP' AND dport IN (1812, 1813, 1645, 1646)))
GROUP BY ALL
UNION ALL
SELECT 'mgmt listener on odd port', src, dst, dport, proto, count(*), sum(bytes), min(ts)
FROM f WHERE list_contains(devices(), dst) AND proto = 'TCP' AND NOT admin_nets(src)
  AND (dport = 57722                                         -- IOS XR host-shell sshd (sshd_operns)
       OR (dport > 1024 AND dport::VARCHAR LIKE '%22')       -- SSH moved to 22x22 / xxx22
       OR dport BETWEEN 18000 AND 18999)                     -- web UI moved to 18xxx
GROUP BY ALL
UNION ALL
SELECT 'tunnel to unapproved peer', src, dst, dport, proto, count(*), sum(bytes), min(ts)
FROM f WHERE list_contains(devices(), src) AND NOT list_contains(tunnel_peers(), dst)
  AND (proto IN ('GRE', 'ESP') OR (proto = 'UDP' AND dport IN (500, 4500)))
GROUP BY ALL
ORDER BY finding, first;
```

## Lab it
No exploit is needed, and no real network either. Work from configs and logs.

1. **Build two configs.** Write a short IOS `baseline.cfg` (a user, a TACACS+ server, `access-list 20`,
   SNMP, `no ip http server`) and a `current.cfg` that adds a user, an SNMP `RW` community, an ACL line,
   `ip ssh port 22122 rotary 1`, `ip http secure-server`, a `Tunnel7` interface and `iox`, and removes a
   `logging host`.
2. **Diff them** with `ios_config_drift.py baseline.cfg current.cfg`. Check that secrets are masked, and
   that comparing the baseline with itself prints nothing and exits 0.
3. **Test the rule.** Run `uvx --from sigma-cli sigma check` on it. Then match its keywords against a few
   TACACS+ accounting lines (`cmd=guestshell enable <cr>`, `cmd=show running-config <cr>`) to confirm
   only the first matches.
4. **Hunt flows.** Make a `flows.csv` with approved and unapproved TACACS+ servers, SSH on 22 and 22122,
   and two GRE peers. Run the query with `uvx --with duckdb python`.
5. **Optional, with a virtual router.** If you have Cisco Modeling Labs or another IOS XE image, enable
   AAA accounting to a syslog box, run `guestshell enable` once, and find it in your logs.
6. **Expected output** (illustrative, from the synthetic files):

    ```text
    CHANGED [AAA] tacacs server TAC1
               address ipv4 198.51.100.66
    ADDED   [SNMP] snmp-server community ***** RW
    ADDED   [local account] username backup privilege 15 secret 5 *****
    REMOVED [logging] logging host 192.0.2.30
    AAA to unapproved server   192.0.2.1    198.51.100.66  49     TCP  2
    mgmt listener on odd port  203.0.113.9  192.0.2.2      57722  TCP  1
    tunnel to unapproved peer  192.0.2.1    203.0.113.77   0      GRE  1
    ```

## Lessons
- Network devices are servers with no EDR; give them patching, logging and config baselines like any
  other server ([log sources](../../40-blue-team/log-sources.md)).
- Credentials leak from the network itself: a router that can sniff TACACS+ can collect the passwords
  for every other router ([crypto basics](../../00-foundations/crypto-basics.md) on weak hashes).
- Off-box evidence matters most: flows and remote logs survive a cleared device
  ([network security monitoring](../../40-blue-team/nsm-zeek-suricata.md)).
- Access built for lawful interception is a target in its own right
  ([threat intelligence](../../40-blue-team/threat-intelligence.md)).
- Compare [Ivanti Connect Secure](../web-edge/ivanti-connect-secure.md), whose CVE-2024-21887 is on this
  list, [Stuxnet](stuxnet.md), another state operation against infrastructure, and
  [FortiJump](../web-edge/fortijump-fortimanager.md), where firewall configs were stolen in bulk from their management server.

## Sources
- [CISA et al. AA25-239A: Countering Chinese state-sponsored actors compromising networks worldwide](https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-239a) (2025-08-27): CVEs, techniques, hunting, indicators
- [FBI and CISA joint statement](https://www.cisa.gov/news-events/news/joint-statement-fbi-and-cisa-peoples-republic-china-prc-targeting-commercial-telecommunications) (2024-11-13): scope of the data taken
- [FBI and CISA joint statement](https://www.cisa.gov/news-events/news/joint-statement-fbi-and-cisa-prc-activity-targeting-telecommunications) (2024-10-25): first confirmation
- [CISA et al. Enhanced Visibility and Hardening Guidance](https://www.cisa.gov/resources-tools/resources/enhanced-visibility-and-hardening-guidance-communications-infrastructure) (2024-12-03/04): hardening steps
- [Canadian Centre for Cyber Security and FBI bulletin](https://www.cyber.gc.ca/en/guidance/cyber-threat-bulletin-prc-cyber-actors-target-telecommunications-companies-global-cyberespionage-campaign) (2025-06): Canadian telecom, CVE-2023-20198
- [FCC 25-9 Declaratory Ruling](https://docs.fcc.gov/public/attachments/FCC-25-9A1_Rcd.pdf) (2025-01-16) and [FCC 25-81 rescinding it](https://docs.fcc.gov/public/attachments/FCC-25-81A1.pdf) (2025-11-21): CALEA and network security
- [Cisco Talos: Weathering the storm](https://blog.talosintelligence.com/salt-typhoon-analysis/) (2025-02-20): credentials, JumbledPath, device-level techniques
- [US Treasury sanctions press release](https://home.treasury.gov/news/press-releases/jy2792) (2025-01-17): Sichuan Juxinhe
- [MITRE ATT&CK G1045](https://attack.mitre.org/groups/G1045/): group profile and techniques
