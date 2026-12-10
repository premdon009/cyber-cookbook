# RDP password spray to RansomHub: six days from guessed password to encryption (2024)

| | |
|---|---|
| **Date** | intrusion in late November 2024 (the report gives days, not calendar dates); ransomware about 118 hours after the first logon; published by The DFIR Report on 2025-06-30 |
| **CVE / CVSS** | none: no vulnerability was exploited. A password spray guessed working passwords for an RDP server open to the internet |
| **CISA KEV** | not applicable (no CVE) |
| **Affected** | an unnamed organisation (DFIR Report case, not identified) running an Active Directory forest with child domains, backup servers, file servers and Hyper-V hosts |
| **Bug class** | missing controls: RDP reachable from the internet, password-only logons, and no lockout or alerting that stopped a spray |
| **Impact** | about 2 GB of documents and mailboxes copied out; RansomHub ransomware run across servers, including backup servers, file servers and hypervisors; shadow copies deleted and event logs cleared |

## Timeline
- **2024-02**: RansomHub appears as a ransomware-as-a-service brand. CISA says it was formerly known
  as Cyclops and Knight.
- **2024-08-29**: CISA, the FBI, MS-ISAC and HHS publish advisory AA24-242A. It counts at least 210
  RansomHub victims and names password spraying as one of its affiliates' ways in.
- **2024-11 (late), day 1**: a password spray against the internet-facing RDP server lasts about four
  hours and succeeds on six accounts. About four hours later the attacker logs on over RDP from a third
  address with an elevated token. Inside, they use built-in discovery commands and Advanced IP Scanner,
  and run Mimikatz and NirSoft CredentialsFileView. About two hours in, they RDP to two domain
  controllers. The day ends with browsing file shares.
- **2024-11, day 2**: they scan again with Advanced IP Scanner and SoftPerfect NetScan, and install
  the Atera remote-management agent on two backup servers.
- **2024-11, day 3**: Rclone copies about 2.03 GB out over SFTP to a server on port 443, in roughly
  40 minutes. About 20 hours later they come back to delete the Rclone files.
- **2024-11, day 5**: they return through Splashtop on a backup server, scan again, RDP to more hosts
  including domain controllers, and reset several user passwords.
- **2024-11, day 6**: about an hour after coming back, they run the RansomHub binary. It stops Hyper-V
  VMs, deletes shadow copies, clears the event logs and spreads over SMB as services. Time to
  ransomware is about 118 hours.
- **2025-06-30**: The DFIR Report publishes the case ("Hide Your RDP"), with its timeline, ATT&CK
  mapping and detection rules.

## How it works
No exploit was used. It's the standard ransomware-affiliate playbook, which starts from a login nobody
was watching.

1. **An open door.** RDP on the internet is a logon screen anyone can reach. Scanners find it within
   hours, and with Network Level Authentication each wrong guess logs only a failed network logon
   (event 4625, LogonType 3).
2. **Spray, not brute force.** A spray tries one or two common passwords against many accounts.
   Each account sees only a few failures, so lockout set per account doesn't trip, and a rule that
   counts failures per account never fires. The signal is one source trying *many accounts*.
3. **Valid accounts.** Six accounts had guessable passwords, and one of them carried admin rights.
   From then on every action is a real logon by a real user, and an exploit-focused alert has nothing
   to see.
4. **Credentials, then the domain.** Mimikatz read LSASS memory on the first host. The attacker also
   ran a DCSync request: the directory-replication call that only domain controllers should make.
   The report says they used it to check their admin account in each child domain, not to pull every
   hash. The request itself is the detection signal either way.
5. **Two back doors that look like IT.** Atera and Splashtop are legitimate remote-management tools.
   Installed on backup servers, they keep access open even if the RDP passwords are reset.
6. **Steal first, then encrypt.** Rclone copied documents and mailboxes out over SFTP before the
   ransomware ran, so backups alone would not end the extortion. The ransomware spread as services
   over SMB, and its anti-recovery steps (stopping VMs, deleting shadow copies, clearing logs) were
   the last and loudest stage.

```mermaid
flowchart LR
  A[Internet-facing RDP] -->|password spray, 4 h| B[6 valid accounts]
  B --> C[Beachhead host<br/>discovery + Mimikatz]
  C -->|RDP| D[Domain controllers<br/>DCSync check]
  C --> E[Atera / Splashtop<br/>on backup servers]
  C -->|Rclone over SFTP| F[(~2 GB out)]
  E -->|day 6| G[RansomHub via SMB + services]
  G --> H[VMs stopped, shadow copies<br/>deleted, logs cleared]
```

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Initial access | Password spray against RDP open to the internet | [T1110.003](https://attack.mitre.org/techniques/T1110/003/), [T1133](https://attack.mitre.org/techniques/T1133/) |
| Initial access | Logged on with the guessed accounts, one an admin | [T1078](https://attack.mitre.org/techniques/T1078/) |
| Discovery | `net`, `nltest`, Advanced IP Scanner, NetScan, AD snap-ins | [T1087.002](https://attack.mitre.org/techniques/T1087/002/), [T1482](https://attack.mitre.org/techniques/T1482/), [T1046](https://attack.mitre.org/techniques/T1046/), [T1018](https://attack.mitre.org/techniques/T1018/) |
| Credential access | Mimikatz on LSASS; CredentialsFileView for saved credentials | [T1003.001](https://attack.mitre.org/techniques/T1003/001/), [T1555.004](https://attack.mitre.org/techniques/T1555/004/) |
| Credential access | DCSync request against each child domain | [T1003.006](https://attack.mitre.org/techniques/T1003/006/) |
| Lateral movement | RDP to domain controllers, backup and file servers | [T1021.001](https://attack.mitre.org/techniques/T1021/001/) |
| Persistence | Atera and Splashtop installed on backup servers | [T1219.002](https://attack.mitre.org/techniques/T1219/002/) |
| Exfiltration | Rclone over SFTP to an external server on port 443 | [T1048](https://attack.mitre.org/techniques/T1048/) |
| Lateral movement | Ransomware copied over SMB, run as services | [T1570](https://attack.mitre.org/techniques/T1570/), [T1569.002](https://attack.mitre.org/techniques/T1569/002/) |
| Impact | Hyper-V VMs stopped; shadow copies deleted; files encrypted | [T1489](https://attack.mitre.org/techniques/T1489/), [T1490](https://attack.mitre.org/techniques/T1490/), [T1486](https://attack.mitre.org/techniques/T1486/) |
| Defence impairment | Security, System and Application logs cleared | [T1685.005](https://attack.mitre.org/techniques/T1685/005/) (formerly T1070.001) |

## Use case: attacker side
Read [Ethics & legal](../../ethics-and-legal.md) first: everything here is for defending systems you
own or are authorised to test.

- **Why this target:** an RDP server open to the internet is cheap to find and cheap to try. A spray
  needs no exploit, no malware and no phishing, only a list of usernames and a few common passwords.
- **What it bought:** one admin login gave a desktop inside the domain, and from there everything
  was ordinary admin work: scanning, reading credentials, RDP to the DCs.
- **Living off legitimate tools:** Atera, Splashtop and Rclone are signed, common IT software. They
  blend in on servers where nobody keeps a list of which management tools belong.
- **Patience:** six days with gaps between visits. Exfiltration came on day 3 and encryption on
  day 6, after a fresh foothold through Splashtop.
- **Affiliates vary, the shape doesn't:** CISA's advisory on RansomHub lists other tools (AnyDesk,
  Cobalt Strike, PsExec, WinSCP). The stages, which are access, credentials, remote access,
  exfiltration and then encryption, stay the same.

## Use case: defender side
- **Signals:**
  - identity: many 4625 failures from one source across many accounts, followed by a 4624 from the
    same source or a nearby one; an admin account logging on over RDP from outside;
  - credentials: Sysmon event 10 (process access to `lsass.exe`) from a user tool; event 4662 with
    the replication GUIDs from an account that isn't a DC; event 5379 (Credential Manager read) in bursts;
  - remote access: RMM agents (Atera, Splashtop) newly installed on servers; their TLS SNI and DNS
    names at the proxy;
  - exfiltration: `rclone.exe` or an rclone config file; a long SFTP session to a new address;
  - impact: `vssadmin delete shadows`, `wevtutil cl`, `Stop-VM`, many new services with random
    names (event 7045) on many hosts at once.
- **Ready-made content:** the report lists public SigmaHQ rules it matched, including *PUA - Advanced
  IP Scanner Execution*, *LSASS Access From Non System Account*, *PUA - Rclone Execution*, *Rclone
  Config File Creation* and *Mimikatz Use*. Some of its rules are private. CISA AA24-242A lists
  RansomHub's tools and IOCs.
- **Mitigation:**
  - take RDP off the internet; put it behind a VPN or RD Gateway with phishing-resistant MFA;
  - account lockout and banned-password lists (CISA's advisory recommends both); alert on sprays,
    which lockout per account will miss;
  - an allow-list of remote-management tools, and an alert on any other one, especially on servers;
  - tiered admin accounts so a guessed user can't reach a DC; restrict replication rights to DCs;
  - egress filtering on servers: a backup or file server has no reason to open SFTP to the internet;
  - offline, immutable backups that the domain admin can't delete.
- **What would have broken the chain earliest:** RDP not facing the internet. Failing that, MFA on
  it, or alerting on the spray itself during those four hours.

### Detection in practice
The spray is the earliest and cheapest signal. Export Security events 4625 and 4624 from the RDP
host (or from your SIEM) to JSON and run this:

```python
"""rdp_spray_hunt.py - find password sprays against RDP, and the accounts that fell to them.
Reads a JSON array of Windows Security events (4625 failed, 4624 successful logons) with the
fields TimeCreated, EventID, TargetUserName, IpAddress, LogonType. RDP with NLA logs failures as
LogonType 3, so both 3 and 10 count. A spray is one source trying many accounts a few times each;
a brute force is one account tried many times. Usage: python rdp_spray_hunt.py events.json [min_users]"""
import json, sys
from collections import defaultdict

MIN_USERS = int(sys.argv[2]) if len(sys.argv) > 2 else 10   # distinct accounts from one source
MAX_PER_USER = 3                                              # few tries each = spray, not brute force
RDP_TYPES = {3, 10}

events = sorted(json.load(open(sys.argv[1])), key=lambda e: e["TimeCreated"])
fails = defaultdict(lambda: defaultdict(int))     # ip -> user -> failed attempts
first_seen = {}
for e in events:
    if e["EventID"] == 4625 and int(e["LogonType"]) in RDP_TYPES:
        ip, user = e["IpAddress"], e["TargetUserName"].lower()
        fails[ip][user] += 1
        first_seen.setdefault(ip, e["TimeCreated"])

sprayers = {ip: users for ip, users in fails.items()
            if len(users) >= MIN_USERS and sum(users.values()) / len(users) <= MAX_PER_USER}

for ip, users in sorted(sprayers.items()):
    print(f"SPRAY  {ip}  {len(users)} accounts, {sum(users.values())} failures, from {first_seen[ip]}")
    for e in events:   # what that source got into afterwards
        if (e["EventID"] == 4624 and e["IpAddress"] == ip and int(e["LogonType"]) in RDP_TYPES
                and e["TimeCreated"] >= first_seen[ip]):
            hit = "sprayed" if e["TargetUserName"].lower() in users else "not in spray"
            print(f"  LOGON  {e['TimeCreated']}  {e['TargetUserName']}  type {e['LogonType']}  ({hit})")
if not sprayers:
    print(f"no source tried {MIN_USERS}+ accounts with <= {MAX_PER_USER} attempts each")
```

After the spray, the step that turns one host into the whole domain is credential access. DCSync is
rare and loud if you audit it: enable *Audit Directory Service Access* on the DCs and put a SACL on
the domain root, and then:

```yaml
title: Directory Replication Requested by an Account That Is Not a Domain Controller
id: 6f1c2a44-8d3b-4e0a-9b7e-2c5d1f3a9e61
status: experimental
description: |
    Event 4662 on a domain controller showing a request for the "Replicating Directory Changes"
    rights. Only domain controllers replicate the directory, so the same request from a user account
    or a workstation is DCSync: a tool posing as a DC to pull every password hash, krbtgt included.
    Needs "Audit Directory Service Access" enabled and a SACL on the domain root.
references:
    - https://attack.mitre.org/techniques/T1003/006/
    - https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-242a
author: cyber-cookbook
date: 2026-12-10
tags:
    - attack.credential-access
    - attack.t1003.006
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4662
        AccessMask: '0x100'
        Properties|contains:
            - '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'   # DS-Replication-Get-Changes
            - '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'   # DS-Replication-Get-Changes-All
            - '89e95b76-444d-4c62-991a-0facbeda640c'   # DS-Replication-Get-Changes-In-Filtered-Set
    filter_dcs:
        SubjectUserName:   # list your DC computer accounts; matching every name ending in $ would hide a stolen machine account
            - 'DC01$'
            - 'DC02$'
    condition: selection and not filter_dcs
falsepositives:
    - Azure AD Connect / Entra Connect sync accounts (MSOL_*) and other legitimate directory-sync tools; add them to the filter by name
level: high
```

To find hosts that would fall to the same spray, run this read-only check on each server:

```powershell
# rdp_exposure_check.ps1 - read-only: how exposed is this host's RDP to a password spray?
# Checks RDP on/off, NLA, who the firewall lets in, account lockout, and whether failed logons
# are audited (4625 is the spray's footprint). Prints [OK], [RISK] or [CHECK] (couldn't tell).
# Windows PowerShell 5.1 or 7. Run elevated for the audit-policy line.
$ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
function Say($tag, $msg) { '{0,-7} {1}' -f "[$tag]", $msg }

$deny = (Get-ItemProperty $ts -ErrorAction SilentlyContinue).fDenyTSConnections
if ($deny -eq 1) { Say OK 'RDP is turned off on this host'; return }
Say RISK 'RDP is on: make sure it is reachable only through a VPN or RD Gateway with MFA'

$nla = (Get-ItemProperty "$ts\WinStations\RDP-Tcp" -ErrorAction SilentlyContinue).UserAuthentication
if ($nla -eq 1) { Say OK 'Network Level Authentication is required' }
else { Say RISK 'NLA is off: anyone who can reach the port gets a logon screen' }

# The built-in "Remote Desktop" firewall group, by its resource name so it works in any language
$rules = Get-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -Direction Inbound -Enabled True -ErrorAction SilentlyContinue
if (-not $rules) { Say CHECK 'no enabled built-in Remote Desktop firewall rule: check custom rules for TCP 3389' }
foreach ($r in $rules) {
  $from = ($r | Get-NetFirewallAddressFilter).RemoteAddress -join ','
  $prof = $r.Profile
  if ($from -eq 'Any') { Say RISK "firewall rule '$($r.DisplayName)' ($prof) allows RDP from any address" }
  else { Say OK "firewall rule '$($r.DisplayName)' ($prof) limits RDP to $from" }
}

$line = net accounts 2>$null | Select-String -Pattern 'Lockout threshold'
if (-not $line) { Say CHECK 'could not read the lockout threshold (non-English output?): run net accounts' }
elseif ($line -match 'Never') { Say RISK 'no account lockout: a spray can try every account forever' }
else { Say OK ("account lockout set: " + ($line -replace '\s+', ' ').Trim()) }

# Logon subcategory by GUID, so the check isn't tied to the display language. Needs elevation.
$audit = auditpol /get /subcategory:'{0CCE9215-69AE-11D9-BED3-505054503030}' 2>$null | Select-Object -Last 1
if ($audit -match 'Success and Failure') { Say OK 'logon success and failure are audited (4624/4625)' }
elseif ($audit -match '\bSuccess\b|No Auditing') { Say RISK "logon failures are not audited: $($audit.Trim())" }
else { Say CHECK 'could not read the audit policy (run elevated)' }
```

## Lab it
There's nothing to exploit. The lab finds the spray, the DCSync and the exposed RDP.

1. **Build a log.** Write an `events.json` array with the fields `TimeCreated`, `EventID`,
   `TargetUserName`, `IpAddress` and `LogonType`. Include one source failing twice each on 27 accounts
   and then logging on to two of them, one source failing 40 times on `administrator` (a brute force),
   and one user who mistypes once and then logs on.
2. **Run the hunt.** Run `python rdp_spray_hunt.py events.json`, then again with `40` as the second
   argument, and see why the brute-force source isn't reported as a spray.
3. **Test the Sigma rule.** Run `uvx --from sigma-cli sigma check`, then convert it with
   `uvx --from sigma-cli --with pysigma-backend-sqlite sigma convert -t sqlite --without-pipeline`.
   Run the SQL against a `logs` table with four 4662 rows: replication by `DC02$`, by a user, by a
   workstation account `WS17$`, and an ordinary read with AccessMask `0x10`. Only the user and the
   workstation should match.
4. **Check a VM.** On a Windows lab VM, run `rdp_exposure_check.ps1` with RDP off, then turn RDP on
   with the firewall open to *Any*, and run it again elevated and not elevated.
5. **Tabletop.** The hunt fires at 03:54 for an admin account. Write the first hour: which account
   you disable, which host you isolate, and what you look for next (an RMM install, rclone).
6. **Expected output** (illustrative, from the synthetic data):

    ```text
    SPRAY  203.0.113.50  27 accounts, 54 failures, from 2024-11-21T03:00:00Z
      LOGON  2024-11-21T03:54:00Z  user03  type 10  (sprayed)
      LOGON  2024-11-21T03:55:00Z  backup  type 10  (sprayed)
    2024-11-21T06:12Z j.admin on DC01
    2024-11-21T06:13Z WS17$ on DC01
    [RISK]  RDP is on: make sure it is reachable only through a VPN or RD Gateway with MFA
    [OK]    Network Level Authentication is required
    [RISK]  firewall rule 'Remote Desktop - User Mode (TCP-In)' (Any) allows RDP from any address
    [OK]    account lockout set: Lockout threshold: 10
    [CHECK] could not read the audit policy (run elevated)
    ```

## Lessons
- A spray beats per-account lockout by design; detect one source across many accounts, and keep
  internet-facing logins behind MFA ([password attacks](../../30-red-team/password-attacks.md)).
- An admin account that a spray can reach is a domain compromise waiting to happen; DCSync from a
  non-DC is a high-fidelity alert worth the audit setup ([AD attacks](../../20-windows/ad-attacks.md)).
- RDP plus legitimate RMM tools was the whole toolkit: know which remote-access tools belong on
  which hosts ([lateral movement](../../20-windows/lateral-movement.md)).
- Exfiltration on day 3 and encryption on day 6 left three days to catch it; detections earlier in
  the chain are worth more ([detection engineering](../../40-blue-team/detection-engineering-sigma.md)).
- Compare [Change Healthcare](change-healthcare.md) and [Colonial Pipeline](colonial-pipeline.md):
  the same steal-then-encrypt playbook, entered through a remote-access login without MFA, and
  [Bing SEO poisoning → Bumblebee → Akira](bing-seo-bumblebee-akira.md), entered through a fake installer
  ([incident response](../../40-blue-team/incident-response-lifecycle.md)).

## Sources
- [The DFIR Report: Hide Your RDP: Password Spray Leads to RansomHub Deployment](https://thedfirreport.com/2025/06/30/hide-your-rdp-password-spray-leads-to-ransomhub-deployment/) (2025-06-30): the timeline, tools, ATT&CK mapping and detection rules
- [CISA/FBI/MS-ISAC/HHS AA24-242A: #StopRansomware: RansomHub Ransomware](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-242a) (2024-08-29): RansomHub's origin, victim count, password spraying as a way in, tools, mitigations
- [MITRE ATT&CK T1110.003: Password Spraying](https://attack.mitre.org/techniques/T1110/003/): detection data sources and mitigations
- [Microsoft: Audit Directory Service Access](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-directory-service-access): the audit setting that produces event 4662
