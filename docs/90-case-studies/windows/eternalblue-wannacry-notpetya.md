# EternalBlue, WannaCry and NotPetya (2017)

| | |
|---|---|
| **Date** | MS17-010 patch 14 March 2017; exploit leaked 14 April 2017; WannaCry 12 May 2017; NotPetya 27 June 2017 |
| **CVE / CVSS** | MS17-010 fixed six SMBv1 CVEs, CVE-2017-0143 to CVE-2017-0148. CVE-2017-0143 to -0146: CVSS 3.1 **8.8** (NVD); -0148: 8.1; -0147 (information disclosure): 7.5 |
| **CISA KEV** | yes, all six; CVE-2017-0143 added 2021-11-03, -0144 and -0145 on 2022-02-10, the rest in 2022 |
| **Affected** | Windows systems with SMBv1 enabled and without MS17-010, including out-of-support Windows XP and Server 2003, which Microsoft patched as an emergency on 12 May 2017 |
| **Bug class** | memory corruption in the SMBv1 server's handling of crafted requests, giving remote code execution as SYSTEM with no login |
| **Impact** | WannaCry: hospitals and companies in many countries, including at least 81 of 236 NHS trusts in England. NotPetya: a destructive wiper disguised as ransomware; the White House called it the most costly cyber-attack in history |

## Timeline
- **2017-03-14**: Microsoft releases MS17-010, rated Critical for all supported Windows versions.
- **2017-04-14**: the Shadow Brokers group publishes a set of exploits attributed to the NSA,
  including EternalBlue, EternalRomance and EternalChampion. Microsoft confirms they're
  fixed by MS17-010 or earlier patches. On the same date, per CISA, attackers backdoor the
  development environment of M.E.Doc, a Ukrainian tax program.
- **2017-05-12**: WannaCry spreads worldwide from about 04:00 EDT (US-CERT). Microsoft ships
  emergency patches for Windows XP, 8 and Server 2003. A security researcher registers the
  "kill switch" domain the malware checks, and new infections stop encrypting.
- **2017-06-27**: NotPetya starts in Ukraine through a malicious M.E.Doc update. Microsoft
  saw over 12,500 infected machines in Ukraine and infections in 64 other countries.
- **2017-10**: the UK National Audit Office reports on WannaCry's impact on the NHS.
- **2018-02-15**: the White House attributes NotPetya to the Russian military.
- **2018-09-06**: the US Justice Department charges Park Jin Hyok, a North Korean programmer
  linked to the "Lazarus Group", with creating WannaCry, among other attacks.
- **2020-10-19**: the US charges six officers of Russia's GRU Unit 74455, including for NotPetya.

## How it works
**The bug.** SMB (Server Message Block) is Windows file sharing on TCP 445. Version 1 dates
from the 1980s. MS17-010 fixed several bugs in how the SMBv1 *server* handled crafted
requests. The best-known exploit, EternalBlue, chained them to corrupt kernel memory and run code
as SYSTEM, with no account and no user action. Write-ups don't agree on which exploit maps to
which CVE: Microsoft's Petya analysis calls EternalBlue CVE-2017-0144, while its WannaCrypt
analysis names CVE-2017-0145. Patch all six, so the mapping doesn't matter in practice.

**WannaCry** turned the exploit into a worm. Each infected machine scanned its local network
and random internet addresses for port 445, exploited the hosts that answered, and installed itself.
It then encrypted files, deleted shadow copies and backups, and asked for $300 in bitcoin.
Before running, it tried to reach a long, unregistered domain. When a researcher registered it,
new infections found the domain and stopped.

**NotPetya** didn't need the exploit to start. It arrived as a signed-looking M.E.Doc update.
It then spread three ways at once:

- EternalBlue and EternalRomance, against unpatched machines;
- credentials stolen from memory by a Mimikatz-like tool, reused with a renamed PsExec or with
  WMIC against patched machines;
- `ADMIN$` shares, to copy itself across.

It overwrote the disk's boot record, scheduled a reboot with `schtasks`, cleared event logs and
encrypted the drive. The "ransom" couldn't actually restore anything.

```mermaid
flowchart TB
  subgraph WannaCry
    W1[Infected PC] -->|"scan 445: LAN + random internet"| W2[Unpatched SMBv1 host]
    W2 -->|EternalBlue| W3[Runs as SYSTEM, copies worm]
    W3 --> W4[Check kill-switch domain]
    W4 -->|"no answer"| W5[Encrypt files, delete shadow copies]
  end
  subgraph NotPetya
    N1[M.E.Doc update server, backdoored] --> N2[Accounting PC in Ukraine]
    N2 -->|EternalBlue / EternalRomance| N3[Unpatched hosts]
    N2 -->|"stolen creds + PsExec / WMIC"| N4[Patched hosts]
    N3 --> N5[Overwrite MBR, clear logs, reboot, encrypt]
    N4 --> N5
  end
```

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Initial access (NotPetya) | Backdoored M.E.Doc software update | [T1195.002 Compromise Software Supply Chain](https://attack.mitre.org/techniques/T1195/002/) |
| Discovery | Scanning for TCP 445 | [T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/) |
| Spread by exploit | EternalBlue / EternalRomance against SMBv1 | [T1210 Exploitation of Remote Services](https://attack.mitre.org/techniques/T1210/) |
| Spread by credentials (NotPetya) | Memory credential dump, then PsExec or WMIC over admin shares | [T1003.001 LSASS Memory](https://attack.mitre.org/techniques/T1003/001/), [T1021.002 SMB/Windows Admin Shares](https://attack.mitre.org/techniques/T1021/002/), [T1047 WMI](https://attack.mitre.org/techniques/T1047/) |
| Stop recovery | WannaCry deletes shadow copies and the backup catalog | [T1490 Inhibit System Recovery](https://attack.mitre.org/techniques/T1490/) |
| Cover tracks (NotPetya) | Clears System, Setup, Security and Application logs | [T1685.005 Clear Windows Event Logs](https://attack.mitre.org/techniques/T1685/005/) (formerly T1070.001) |
| Impact | Encrypt files; NotPetya also overwrites the MBR after a scheduled reboot | [T1486 Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/), [T1561.002 Disk Structure Wipe](https://attack.mitre.org/techniques/T1561/002/), [T1053.005 Scheduled Task](https://attack.mitre.org/techniques/T1053/005/) |

## Use case: attacker side
Test only systems you own or are authorised to test; see [ethics & legal](../../ethics-and-legal.md).
Points that carry over to pentests:

- **Prove exposure safely.** Nmap's `smb-protocols` script lists which SMB dialects a host
  accepts, and `smb-vuln-ms17-010` checks for the missing patch without exploiting it. That's
  enough for a finding.
- **Kernel exploits crash hosts.** EternalBlue-style exploits can blue-screen the target. Few
  engagements allow them, and only with written approval and a maintenance window.
- **Credentials beat exploits.** NotPetya spread through *patched* networks with stolen admin
  credentials. Shared local admin passwords and domain admins logging on everywhere are the
  findings that show this ([lateral movement](../../20-windows/lateral-movement.md)).

## Use case: defender side
- **Signals:**
  - one host suddenly contacting dozens of others on TCP 445, many without an answer;
  - SMBv1 traffic on a network that shouldn't have any;
  - `vssadmin delete shadows`, `wbadmin delete catalog` or `bcdedit ... recoveryenabled no`;
  - Security log 1102 and System log 104 (log cleared), `schtasks` creating a one-off `shutdown /r`;
  - PsExec-style service installs (System 7045) on many hosts within minutes.
- **Mitigation:**
  - Patch MS17-010 and disable SMBv1 everywhere; current Windows versions ship without it.
  - Block TCP 445 at the internet edge, and between workstations inside the network, since
    workstations rarely need to reach each other's file shares.
  - Use unique local admin passwords (Windows LAPS) and tiered admin accounts, so one stolen
    password doesn't reach every host.
  - Treat software updates from small vendors as a supply-chain risk: limit what update
    services can reach.
  - Keep offline or immutable backups, and test restores.
- **On Linux:** Samba servers aren't affected by MS17-010. Zeek or Suricata on a Linux sensor sees
  the 445 scanning and SMBv1 traffic of any infected Windows host
  ([Zeek & Suricata](../../40-blue-team/nsm-zeek-suricata.md)).

### Detection in practice
WannaCry ran all four recovery-inhibiting commands in one line. This Sigma rule catches each one
on its own (Sysmon Event ID 1 or Security 4688 with command lines):

```yaml
title: Shadow Copy, Backup Catalog or Boot Recovery Deletion
id: beaf6003-6ec8-4270-bb59-77f526b71eb0
status: experimental
description: Detects the built-in tools ransomware runs to stop recovery (vssadmin, wmic,
  wbadmin, bcdedit). WannaCry ran all four in one command line in May 2017.
author: Cyber Cookbook
date: 2026-12-02
tags:
  - attack.impact
  - attack.t1490
logsource:
  product: windows
  category: process_creation
detection:
  selection_vssadmin:
    Image|endswith: '\vssadmin.exe'
    CommandLine|contains|all: ['delete', 'shadows']
  selection_wmic:
    Image|endswith: '\WMIC.exe'
    CommandLine|contains|all: ['shadowcopy', 'delete']
  selection_wbadmin:
    Image|endswith: '\wbadmin.exe'
    CommandLine|contains|all: ['delete', 'catalog']
  selection_bcdedit:
    Image|endswith: '\bcdedit.exe'
    CommandLine|contains: ['recoveryenabled no', 'bootstatuspolicy ignoreallfailures']
  condition: 1 of selection_*
falsepositives:
  - Backup software or admins pruning old shadow copies; check the parent process and the account
level: high
```

On the network side, this script reads a Zeek `conn.log` and lists hosts that reach many
machines on TCP 445, as a worm does:

```bash
#!/bin/bash
# smb_fanout.sh - find hosts that contact many different machines on TCP 445.
# Usage: ./smb_fanout.sh conn.log [min-destinations]   (default 20)
LOG="${1:?usage: $0 conn.log [min]}"; MIN="${2:-20}"
echo "== sources talking SMB (445/tcp) to >= $MIN hosts"
zeek-cut id.orig_h id.resp_h id.resp_p proto conn_state < "$LOG" |
  awk -v min="$MIN" '$3 == 445 && $4 == "tcp" {
      if (!seen[$1 FS $2]++) { dst[$1]++ }
      if ($5 == "S0" || $5 == "REJ") fail[$1]++ ; total[$1]++ }
    END { for (s in dst) if (dst[s] >= min)
            printf "  %-15s %4d hosts  %5d conns  %3d%% unanswered\n", s, dst[s], total[s], 100*fail[s]/total[s] }' |
  sort -k2 -nr
```

## Lab it
You check exposure, then trigger the detections with harmless commands. No exploit or malware.
Use a Windows evaluation VM with Sysmon, and the Linux sensor from the [home lab](../../lab/index.md).

1. **Check SMBv1 on Windows.** `Get-SmbServerConfiguration | Select EnableSMB1Protocol,
   EnableSMB2Protocol` works without admin. In an elevated prompt,
   `Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol` shows whether it's installed.
2. **Scan for exposure from Kali.** Run `nmap -p445 --script smb-protocols,smb-vuln-ms17-010
   192.168.56.0/24` against the lab subnet only. Patched, SMBv1-free hosts list only `2:x` and
   `3:x` dialects.
3. **Catch the scan.** On the sensor, run `./smb_fanout.sh /opt/zeek/logs/current/conn.log 5`
   (path varies with the install). Your Kali host should top the list.
4. **Trigger the Sigma rule harmlessly.** On a VM snapshot, run commands that match but delete
   nothing: `vssadmin delete shadows /for=Z: /quiet` (no Z: drive, so it fails) and
   `wmic shadowcopy where "ID='none'" delete` (no such copy).
5. **Find the events.** `Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1} -MaxEvents 50 |
   Where-Object Message -match 'delete shadows|shadowcopy'`, then convert the rule with
   `sigma convert` for your SIEM. Revert the snapshot afterwards.
6. **Expected output** of step 3 (illustrative):

    ```text
    == sources talking SMB (445/tcp) to >= 5 hosts
      192.168.56.20     254 hosts    256 conns   97% unanswered
    ```

## Lessons
- Legacy protocols outlive their need. Find and disable SMBv1, and block 445 between
  workstations ([Windows lateral movement](../../20-windows/lateral-movement.md)).
- Patching late is almost as bad as not patching: two months passed between MS17-010 and
  WannaCry, and the exploit was public for four weeks of that
  ([Windows hardening for AD](../../20-windows/ad-hardening.md)).
- A worm needs no user, so detection must be fast and automatic; fan-out on 445 is a cheap,
  high-signal alert ([threat hunting](../../40-blue-team/threat-hunting.md)).
- Credential hygiene limits spread even on fully patched networks
  ([credential storage](../../20-windows/credential-storage.md)).
- Backups only help if the attacker can't delete them, and recovery plans need regular tests
  ([incident response lifecycle](../../40-blue-team/incident-response-lifecycle.md)).

## Sources
- [Microsoft Security Bulletin MS17-010](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010) (14 March 2017): the six CVEs and affected versions
- [MSRC: Protecting customers and evaluating risk](https://msrc.microsoft.com/blog/2017/04/protecting-customers-and-evaluating-risk) (14 April 2017) and [Customer guidance for WannaCrypt attacks](https://msrc.microsoft.com/blog/2017/05/customer-guidance-for-wannacrypt-attacks) (12 May 2017)
- [Microsoft: WannaCrypt ransomware worm targets out-of-date systems](https://www.microsoft.com/en-us/security/blog/2017/05/12/wannacrypt-ransomware-worm-targets-out-of-date-systems/) and [New ransomware, old techniques: Petya adds worm capabilities](https://www.microsoft.com/en-us/security/blog/2017/06/27/new-ransomware-old-techniques-petya-adds-worm-capabilities/): kill-switch domain, recovery-deletion commands, spreading methods
- [CISA: Indicators associated with WannaCry ransomware](https://www.cisa.gov/news-events/alerts/2017/05/12/indicators-associated-wannacry-ransomware) and [Petya ransomware (NotPetya)](https://www.cisa.gov/news-events/alerts/2017/07/01/petya-ransomware): the 12 May start, the M.E.Doc backdoor dated 14 April
- [UK National Audit Office: Investigation: WannaCry cyber attack and the NHS](https://www.nao.org.uk/reports/investigation-wannacry-cyber-attack-and-the-nhs/) (October 2017)
- [White House statement on NotPetya](https://trumpwhitehouse.archives.gov/briefings-statements/statement-press-secretary-25/) (15 February 2018); US DOJ: [Park Jin Hyok complaint](https://www.justice.gov/archives/opa/pr/north-korean-regime-backed-programmer-charged-conspiracy-conduct-multiple-cyber-attacks-and) (6 September 2018) and [six GRU officers charged](https://www.justice.gov/opa/pr/six-russian-gru-officers-charged-connection-worldwide-deployment-destructive-malware-and) (19 October 2020)
- [NVD: CVE-2017-0144](https://nvd.nist.gov/vuln/detail/CVE-2017-0144) and the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
