# Bing SEO poisoning → Bumblebee → Akira: a fake OpManager installer to two encrypted domains (2025)

| | |
|---|---|
| **Date** | intrusion in July 2025 (the report gives days, not calendar dates); Akira ran about 44 hours after initial access; The DFIR Report published a flash alert on 2025-08-05 and the full report on 2026-06-29 |
| **CVE / CVSS** | none: no vulnerability was exploited. An IT administrator ran a trojanised installer that a web search had led a colleague to |
| **CISA KEV** | not applicable (no CVE) |
| **Affected** | an unnamed organisation (DFIR Report case, not identified) with a root and a child Active Directory domain, file servers and a Veeam backup server |
| **Bug class** | missing controls: software from a search result installed on a server, no alert on new privileged accounts, and backup credentials readable by any domain admin |
| **Impact** | about 75–80 GB of file shares, credentials and SYSVOL copied out over SFTP; Akira ransomware across the root domain, then the child domain two days later |

## Timeline
- **2022-03**: Bumblebee, a malware loader, is first seen (MITRE ATT&CK S1039). Ransomware crews use
  it to get a first foothold they then hand over or build on.
- **2024-04-18**: CISA, the FBI and international partners publish advisory AA24-109A on Akira
  ransomware, with its affiliates' tools and ways in.
- **2025-05-19**: Cyjax describes Bumblebee spread through Bing SEO poisoning: fake download sites
  for IT tools that rank in search results and serve trojanised installers.
- **2025-07, day 1**: a user searches Bing for "ManageEngine OpManager" and lands on the lookalike
  `opmanager[.]pro`, which redirects to a download site. The user puts the MSI on an internal share,
  and an IT administrator runs it on a server. Bumblebee loads through a signed Windows binary. About
  five hours later an AdaptixC2 beacon starts, and the attacker runs discovery, creates two domain
  accounts (`backup_DA`, `backup_EA`), adds one to Enterprise Admins and installs RustDesk on servers.
- **2025-07, day 2**: as `backup_EA` the attacker RDPs to a domain controller, copies `ntds.dit` with
  `wbadmin`, resets local administrator passwords, re-enables the built-in domain Administrator, runs
  "AV-killer" tools, and reads and decrypts the Veeam backup server's stored credentials.
- **2025-07, day 3**: a reverse SSH tunnel from a DC carries RDP and about 2.5 GB of data out. LSASS
  is dumped remotely on three hosts. About 39 hours in, FileZilla starts two SFTP sessions from a file
  server, each about 4.5 hours long. About 44 hours in, Akira runs, starting on the backup server,
  and shadow copies are deleted.
- **2025-07, day 5**: the attacker returns through RustDesk, RDPs to the child domain's DC and
  encrypts the child domain.
- **2025-08-05**: The DFIR Report and Swisscom B2B CSIRT publish a flash alert. Swisscom saw a second
  intrusion from the same campaign, which started from a fake Advanced IP Scanner site.
- **2025-11-13**: CISA revises AA24-109A with newer Akira tradecraft, including RustDesk and theft of
  Veeam credentials.
- **2026-06-29**: The DFIR Report publishes the full report, with data from both intrusions.

## How it works
No exploit was used. A search result did the initial-access work that a phishing email usually does.

1. **A poisoned search.** The attacker registers lookalike domains for IT tools and pushes them up
   the search results. Someone looking for a network-monitoring tool clicks the top hit and gets an
   MSI signed with a real (later revoked) code-signing certificate.
2. **A trusted person runs it.** The installer reached a server through an internal share, and an IT
   administrator ran it. The decoy installs the real software; alongside it, a legitimate Windows
   binary loads a malicious DLL from its own folder (DLL side-loading), and that DLL is Bumblebee.
3. **Loader, then C2.** Bumblebee checks the system language and exits on Russian-region locales,
   then reaches its C2 through domain-generation-algorithm (DGA) names. It drops AdaptixC2, an
   open-source post-exploitation framework, which gives the attacker a hands-on session.
4. **Make your own admins.** With the administrator's rights the attacker creates two domain
   accounts whose names look like service accounts and puts one in Enterprise Admins. From then on,
   every RDP session is a "real" admin logon.
5. **Take the keys.** `ntds.dit` is copied with the built-in backup tool. The Veeam server's
   configuration database holds the passwords Veeam uses to reach hypervisors and hosts, and the
   attacker reads them and decrypts them with Windows DPAPI.
6. **Steal, then encrypt, then come back.** FileZilla copies tens of gigabytes out over SFTP. Akira
   encrypts the root domain; two days later RustDesk lets the attacker back in to do the child
   domain.

```mermaid
flowchart LR
  A[Bing search<br/>'ManageEngine OpManager'] --> B[Lookalike site<br/>signed trojan MSI]
  B -->|IT admin runs it| C[Server: Bumblebee<br/>DLL side-load]
  C -->|~5 h| D[AdaptixC2 beacon<br/>discovery]
  D --> E[backup_EA in<br/>Enterprise Admins]
  E --> F[DC: wbadmin copies ntds.dit<br/>Veeam: psql reads credentials]
  E --> G[RustDesk on servers]
  F -->|FileZilla SFTP| H[(~75-80 GB out)]
  F -->|~44 h| I[Akira: root domain]
  G -->|day 5| J[Akira: child domain]
```

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Resource development | Lookalike download domains pushed up Bing's results | [T1583.001](https://attack.mitre.org/techniques/T1583/001/), [T1608.006](https://attack.mitre.org/techniques/T1608/006/) |
| Execution | An IT administrator ran the trojanised MSI | [T1204.002](https://attack.mitre.org/techniques/T1204/002/), [T1218.007](https://attack.mitre.org/techniques/T1218/007/) |
| Execution | `consent.exe` side-loads `msimg32.dll` (Bumblebee) | [T1574.001](https://attack.mitre.org/techniques/T1574/001/) |
| Command and control | Bumblebee DGA domains; AdaptixC2 over HTTPS | [T1568.002](https://attack.mitre.org/techniques/T1568/002/), [T1071.001](https://attack.mitre.org/techniques/T1071/001/) |
| Discovery | `nltest`, `net group`, `systeminfo`, NetScan, share hunting | [T1482](https://attack.mitre.org/techniques/T1482/), [T1069.002](https://attack.mitre.org/techniques/T1069/002/), [T1018](https://attack.mitre.org/techniques/T1018/) |
| Persistence | Two new domain accounts, one added to Enterprise Admins | [T1136.002](https://attack.mitre.org/techniques/T1136/002/), [T1098.007](https://attack.mitre.org/techniques/T1098/007/) |
| Persistence | RustDesk installed as a service on servers | [T1219.002](https://attack.mitre.org/techniques/T1219/002/) |
| Defence impairment | "AV-killer" tools run from `C:\ProgramData` | [T1685](https://attack.mitre.org/techniques/T1685/) (formerly T1562.001) |
| Credential access | `ntds.dit` copied with `wbadmin`; LSASS dumped through `comsvcs.dll` | [T1003.003](https://attack.mitre.org/techniques/T1003/003/), [T1003.001](https://attack.mitre.org/techniques/T1003/001/) |
| Credential access | Veeam credentials table read with `psql`, decrypted with DPAPI | [T1555](https://attack.mitre.org/techniques/T1555/) |
| Lateral movement | RDP as `backup_EA`; reverse SSH tunnel to carry RDP | [T1021.001](https://attack.mitre.org/techniques/T1021/001/), [T1572](https://attack.mitre.org/techniques/T1572/) |
| Exfiltration | FileZilla SFTP from a file server to a server in Ukraine | [T1048](https://attack.mitre.org/techniques/T1048/) |
| Impact | Shadow copies deleted through WMI; Akira encrypts both domains | [T1047](https://attack.mitre.org/techniques/T1047/), [T1490](https://attack.mitre.org/techniques/T1490/), [T1486](https://attack.mitre.org/techniques/T1486/) |

## Use case: attacker side
Read [Ethics & legal](../../ethics-and-legal.md) first: everything here is for defending systems you
own or are authorised to test.

- **Why this lure:** IT staff download tools all the time, often onto servers and often with admin
  rights. A fake site for a sysadmin tool reaches exactly the people whose accounts are worth most.
- **Why it got past controls:** the MSI was signed, the real software installed, and the malicious
  code ran inside a signed Windows binary. Nothing about the first hour looks like "malware ran".
- **Cheap persistence:** new accounts named like service accounts, and a free remote-desktop tool
  run as a service. Each one alone could pass for IT work.
- **Backups are a target, not a refuge:** the Veeam server gave both credentials and a place to
  start the encryption. CISA's advisory describes Akira affiliates going after Veeam repeatedly.
- **Hand-off economics:** Bumblebee is a loader; a separate crew may run the ransomware. That's why
  the gap between the first beacon and the hands-on work is hours, not minutes.

## Use case: defender side
- **Signals:**
  - initial access: an MSI run from a user's Downloads, Desktop or a share on a server
    (Application log 1040/1033, MsiInstaller); a signed Windows binary loading a DLL from a
    non-system folder (Sysmon event 7); a burst of DNS lookups for random-looking names (DGA);
  - accounts: event 4720 and then 4728/4756 adding the new account to a privileged group, then a
    4624 RDP logon from it, all inside an hour; 4724 password resets on `administrator`; 4722 on
    the built-in domain Administrator;
  - credentials: `wbadmin start backup` naming `ntds.dit`; `psql.exe` against `VeeamBackup`;
    `rundll32` with `comsvcs.dll` and `MiniDump`;
  - movement and exfiltration: `ssh.exe -R` from a server; RustDesk installed as a service;
    FileZilla on a file server; a long SFTP session on port 22 to a new address;
  - impact: shadow copies deleted through WMI; a new binary in `C:\ProgramData` run on many hosts.
- **Ready-made content:** the report lists public SigmaHQ rules it matched, including *MSI
  Installation From Suspicious Locations*, *Process Memory Dump Via Comsvcs.DLL* and *Delete Volume
  Shadow Copies Via WMI With PowerShell*, plus Emerging Threats signatures for Bumblebee's C2 check-in.
  Some of its rules are private. CISA AA24-109A lists Akira's tools and IOCs.
- **Mitigation:**
  - software for servers comes from a vetted repository or the vendor's own site, never a search
    result; block newly registered domains at the web proxy;
  - application control on servers, so an unexpected MSI or a DLL beside a system binary won't run;
  - alert on every new member of Domain Admins, Enterprise Admins, Administrators and Backup Operators;
  - keep the backup server out of the production domain, with its own MFA, and patch Veeam
    (CISA names CVE-2023-27532 and CVE-2024-40711 as Akira targets);
  - egress filtering: file servers and DCs have no reason to open SSH or SFTP to the internet;
  - offline or immutable backups that a domain admin can't delete.
- **What would have broken the chain earliest:** not running a downloaded installer on a server.
  Failing that, an alert on `backup_EA` joining Enterprise Admins on day 1, more than a day before
  any data left.

### Detection in practice
Start at the way in. This read-only check lists MSI installs that ran from a user folder or a share,
the pattern of this intrusion and of the Swisscom one:

```powershell
# msi_from_user_folders.ps1 - read-only: which MSI installers ran from a user folder or a share?
# The MsiInstaller provider logs event 1040 in the Application log with the package path. On a
# server, an MSI started from Downloads, Desktop, Temp or a network share is someone installing
# what they found on the web: how this Bumblebee intrusion began. Checks the signature if the file
# is still there. Windows PowerShell 5.1 or 7; no elevation needed.
param([int]$Days = 30, [string]$Pattern = '\\(Downloads|Desktop|Temp)\\|^\\\\')

$events = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'MsiInstaller';
  Id = 1040; StartTime = (Get-Date).AddDays(-$Days) } -ErrorAction SilentlyContinue
if (-not $events) { "[CHECK] no MsiInstaller 1040 events in the last $Days days (log cleared or rolled over?)"; return }

foreach ($e in $events) {
  $path = [string]$e.Properties[0].Value
  if ($path -notmatch $Pattern) { continue }
  $user = try { $e.UserId.Translate([Security.Principal.NTAccount]).Value } catch { [string]$e.UserId }
  $sig = if (Test-Path -LiteralPath $path) {
    $s = Get-AuthenticodeSignature -LiteralPath $path
    '{0} {1}' -f $s.Status, ($s.SignerCertificate.Subject -replace '^CN=([^,]+).*', '$1')
  } else { 'file gone' }
  '[REVIEW] {0:u}  {1}  {2}  signature: {3}' -f $e.TimeCreated.ToUniversalTime(), $user, $path, $sig
}
```

The next cheap, high-fidelity signal is the new admin. Export DC Security events 4720, 4728, 4732,
4756 and 4624 to JSON (from your SIEM, or `Get-WinEvent ... | ConvertTo-Json`) and run:

```sql
-- new_admin_fast_use.sql - DuckDB over a JSON array of DC Security events (4720, 4728/4732/4756, 4624).
-- Lists accounts put in a privileged group within a day of being created, and how soon they were
-- used: the "backup_DA / backup_EA" move. Real admin accounts come with a ticket and are rarely
-- logging on over RDP within the hour. Edit the path and the group list. Run: duckdb < new_admin_fast_use.sql
SET TimeZone = 'UTC';
CREATE OR REPLACE TEMP VIEW ev AS
SELECT TimeCreated::TIMESTAMP AS ts, EventID AS id, Computer AS host, SubjectUserName AS actor,
       TargetUserName AS target, MemberName AS member, LogonType AS lt, IpAddress AS ip
FROM read_json_auto('dc_security.json');

WITH created AS (
  SELECT lower(target) AS acct, ts AS created, actor AS created_by FROM ev WHERE id = 4720),
priv AS (           -- 4728 global, 4732 local, 4756 universal group (Enterprise Admins is universal)
  SELECT lower(regexp_extract(member, '^CN=([^,]+)', 1)) AS acct, min(ts) AS added, any_value(target) AS grp
  FROM ev WHERE id IN (4728, 4732, 4756)
    AND target IN ('Domain Admins', 'Enterprise Admins', 'Administrators', 'Schema Admins', 'Backup Operators')
  GROUP BY 1),
used AS (
  SELECT lower(target) AS acct, min(ts) AS first_logon, arg_min(host, ts) AS on_host, arg_min(lt, ts) AS lt
  FROM ev WHERE id = 4624 AND lt IN (3, 10) GROUP BY 1)
SELECT c.acct, strftime(c.created, '%Y-%m-%d %H:%M') AS created, c.created_by, p.grp,
       date_diff('minute', c.created, p.added) AS min_to_group,
       u.on_host, u.lt AS logon_type, date_diff('minute', c.created, u.first_logon) AS min_to_logon,
       CASE WHEN u.first_logon IS NULL THEN 'not used yet: check the ticket'
            WHEN date_diff('minute', c.created, u.first_logon) < 60 THEN 'USED WITHIN THE HOUR'
            ELSE 'used later: check the ticket' END AS verdict
FROM created c JOIN priv p USING (acct) LEFT JOIN used u USING (acct)
WHERE date_diff('hour', c.created, p.added) < 24     -- privileged within a day of being created
ORDER BY c.created;
```

The two credential steps that unlocked the domain and the backups each have a narrow command line:

```yaml
title: Domain Controller Database Copied With Wbadmin
id: 0b6c9e2f-4d1a-4f7e-9c35-7a2e8d41b6f3
status: experimental
description: |
    wbadmin.exe backing up ntds.dit (and usually the SYSTEM and SECURITY hives) to a folder or share.
    Real DC backups run as a scheduled system-state or bare-metal job; an interactive backup that
    names ntds.dit is an offline copy of every domain hash. Akira affiliates did this in 2025.
references:
    - https://thedfirreport.com/2026/06/29/from-bing-search-to-ransomware-bumblebee-and-adaptixc2-deliver-akira-3/
author: cyber-cookbook
date: 2026-12-10
tags:
    - attack.credential-access
    - attack.t1003.003
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\wbadmin.exe'
        CommandLine|contains|all:
            - 'start backup'
            - 'ntds.dit'
    condition: selection
falsepositives:
    - A backup tool that really names ntds.dit on the command line; check the account and the target
level: high
---
title: Veeam Credentials Table Read Through psql
id: 5e8a3d17-2b6c-4a90-8f41-c3d7e9b2a685
status: experimental
description: |
    psql.exe querying the credentials table of the VeeamBackup configuration database. Veeam keeps
    the passwords it uses to reach hypervisors and servers there; ransomware crews read and decrypt
    them to reach the backups and the hosts behind them.
references:
    - https://thedfirreport.com/2026/06/29/from-bing-search-to-ransomware-bumblebee-and-adaptixc2-deliver-akira-3/
    - https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-109a
author: cyber-cookbook
date: 2026-12-10
tags:
    - attack.credential-access
    - attack.t1555
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\psql.exe'
        CommandLine|contains|all:
            - 'VeeamBackup'
            - 'credentials'
    condition: selection
falsepositives:
    - Veeam support sessions; these are rare and should be scheduled
level: high
```

## Lab it
There's nothing to exploit, and no malware is needed. The lab finds the installer, the new admin
and the credential theft in your own logs and in synthetic data.

1. **Check a VM.** On a Windows lab VM, install any MSI from your Downloads folder, then run
   `msi_from_user_folders.ps1`. Run it again with `-Days 0` and see the `[CHECK]` line.
2. **Build a DC log.** Write `dc_security.json` with the fields `TimeCreated`, `EventID`, `Computer`,
   `SubjectUserName`, `TargetUserName`, `MemberName`, `LogonType` and `IpAddress`. Include an account
   created and added to Enterprise Admins within a minute and used over RDP 38 minutes later, a
   planned admin added to Domain Admins but first used three days later, and a new hire put in an
   ordinary group.
3. **Run the query.** Run `duckdb < new_admin_fast_use.sql`. The new hire shouldn't appear; the
   planned admin should appear with "check the ticket", and the fast one with "USED WITHIN THE HOUR".
4. **Test the Sigma rules.** Run `uvx --from sigma-cli sigma check`, then convert them with
   `uvx --from sigma-cli --with pysigma-backend-sqlite sigma convert -t sqlite --without-pipeline`.
   Run the SQL against a `logs` table with four rows: a `wbadmin` backup naming `ntds.dit`, a
   scheduled system-state backup, a `psql` query on the Veeam credentials table and a routine
   `SELECT version()`. Only the first and third should match.
5. **Tabletop.** The new-admin query fires at 14:40 on day 1. Write the next hour: which accounts you
   disable, which server you isolate, and what you look for on it (the MSI, a side-loaded DLL,
   RustDesk).
6. **Expected output** (illustrative, from a lab VM and the synthetic data):

    ```text
    [REVIEW] 2025-07-01 09:12:44Z  CORP\it.admin  C:\Users\it.admin\Desktop\ManageEngine-OpManager.msi  signature: file gone
    [REVIEW] 2025-07-01 11:30:02Z  CORP\it.admin  C:\Users\it.admin\Downloads\LibreOffice_x64.msi  signature: Valid The Document Foundation
    adm.jsmith  2025-07-01 10:00  iam.team  Domain Admins  5  DC01  10  4320  used later: check the ticket
    backup_ea  2025-07-01 14:02  it.admin  Enterprise Admins  1  DC01  10  38  USED WITHIN THE HOUR
    2025-07-02 01:10 DC01 CORP\backup_EA wbadmin.exe
    2025-07-02 03:30 VBR01 CORP\backup_EA psql.exe
    ```

## Lessons
- Search results are an initial-access channel for IT staff; server software should come from a
  vetted source, and an MSI run from Downloads on a server is worth an alert
  ([phishing analysis](../../40-blue-team/email-phishing-analysis.md)).
- A new account in a privileged group, used within the hour, is one of the cheapest high-fidelity
  alerts in AD; it fired on day 1 here, before any data left ([AD attacks](../../20-windows/ad-attacks.md)).
- `ntds.dit` and the backup server's stored passwords are the two credential stores that turn a
  foothold into total control; watch who reads them ([credential storage](../../20-windows/credential-storage.md)).
- Tens of gigabytes left over SFTP for hours; servers that never need outbound SSH shouldn't have it
  ([egress controls](../../40-blue-team/egress-controls-dns-web-filtering.md)).
- Compare [RDP password spray → RansomHub](rdp-spray-ransomhub.md): a different way in, then the
  same steps (new access, credentials, remote tools, exfiltration, encryption)
  ([threat hunting](../../40-blue-team/threat-hunting.md)).

## Sources
- [The DFIR Report: From Bing Search to Ransomware: Bumblebee and AdaptixC2 Deliver Akira](https://thedfirreport.com/2026/06/29/from-bing-search-to-ransomware-bumblebee-and-adaptixc2-deliver-akira-3/) (2026-06-29): the full timeline, tools, ATT&CK mapping and detection rules, covering both intrusions
- [The DFIR Report: Flash Alert: From Bing Search to Ransomware](https://thedfirreport.com/2025/08/05/from-bing-search-to-ransomware-bumblebee-and-adaptixc2-deliver-akira-2/) (2025-08-05): the first public account, with Swisscom B2B CSIRT
- [Cyjax: A Sting on Bing: Bumblebee delivered through Bing SEO poisoning campaign](https://www.cyjax.com/resources/blog/a-sting-on-bing-bumblebee-delivered-through-bing-seo-poisoning-campaign) (2025-05-19): the SEO-poisoning campaign behind the lure
- [CISA, FBI and partners AA24-109A: #StopRansomware: Akira Ransomware](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-109a) (2024-04-18, revised 2025-11-13): Akira affiliates' tools, Veeam targeting, mitigations
- [MITRE ATT&CK S1039: Bumblebee](https://attack.mitre.org/software/S1039/): the loader's history and techniques
