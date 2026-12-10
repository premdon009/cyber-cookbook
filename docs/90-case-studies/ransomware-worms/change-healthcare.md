# Change Healthcare: one portal without MFA, a nation's pharmacy claims down (2024)

| | |
|---|---|
| **Date** | initial access 2024-02-12; ransomware deployed 2024-02-21; disclosed to the SEC 2024-02-22 |
| **CVE / CVSS** | none: no vulnerability was exploited. The attackers logged in with stolen credentials to a remote-access portal that didn't require MFA |
| **CISA KEV** | not applicable (no CVE) |
| **Affected** | Change Healthcare (part of UnitedHealth Group's Optum), the largest US clearinghouse for medical claims, eligibility checks and pharmacy payments |
| **Bug class** | missing control: single-factor authentication on an internet-facing Citrix portal |
| **Impact** | weeks of disruption to US claims and prescriptions; data on about **192.7 million** people (Change's count to HHS as of 2025-07-31, the largest US health-data breach on record); UnitedHealth reported USD 2.2 billion of direct response costs and USD 867 million of business disruption for 2024, then a further USD 799 million charge in late 2025; a ransom it confirmed paying but never sized (about USD 22 million by blockchain tracing) |

## Timeline
- **2023-12-19**: CISA, the FBI and HHS warn about ALPHV/BlackCat; a 2024-02-27 update says
  healthcare has been the group's most-targeted sector since mid-December.
- **2024-02-12**: attackers log in to a Change Healthcare Citrix remote-access portal with
  compromised credentials. The portal has no MFA (CEO testimony).
- **2024-02-12 to 02-21**: nine days inside: moving through the network and copying data out.
- **2024-02-21**: ransomware is deployed. UnitedHealth disconnects Change's data centres and calls the
  FBI. Pharmacies and providers across the US lose claims processing.
- **2024-02-22**: UnitedHealth's 8-K says it identified a "suspected nation-state associated" actor
  the day before; that attribution didn't hold up. The attacker was an ALPHV/BlackCat affiliate.
- **2024-03-01**: a single transaction of about USD 22 million reaches an address linked to ALPHV
  (Krebs, from blockchain tracing). On 03-03 the affiliate ("Notchy") says on a crime forum that Change
  paid and that ALPHV kept the money; ALPHV then vanishes behind a fake law-enforcement seizure banner,
  an exit scam.
- **2024-04**: a second group, RansomHub, reportedly demands another ransom for the same data, which
  the affiliate had kept.
- **2024-05-01**: CEO Andrew Witty testifies to Congress: compromised credentials, a Citrix portal
  without MFA, and that he decided to pay. MFA has since been turned on for every external login.
- **2024-10-22**: Change tells HHS that about 100 million notices have gone out. By 2025-01-24 it
  counts about 190 million people affected, and on 2025-07-31 about 192.7 million (HHS OCR FAQ).
- **2024-12-16**: Nebraska's attorney general sues Change, UnitedHealth and Optum; a judge denies their
  motion to dismiss in November 2025. Iowa files its own suit on 2026-03-31. Over 130 private cases
  are combined in a federal multidistrict case in Minnesota (MDL 3108).

## How it works
There was no exploit. Every step used something the attacker was allowed to do once they had a
password.

1. **Credentials.** The attackers had a valid username and password for the Citrix portal.
   UnitedHealth hasn't said how they got them. Nebraska's complaint alleges a customer-support
   employee's Citrix login was posted in a Telegram group selling stolen credentials on 2024-02-11,
   and Hudson Rock reported an infostealer infection of a Change employee on 2024-02-07 without being
   able to tie it to the attack. Neither is confirmed.
2. **No second factor.** UnitedHealth's policy was MFA on all external-facing systems, but this
   portal didn't have it. Witty said the company was upgrading technology it had acquired and hadn't
   yet established why MFA was missing. A policy is only as good as the inventory that checks it.
3. **Nine quiet days.** Remote access gave the attacker a desktop inside. They moved laterally and
   copied data out before doing anything noisy.
4. **Encrypt and extort.** Ransomware followed exfiltration, so restoring from backup didn't end the
   extortion: the stolen data was leverage of its own.
5. **One hub, many dependants.** Change sat between thousands of providers, pharmacies and insurers.
   Taking it offline stopped claims nationally, and UnitedHealth advanced more than USD 9 billion to
   providers to keep them afloat.
6. **Paying bought little.** The payment went to ALPHV's operators, the affiliate says it kept a copy,
   and the data was reportedly offered for ransom again. There is no way to check that stolen data was deleted.

```mermaid
flowchart LR
  A[Stolen password] --> B[Citrix portal<br/>no MFA]
  B --> C[9 days inside:<br/>lateral movement]
  C --> D[Bulk data theft]
  D --> E[Ransomware<br/>2024-02-21]
  E --> F[Clearinghouse offline,<br/>US claims stall]
  E --> G[Ransom paid; data<br/>reportedly re-extorted]
```

Ransomware-as-a-service explains the chaos after the payment: affiliates break in, the operator
runs the encryptor and leak site, and they split the money. When the operator ran off with the
ransom, the affiliate still had the data.

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Initial access | Compromised credentials on an internet-facing Citrix portal | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/), [T1133 External Remote Services](https://attack.mitre.org/techniques/T1133/) |
| Lateral movement | Movement through the network over nine days (details not public) | [T1021.001 RDP](https://attack.mitre.org/techniques/T1021/001/) (typical for ALPHV, not confirmed here) |
| Exfiltration | Data copied out before encryption | [T1567.002 Exfiltration to Cloud Storage](https://attack.mitre.org/techniques/T1567/002/) (ALPHV's usual method) |
| Impact | Ransomware across Change's environment | [T1486 Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/) |
| Extortion | Ransom paid, then a second demand | [T1657 Financial Theft](https://attack.mitre.org/techniques/T1657/) |

No incident-response report for this intrusion has been published, so the mapping uses what the
testimony confirms (credentials, portal, no MFA, lateral movement, data theft, encryption). The IDs
for the middle rows are the cookbook's own mapping of tools CISA's ALPHV advisory lists, such as
remote-access software and uploads to Mega, and are marked as typical rather than confirmed.

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). The useful red-team question here isn't how to
break in; it's whether the client's own policy is enforced everywhere it claims to be.

- **Enumerate every external login page** in scope: VPNs, Citrix and RDP gateways, webmail, vendor
  portals. Forgotten ones are where policies lapse ([OSINT and recon](../../30-red-team/osint-recon.md),
  [scanning](../../30-red-team/scanning-enumeration.md)).
- **Test each one for a second factor** with a test account the client provides. One portal without
  MFA is the finding, whatever the policy document says.
- **Check credential exposure.** With the client's permission, search breach and infostealer data for
  their domains; a valid password on sale is half of this attack ([password attacks](../../30-red-team/password-attacks.md)).
- **Measure the blast radius.** From a remote-access foothold, what can a normal user reach? Flat
  networks turned nine days into a national outage ([AD attack paths](../../30-red-team/ad-attack-paths.md)).

## Use case: defender side
- **Signals:**
  - identity: successful single-factor sign-ins to remote-access apps; logins from new countries or
    hosting providers; a service account logging in interactively;
  - Windows: logon type 10 (RemoteInteractive) bursts from the Citrix hosts, new accounts
    (event 4720) and privileged-group changes (4728, 4732), new services (7045);
  - exfiltration: rclone, MEGA or other sync tools on servers; large uploads to cloud storage from
    hosts that never do that;
  - impact: shadow-copy and backup deletion, mass file renames.
- **Ready-made content:** CISA's AA23-353A lists ALPHV's tools, IOCs and mitigations; SigmaHQ has
  general rules for rclone, AnyDesk, ngrok and shadow-copy deletion.
- **Mitigation:**
  - phishing-resistant MFA on every externally reachable login, with no exceptions, and a regular
    check that it's actually enforced;
  - an inventory of internet-facing services compared against policy, so a forgotten portal is found
    by you first;
  - segmentation so one enclave can't reach the whole estate; egress limits on data servers;
  - offline backups and a tested rebuild plan; a plan for the outage of a hub others depend on;
  - decide in advance how you'd handle a ransom demand: paying didn't stop the second one.
- **On Windows:** the attacker worked on Windows hosts behind the portal; see
  [event logs](../../20-windows/event-logs.md), [lateral movement](../../20-windows/lateral-movement.md)
  and the sweep below.

### Detection in practice
The whole case turns on one question: which remote-access apps let someone in with only a password?
If your gateway signs users in through Entra ID, the sign-in log answers it. This DuckDB query reads
a JSON export of it:

```sql
-- single_factor_remote_access.sql - DuckDB over an Entra ID sign-in log export (JSON array).
-- The Change Healthcare lesson in one query: which remote-access apps let people in on a password alone?
-- Edit the export path and the two lists below. Run: duckdb < single_factor_remote_access.sql
SET TimeZone = 'UTC';
CREATE OR REPLACE MACRO remote_apps() AS ['Citrix Gateway', 'VPN', 'Remote Desktop Gateway'];
CREATE OR REPLACE MACRO internal(ip) AS ip LIKE '10.%' OR ip LIKE '192.168.%';

CREATE OR REPLACE TEMP VIEW ok AS
SELECT createdDateTime::TIMESTAMP AS ts, userPrincipalName AS upn, appDisplayName AS app,
       ipAddress AS ip, location.countryOrRegion AS country,
       authenticationRequirement = 'singleFactorAuthentication' AS single_factor
FROM read_json_auto('signins.json')
WHERE status.errorCode = 0;                      -- successful sign-ins only

-- 1. MFA coverage per app: anything remote-facing below 100% is a finding
SELECT app, count(*) AS logins, count(*) FILTER (WHERE single_factor) AS single_factor,
       round(100.0 * count(*) FILTER (WHERE NOT single_factor) / count(*), 1) AS mfa_pct
FROM ok GROUP BY app ORDER BY mfa_pct, app;

-- 2. The logins to chase: single-factor, into a remote-access app, from outside
SELECT strftime(ts, '%Y-%m-%d %H:%M') AS time, upn, app, ip, country
FROM ok
WHERE single_factor AND list_contains(remote_apps(), app) AND NOT internal(ip)
ORDER BY ts;
```

A gateway that does its own authentication (a local LDAP or RADIUS setup) won't appear here; check
it by trying to log in with a test account that has no second factor. Further in, ALPHV affiliates
usually copy data out with sync tools before encrypting anything. A Sigma rule for that step:

```yaml
title: Cloud Sync or Bulk-Copy Tool Started on a Windows Host
id: d94f8124-3e4a-4532-8ed1-534b7f031d51
status: experimental
description: |
    Rclone or a MEGA client starting. ALPHV/BlackCat affiliates and many other ransomware crews copy
    data out with these tools before they encrypt anything. They are rare on servers, so on a
    server or data store a hit means "who installed this and what did it upload?".
references:
    - https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-353a
author: cyber-cookbook
date: 2026-12-04
tags:
    - attack.exfiltration
    - attack.t1567.002
logsource:
    category: process_creation
    product: windows
detection:
    selection_image:
        Image|endswith:
            - '\rclone.exe'
            - '\MEGAcmdServer.exe'
            - '\MEGAclient.exe'
            - '\MEGAsync.exe'
    selection_renamed_rclone:
        CommandLine|contains|all:
            - ' copy '
            - '--config'
    selection_remote:   # remote names come from the attacker's config file; these are only common ones
        CommandLine|contains:
            - 'mega:'
            - ' sftp:'
    condition: selection_image or (selection_renamed_rclone and selection_remote)
falsepositives:
    - Admins or backup jobs that really use rclone or MEGA; allow-list them by host and account
level: high
```

If the rule fires, or you suspect exfiltration already happened, sweep the host. An rclone config
file names the cloud accounts the data went to, so copy it before anyone cleans up:

```powershell
# find_sync_tools.ps1 - read-only: look for rclone and MEGA clients, and rclone config files, on a host.
# Ransomware affiliates often drop rclone (sometimes renamed) with a config naming the cloud account
# the data went to. The config is evidence: copy it before anyone deletes the tool.
param(
  [string[]]$Roots = @("$env:SystemDrive\Users", "$env:ProgramData", "$env:windir\Temp", "$env:SystemDrive\PerfLogs")
)
$names = '^(rclone\.exe|rclone\.conf|MEGAcmdServer\.exe|MEGAclient\.exe|MEGAsync\.exe)$'
Get-ChildItem -Path $Roots -Recurse -File -Force -ErrorAction SilentlyContinue |
  Where-Object { $_.Name -match $names -or
                 ($_.Extension -eq '.exe' -and $_.VersionInfo.OriginalFilename -eq 'rclone.exe') } |
  ForEach-Object {
    $what = if ($_.Name -like '*.conf') {
      'remotes=' + ((Select-String -Path $_.FullName -Pattern '^\[(.+)\]$' | ForEach-Object { $_.Matches[0].Groups[1].Value }) -join ',')
    } else { 'product=' + $_.VersionInfo.ProductName }
    '{0:u}  {1}  {2}' -f $_.LastWriteTimeUtc, $_.FullName, $what
  }
```

## Lab it
There's nothing to exploit, so the lab is about finding the gap and the exfiltration.

1. **Build a sign-in export.** Write a small `signins.json` array in the Entra sign-in format
   (`createdDateTime`, `userPrincipalName`, `appDisplayName`, `ipAddress`,
   `authenticationRequirement`, `status.errorCode`, `location.countryOrRegion`): MFA logins for most
   users, and two single-factor successes for a service account from an outside IP.
2. **Run the query** with the DuckDB CLI, or in Python with `uvx --with duckdb python`. Change the
   `remote_apps()` list to match your app names.
3. **Test the Sigma rule.** Run `uvx --from sigma-cli sigma check` on it, convert it with
   `sigma convert -t sqlite`, and run the SQL against a few process events: real rclone, rclone
   renamed to `svchost32.exe`, robocopy and a backup tool (the last two shouldn't match).
4. **Sweep a lab folder.** On a Windows VM, create `Users\x\AppData\Roaming\rclone\rclone.conf` with
   two `[remote]` sections under a lab root, and run `find_sync_tools.ps1 -Roots <lab root>\Users`.
5. **Tabletop.** You find one portal without MFA that's been used from abroad. Write the first six
   hours: who you call, what you disable, which logs you copy.
6. **Expected output** (illustrative, from the synthetic data):

    ```text
    app                         logins  single_factor  mfa_pct
    Citrix Gateway              4       2              50.0
    Office 365 Exchange Online  2       1              50.0
    2024-02-12 03:14  svc.claims@corp.example  Citrix Gateway  203.0.113.50  NL
    2024-02-12 03:20  svc.claims@corp.example  Citrix Gateway  203.0.113.50  NL
    2024-02-19 02:10  FS01  C:\ProgramData\rclone.exe
    2024-02-19 02:40  FS01  C:\ProgramData\svchost32.exe
    2026-12-04 09:05:19Z  C:\Lab\Users\x\AppData\Roaming\rclone\rclone.conf  remotes=mega,box2
    ```

## Lessons
- MFA policy means nothing until every external login is checked against it; the gap was one portal
  ([AD hardening](../../20-windows/ad-hardening.md)).
- Valid credentials need no exploit and set off no exploit alerts; watch how logins happen, not just
  whether they succeed ([threat hunting](../../40-blue-team/threat-hunting.md)).
- Data theft comes first in modern ransomware, so backups solve only half the problem
  ([incident response](../../40-blue-team/incident-response-lifecycle.md)).
- Concentration risk: one clearinghouse stalled a nation's claims. Map which of your suppliers are
  single points of failure ([log sources](../../40-blue-team/log-sources.md)).
- Compare [Colonial Pipeline](colonial-pipeline.md), another ransomware entry through a VPN account
  without MFA, [RDP password spray → RansomHub](rdp-spray-ransomhub.md), the same playbook started
  from guessed RDP passwords, and [Snowflake](../identity-cloud/snowflake.md), stolen passwords on accounts without MFA at scale.

## Sources
- [Andrew Witty, written testimony to the House Energy & Commerce Committee](https://docs.house.gov/meetings/IF/IF02/20240501/117242/HHRG-118-IF02-Wstate-WittyS-20240501-U5.pdf) (2024-05-01): Citrix portal, no MFA, dates, decision to pay
- [UnitedHealth Group Form 8-K](https://sec.gov/Archives/edgar/data/731766/000073176624000045/unh-20240221.htm) (2024-02-22): first disclosure
- [UnitedHealth Group FY2024 10-K](https://www.unitedhealthgroup.com/content/dam/UHG/PDF/investors/2024/UNH-Q4-2024-Form-10-K.pdf) and [FY2025 10-K](https://www.unitedhealthgroup.com/content/dam/UHG/PDF/investors/2025/UNH-Q4-2025-Form-10-K.pdf): costs, provider loans, the USD 799 million charge
- [HHS OCR: Change Healthcare incident FAQ](https://www.hhs.gov/hipaa/for-professionals/special-topics/change-healthcare-cybersecurity-incident-frequently-asked-questions/index.html): notices sent and people affected, OCR's investigation
- [Nebraska Attorney General complaint](https://ago.nebraska.gov/sites/default/files/doc/Court%20Filing_10.pdf) (2024-12-16): the state's allegations on how the credentials leaked
- [CISA/FBI/HHS AA23-353A: ALPHV Blackcat](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-353a) (2023-12-19, updated 2024-02-27): TTPs, IOCs, healthcare targeting
- [Krebs on Security: BlackCat implodes after apparent USD 22M payment](https://krebsonsecurity.com/2024/03/blackcat-ransomware-group-implodes-after-apparent-22m-ransom-payment-by-change-healthcare/) (2024-03-05): payment tracing, affiliate dispute, exit scam
- [TechCrunch: UnitedHealth CEO tells Senate all systems now have MFA](https://techcrunch.com/2024/05/01/unitedhealth-ceo-tells-senate-all-systems-now-have-multi-factor-authentication-after-hack) (2024-05-01): Witty's spoken answers on the missing MFA
