# CrowdStrike outage: when the defender's update is the incident (2024)

| | |
|---|---|
| **Date** | 2024-07-19: faulty content released 04:09 UTC, reverted 05:27 UTC (78 minutes). The flaw had been latent since Falcon sensor 7.11 (GA 2024-02-28) |
| **CVE / CVSS** | none: not a vulnerability and not an attack. An out-of-bounds read in the sensor's kernel-mode Content Interpreter, triggered by a routine detection-content update |
| **CISA KEV** | not applicable. CISA's alert said on day one that the outage was not a cyberattack |
| **Affected** | Windows hosts running Falcon sensor 7.11 or later that were online and received the update between 04:09 and 05:27 UTC. Mac and Linux hosts were not affected, nor were hosts that came online after 05:27 UTC |
| **Bug class** | a test and validation gap: the code expected 21 input fields and was given 20, and nothing checked. Faults in a boot-start kernel driver crash the whole machine, every time it starts |
| **Impact** | Microsoft estimated 8.5 million Windows devices, "less than one percent of all Windows machines". Airlines, hospitals, banks and broadcasters went down. Delta Air Lines' CEO put its cost at about US$500 million (Delta's own estimate). CrowdStrike reported about 99% of Windows sensors back online by 2024-07-29 |

## Timeline
- **2024-02-28**: Falcon sensor 7.11 adds a new detection type for Windows inter-process
  communication (IPC, such as named pipes). Its definition declares 21 input fields; the sensor code
  passes 20.
- **2024-03-05 to 04-24**: four IPC detection rules ship through Channel File 291. All use a wildcard
  for the 21st field, so the missing value is never read and nothing crashes.
- **2024-07-19 04:09 UTC**: two new rules ship. One actually checks field 21. Windows hosts that
  receive it crash with a blue screen and keep crashing on every boot.
- **2024-07-19 05:27 UTC**: CrowdStrike reverts the content. Hosts already in a boot loop don't
  recover by themselves.
- **2024-07-19**: CISA says the outage is not a cyberattack. Look-alike domains and fake "fixes"
  appear within hours.
- **2024-07-20**: Microsoft publishes its 8.5 million estimate and a USB recovery tool. CrowdStrike
  Intelligence reports a fake hotfix ZIP delivering the Remcos remote-access trojan.
- **2024-07-22 to 07-23**: CrowdStrike adds automated remediation and marks the bad file as known-bad
  (over 97% of sensors were back by 07-24).
  It also reports a fake recovery manual, a Word document that installs an information stealer.
- **2024-08-06**: CrowdStrike publishes its root cause analysis, with six findings and fixes.
- **2024-09-24**: CrowdStrike's Adam Meyers testifies before a US House Homeland Security subcommittee.
- **2024-11-19**: Microsoft announces the Windows Resiliency Initiative: Quick Machine Recovery, safe
  deployment rules for security vendors, and work on running security products outside the kernel.
- **2025-05-16**: a Georgia state court grants CrowdStrike's motion to dismiss Delta's suit "in part
  and denied in part". Press reports say the fraud claims went and the trespass and negligence claims
  stayed. Discovery was still under way in November 2026.
- **2025-07-22**: Quick Machine Recovery is generally available on Windows 11 24H2. It is on by default
  for Home and off by default for Pro and Enterprise, so managed fleets must switch it on.
- **2026-01-28**: a US court enters final judgment dismissing the shareholder class action over the
  outage; the plaintiffs did not appeal.
- **2026-11-17**: Microsoft says its Windows endpoint security platform, which gives security
  products user-mode APIs outside the kernel, is reaching general availability on Windows 11. Vendors
  are adopting it from late 2026 (CrowdStrike Falcon: Q1 2027).

## How it works
Falcon gets detection logic two ways: **sensor content** compiled into each sensor release, and
**Rapid Response Content**, data pushed from the cloud several times a day without a sensor update.
Rapid Response Content arrives as *channel files*. Each one fills in a *template type* built into
the sensor with *template instances*, which are matching rules over that type's input fields.
CrowdStrike calls it "configuration data; not code or a kernel driver". But it's read by code that
runs in the kernel.

1. **A mismatch nobody checked.** The IPC template type declared 21 inputs; the sensor passed 20. The
   sensor's build didn't compare the two (RCA finding 1). CrowdStrike's remediation hub states the
   counts the other way round; this note follows the root cause analysis.
2. **Tests that couldn't see it.** The 12 automated test cases and the first four live rules all used
   a wildcard for field 21, so the interpreter never read it (finding 3).
3. **No bounds check.** The Content Interpreter read its input array without checking its length
   (finding 2), so a rule that really tested field 21 read past the end of the array.
4. **A validator with the same bug.** The Content Validator also assumed 21 inputs and approved the new
   rule (finding 4).
5. **Everyone at once.** Rapid Response Content went to every online sensor without staged rings, and
   customers couldn't delay it. CrowdStrike added both afterwards (finding 6).
6. **Crash at boot, every boot.** The sensor's driver (`csagent.sys`) loads early in boot so it can
   watch for malware before anything else runs. It reloaded the bad channel file on each start,
   faulted at the next named-pipe event, and took the machine down with it. Microsoft's crash-dump
   analysis matched: an invalid read in `csagent.sys` just after channel file 291 was loaded.

```mermaid
flowchart LR
  A[Sensor 7.11:<br/>21 fields declared, 20 passed] --> B[Tests and first rules<br/>wildcard field 21]
  B --> C[2024-07-19 04:09 UTC<br/>rule reads field 21]
  C --> D[Out-of-bounds read<br/>in kernel driver]
  D --> E[Blue screen,<br/>boot loop]
  E --> F[Manual recovery,<br/>BitLocker keys]
  E --> G[Phishing and<br/>fake fixes]
```

Fixing it by hand meant booting each machine into Safe Mode or the Windows Recovery Environment
(WinRE), deleting `C-00000291*.sys`, and rebooting. On BitLocker-encrypted disks you first need that
machine's 48-digit recovery key. That's why thousands of help desks spent days reading keys out over
the phone.

## Attack chain
There was no attacker in the outage. The failure chain was:

| Step | What happened |
|---|---|
| Latent defect | Sensor 7.11 declares 21 inputs, passes 20, with no compile-time check |
| Missed by testing | Test cases and validator never exercise field 21 |
| Global push | New content reaches every online Windows sensor within 78 minutes |
| Kernel fault | Out-of-bounds read in a boot-start driver: crash on every boot |

Criminals moved in within a day. The table maps what CrowdStrike, Microsoft and CISA reported. The
sources give no ATT&CK IDs, so this mapping is the cookbook's.

| Step | What happened | ATT&CK |
|---|---|---|
| Prepare | Look-alike domains (`crowdstrikefix`, `crowdstrikebsod`, …) | [T1583.001 Domains](https://attack.mitre.org/techniques/T1583/001/) |
| Contact | Emails and calls posing as CrowdStrike support | [T1566.002 Spearphishing Link](https://attack.mitre.org/techniques/T1566/002/), [T1598.004 Spearphishing Voice](https://attack.mitre.org/techniques/T1598/004/), [T1684.001 Impersonation](https://attack.mitre.org/techniques/T1684/001/) (formerly T1656) |
| Fake hotfix | `crowdstrike-hotfix.zip`: `Setup.exe` side-loads HijackLoader, which runs Remcos | [T1204.002 Malicious File](https://attack.mitre.org/techniques/T1204/002/), [T1574.001 DLL](https://attack.mitre.org/techniques/T1574/001/) |
| Fake manual | Word macro decodes a DLL with `certutil` and runs it with `rundll32` | [T1566.001 Spearphishing Attachment](https://attack.mitre.org/techniques/T1566/001/), [T1140 Deobfuscate/Decode](https://attack.mitre.org/techniques/T1140/), [T1218.011 Rundll32](https://attack.mitre.org/techniques/T1218/011/) |
| Steal | The Daolpu stealer takes browser passwords and cookies | [T1555.003 Credentials from Web Browsers](https://attack.mitre.org/techniques/T1555/003/), [T1539 Steal Web Session Cookie](https://attack.mitre.org/techniques/T1539/) |

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). There's nothing to exploit here, but outages are
pretexts, and an authorised assessment should ask how an organisation behaves during one.

- **Would staff run a "fix" from an unknown sender during a crisis?** A social-engineering test that
  uses an outage pretext needs explicit permission in the rules of engagement
  ([scoping and rules of engagement](../../30-red-team/methodology-scoping-roe.md)).
- **Can you register a convincing look-alike of a key vendor's domain?** Brand monitoring should find
  it first ([OSINT](../../30-red-team/osint-recon.md)).
- **Who can push code or content to every host at once?** EDR, RMM, patch and MDM consoles are the
  real "domain admin"; map them and their approval steps.
- **How are BitLocker keys handed out?** A help desk that reads recovery keys over the phone without
  verifying the caller is an attack path.

## Use case: defender side
- **Signals:**
  - fleet: many hosts with the same stop code within minutes (0x50 or 0x7E here), a sudden drop in
    EDR and MDM check-ins, a surge in BitLocker recovery-key lookups;
  - host: System log event 41 (Kernel-Power, unexpected restart) repeating, event 1001 (BugCheck) with
    the stop code, `csagent.sys` as the faulting module in the dump;
  - opportunists: new `crowdstrike*` look-alike domains, `crowdstrike-hotfix.zip`, `Setup.exe` next to
    `madBasic_.bpl`, a `.docm` titled like Microsoft's recovery-tool post, Word starting `certutil
    -decode`.
- **Ready-made content:** CrowdStrike's LogScale queries and a YARA rule in its two threat-intel posts;
  CISA's alert lists the domains. Generic SigmaHQ rules for `certutil` decoding and Office-spawned
  `rundll32` cover the lure.
- **Recovery (Microsoft KB5042421, KB5042426 for servers):** boot to Safe Mode or WinRE, run
  `del C:\Windows\System32\drivers\CrowdStrike\C-00000291*.sys`, reboot. For BitLocker disks, get the
  key from Entra ID, AD or your vault. Microsoft's recovery USB does the same from WinPE. For cloud
  VMs, attach the OS disk to a helper VM and delete the file there, or roll back to a snapshot.
- **Prevention (your side):**
  - ask every vendor whose agent runs in the kernel how content is tested and staged, and whether you
    can choose rings or delay content, not just sensor versions;
  - keep BitLocker keys escrowed and retrievable when your identity provider, laptops and phones are
    also affected; print or vault the break-glass ones;
  - keep WinRE enabled, and have a tested runbook and recovery media for bare-metal and VM fleets;
  - on Windows 11 24H2 and later, turn on Quick Machine Recovery for managed devices (it ships off
    for Pro and Enterprise), so a boot-looping host can pull a fix from WinRE;
  - tell staff that fixes come only through IT's normal channels, and block the look-alike domains.
- **Prevention (vendor side):** CrowdStrike added compile-time input-count checks, runtime bounds
  checks, tests with non-wildcard values, staged rings with canaries, and customer control over
  content timing. Microsoft now requires its antivirus partners to follow safe deployment practices.
- **On Linux:** the Linux sensor wasn't affected, but the lesson is the same for any kernel module or
  eBPF agent: it can crash the host, so stage its updates.

### Detection in practice
Spotting the outage is a fleet question: one crash is a ticket, the same crash on 5% of hosts in a
quarter of an hour is an incident. If you collect System-log events 41 and 1001 centrally, this
DuckDB query finds the storm and lists the hosts that are looping:

```sql
-- crash_storm.sql: find a fleet-wide crash storm and the hosts stuck in a boot loop, from System-log
-- events collected centrally: 1001 (BugCheck, with the stop code) and 41 (Kernel-Power, unexpected
-- restart). crashes.csv = ts,host,event_id,bugcheck (UTC), and inventory.csv = host.
SET TimeZone = 'UTC';
CREATE OR REPLACE TABLE crashes AS
  SELECT * FROM read_csv('crashes.csv', header = true,
    columns = {'ts': 'TIMESTAMP', 'host': 'VARCHAR', 'event_id': 'INTEGER', 'bugcheck': 'VARCHAR'});
CREATE OR REPLACE MACRO fleet_size() AS (SELECT count(DISTINCT host) FROM read_csv('inventory.csv', header = true));

-- 1. Storm: one stop code on many hosts in the same 15 minutes. One crash is a ticket, but 2% of the fleet
--    with the same code is an incident. Tune both thresholds to your fleet.
SELECT time_bucket(INTERVAL 15 MINUTE, ts) AS window_start, bugcheck,
       count(DISTINCT host) AS hosts, round(100.0 * count(DISTINCT host) / fleet_size(), 1) AS pct_fleet
FROM crashes
WHERE event_id = 1001
GROUP BY ALL
HAVING count(DISTINCT host) >= 5 AND 100.0 * count(DISTINCT host) / fleet_size() >= 2
ORDER BY window_start;

-- 2. Boot loop: three or more unexpected restarts within an hour of the host's first one. These hosts
--    won't fix themselves and need hands (or a recovery USB) and probably a BitLocker key.
SELECT host, count(*) AS restarts, min(ts) AS first_crash, max(ts) AS last_crash
FROM (SELECT host, ts, min(ts) OVER (PARTITION BY host) AS first_ts FROM crashes WHERE event_id = 41)
WHERE ts <= first_ts + INTERVAL 1 HOUR
GROUP BY host
HAVING count(*) >= 3
ORDER BY restarts DESC, host;
```

Before the next one, check each host's recovery path. This script is read-only; run it elevated:

```powershell
<# recovery_readiness.ps1 - read-only check of one Windows host: could it be brought back by hand if a
   bad driver or security update put it in a boot loop tomorrow? Run elevated. Changes nothing.
   1. Recent unexpected restarts (System log 41) and bug checks (1001), so a loop shows up in triage.
   2. Windows RE enabled? It is the way into the recovery console when Windows won't boot.
   3. BitLocker: is there a recovery-password protector, and is the key stored somewhere you can reach?
   4. If the CrowdStrike channel folder exists, list Channel File 291 versions (2024 case only). #>
param(
    [int]$Days = 30,
    [string]$DriverDir = "$env:windir\System32\drivers\CrowdStrike"
)
$since = (Get-Date).AddDays(-$Days)

$events = Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 41, 1001; StartTime = $since } -ErrorAction SilentlyContinue |
    Where-Object { $_.ProviderName -in 'Microsoft-Windows-Kernel-Power', 'Microsoft-Windows-WER-SystemErrorReporting' }
$restarts = @($events | Where-Object Id -eq 41).Count
$bugchecks = @($events | Where-Object Id -eq 1001).Count
"[INFO]  last $Days days: $restarts unexpected restart(s), $bugchecks bug check(s)"
if ($restarts -ge 3) {
    $events | Where-Object Id -eq 1001 | Select-Object -First 3 |
        ForEach-Object { '        {0:u}  {1}' -f $_.TimeCreated.ToUniversalTime(), ($_.Message -split "`n")[0] }
}

$re = (& reagentc.exe /info 2>$null) -join "`n"
if     ($re -match 'Windows RE status:\s+Enabled')  { "[OK]    Windows RE is enabled" }
elseif ($re -match 'Windows RE status:\s+Disabled') { "[FIX]   Windows RE is disabled - reagentc /enable" }
else                                                { "[CHECK] Windows RE status unknown - run elevated (reagentc /info)" }

try {
    $vol = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
    if ($vol.ProtectionStatus -ne 'On') { "[INFO]  BitLocker is off on $env:SystemDrive - no key needed to recover, but the disk is unencrypted" }
    elseif ($vol.KeyProtector.KeyProtectorType -contains 'RecoveryPassword') {
        $ids = ($vol.KeyProtector | Where-Object KeyProtectorType -eq 'RecoveryPassword').KeyProtectorId -join ', '
        "[OK]    recovery password exists ($ids) - confirm this ID is escrowed in Entra ID / AD / your vault"
    }
    else { "[FIX]   BitLocker is on but has no recovery password - add one and escrow it before you need it" }
}
catch { "[CHECK] BitLocker state unknown - run elevated" }

if (Test-Path $DriverDir) {
    Get-ChildItem -Path $DriverDir -Filter 'C-00000291*.sys' -ErrorAction SilentlyContinue |
        ForEach-Object { '[INFO]  {0}  last written {1:u}' -f $_.Name, $_.LastWriteTime.ToUniversalTime() }
}
```

A `[FIX]` line is work to do now, while the machine still boots. The criminals' lure is easier to
catch, because it's the classic macro chain:

```yaml
title: Office Document Decodes and Runs a DLL (Fake Outage Recovery Manual Pattern)
id: 8d2e6b4a-1c7f-4a3e-9f5d-6b0c2e8a7d41
status: experimental
description: |
  Detects Word or Excel starting certutil to decode a file, or starting rundll32 directly. After the
  July 2024 CrowdStrike outage a fake "recovery tool" Word document used a macro to decode a
  Base64 blob with certutil and run the result with rundll32 (the Daolpu stealer). The same chain
  appears in many macro lures, so it is not specific to that campaign.
references:
  - https://www.crowdstrike.com/en-us/blog/fake-recovery-manual-used-to-deliver-unidentified-stealer/
  - https://www.cisa.gov/news-events/alerts/2024/07/19/widespread-it-outage-due-crowdstrike-update
author: cyber-cookbook (lab rule)
date: 2026-12-04
tags:
  - attack.execution
  - attack.t1204.002
  - attack.stealth
  - attack.t1140
  - attack.t1218.011
logsource:
  category: process_creation
  product: windows
detection:
  selection_parent:
    ParentImage|endswith:
      - '\WINWORD.EXE'
      - '\EXCEL.EXE'
  selection_certutil:
    Image|endswith: '\certutil.exe'
    CommandLine|contains:
      - '-decode'
      - '/decode'
  selection_rundll32:
    Image|endswith: '\rundll32.exe'
  condition: selection_parent and (selection_certutil or selection_rundll32)
falsepositives:
  - Rare. Some add-ins call rundll32 to open printer or control-panel dialogs; check the DLL path
level: high
```

([detection engineering](../../40-blue-team/detection-engineering-sigma.md),
[log sources](../../40-blue-team/log-sources.md), [event logs](../../20-windows/event-logs.md)).

## Lab it
Don't try to reproduce the crash with real vendor files. Practise detection and recovery on a
disposable Windows VM.

1. **Make the data.** Write `inventory.csv` (120 hosts) and `crashes.csv` (`ts,host,event_id,bugcheck`)
   with a few unrelated bug checks over two days, then 40 hosts crashing with `0x00000050` between
   04:10 and 05:30 UTC on 2024-07-19, most of them three to six times.
2. **Find the storm.** Run `crash_storm.sql` in DuckDB. The unrelated crashes should not appear.
3. **Check readiness.** On a Windows VM, run `recovery_readiness.ps1` elevated. Then enable WinRE
   (`reagentc /enable`), turn on BitLocker with a recovery password, and run it again.
4. **Rehearse the fix.** Snapshot the VM. Create a dummy
   `C:\Windows\System32\drivers\CrowdStrike\C-00000291-test.sys` (on a VM without Falcon). Boot into
   WinRE, unlock the drive with `manage-bde -unlock C: -RecoveryPassword <key>`, delete the file from
   the command prompt and reboot. Time it, then multiply by your fleet.
5. **Tabletop.** It's 06:00 and 2,000 laptops are boot-looping, 40% of them remote. Who reads out
   BitLocker keys, how do they verify callers, and what if your identity provider is down too?
6. **Expected output** (illustrative, from the synthetic data in step 2):

    ```text
    window_start         bugcheck    hosts  pct_fleet
    2024-07-19 04:15:00  0x00000050     11        9.2
    2024-07-19 04:30:00  0x00000050     12       10.0
    2024-07-19 04:45:00  0x00000050     15       12.5
    ...
    host   restarts  first_crash          last_crash
    WS009         6  2024-07-19 04:36:00  2024-07-19 05:04:00
    WS012         6  2024-07-19 05:17:00  2024-07-19 05:39:00
    ...                                   (30 hosts in all)
    ```

## Lessons
- Detection content is code in practice: test it with real values, not wildcards, and roll it out in
  rings ([detection engineering](../../40-blue-team/detection-engineering-sigma.md)).
- Availability is part of security. A recovery runbook, enabled WinRE and reachable BitLocker keys
  decided how long each organisation was down ([incident response](../../40-blue-team/incident-response-lifecycle.md)).
- Anything in the kernel can take the machine down with it, and boot-start drivers do so on every boot
  ([Windows internals](../../20-windows/internals-tokens-services-registry.md)).
- Every crisis is a phishing season; tell people in advance where real fixes will come from
  ([phishing analysis](../../40-blue-team/email-phishing-analysis.md)).
- Compare [SolarWinds](../supply-chain/solarwinds-sunburst.md) and [3CX](../supply-chain/3cx.md):
  the same trusted update channel, used on purpose by an attacker
  ([threat intelligence](../../40-blue-team/threat-intelligence.md)).

## Sources
- [CrowdStrike: Channel File 291 root cause analysis](https://www.crowdstrike.com/wp-content/uploads/2024/08/Channel-File-291-Incident-Root-Cause-Analysis-08.06.2024.pdf) (2024-08-06, PDF): mechanism, six findings, fixes
- [CrowdStrike: preliminary post-incident review](https://www.crowdstrike.com/en-us/blog/falcon-content-update-preliminary-post-incident-report/) (2024-07-24, updated 07-25): 04:09 and 05:27 UTC, scope, sensor versions
- [CrowdStrike: remediation and guidance hub](https://www.crowdstrike.com/falcon-content-update-remediation-and-guidance-hub/): recovery steps, recovery timeline
- [Microsoft: helping our customers through the CrowdStrike outage](https://blogs.microsoft.com/blog/2024/07/20/helping-our-customers-through-the-crowdstrike-outage/) (2024-07-20): the 8.5 million estimate
- [Microsoft KB5042421](https://support.microsoft.com/kb/5042421): manual recovery, stop codes, BitLocker
- [Microsoft: Windows security best practices for integrating and managing security tools](https://www.microsoft.com/en-us/security/blog/2024/07/27/windows-security-best-practices-for-integrating-and-managing-security-tools/) (2024-07-27): crash-dump analysis, kernel vs user mode
- [CISA: widespread IT outage due to CrowdStrike update](https://www.cisa.gov/news-events/alerts/2024/07/19/widespread-it-outage-due-crowdstrike-update) (2024-07-19, updated): not a cyberattack, phishing warnings
- [CrowdStrike: likely eCrime actor capitalising on Falcon sensor issues](https://www.crowdstrike.com/en-us/blog/likely-ecrime-actor-capitalizing-on-falcon-sensor-issues/) (2024-07-20): fake hotfix, HijackLoader, Remcos
- [CrowdStrike: fake recovery manual used to deliver unidentified stealer](https://www.crowdstrike.com/en-us/blog/fake-recovery-manual-used-to-deliver-unidentified-stealer/) (2024-07-22): Daolpu
- [Microsoft: Windows security and resiliency](https://blogs.windows.com/windowsexperience/2024/11/19/windows-security-and-resiliency-protecting-your-business/) (2024-11-19): Windows Resiliency Initiative
- [Microsoft: resilience in action for Windows devices](https://techcommunity.microsoft.com/blog/windows-itpro-blog/resilience-in-action-for-windows-devices/4434571) (2025-07-22): Quick Machine Recovery GA and defaults
- [Microsoft: what's next, Windows endpoint security platform](https://techcommunity.microsoft.com/blog/windows-itpro-blog/whats-next-windows-endpoint-security-platform/4572663) (2026-11-17): user-mode security platform GA, vendor dates
- [CrowdStrike 10-Q for the quarter ended 2026-10-31](https://www.sec.gov/Archives/edgar/data/1535527/000153552726000038/crwd-20261031.htm) (filed 2026-11-23): status of the Delta and other suits
