# Windows persistence: Run keys, services, tasks, WMI & how to find them

**Level:** L2 · **Platforms:** Windows (Linux equivalents noted) · **ATT&CK:** [T1547.001](https://attack.mitre.org/techniques/T1547/001/), [T1543.003](https://attack.mitre.org/techniques/T1543/003/), [T1053.005](https://attack.mitre.org/techniques/T1053/005/), [T1546.003](https://attack.mitre.org/techniques/T1546/003/), [T1546.012](https://attack.mitre.org/techniques/T1546/012/), [T1546.015](https://attack.mitre.org/techniques/T1546/015/) · **Lab:** home lab Windows VM + Sysmon + Autoruns

## What & why
Persistence is how an intruder survives a reboot, a logoff or a killed process. Windows has
**hundreds** of places that start code automatically ("autostart extensibility points", ASEPs),
because software legitimately needs them. Attackers pick one, and usually one that blends in.
Defenders have the advantage of a finite list: tools like Autoruns enumerate the known places, so
a baseline and a diff find most of them. This is the Windows companion of
[Linux persistence](../10-linux/persistence.md). It builds on
[internals](internals-tokens-services-registry.md) and [Sysmon](sysmon.md). L2 material.
(The planned "PowerShell for admins" note is covered by [PowerShell for security](../00-foundations/powershell-for-security.md).)

## How it works
The common mechanisms, roughly from most to least often seen:

| Mechanism | Where it lives | Needs | ATT&CK |
|---|---|---|---|
| **Run / RunOnce keys** | `HKCU\` or `HKLM\Software\Microsoft\Windows\CurrentVersion\Run[Once]` | user (HKCU) / admin (HKLM) | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) |
| **Startup folder** | `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`, `%ProgramData%\...\StartUp` | user / admin | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) |
| **Scheduled task** | `C:\Windows\System32\Tasks\`, plus the `TaskCache` registry key | user (own tasks) / admin (SYSTEM tasks) | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) |
| **Service** | `HKLM\SYSTEM\CurrentControlSet\Services\<name>` | admin | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) |
| **WMI event subscription** | `root\subscription` namespace: filter + consumer + binding, stored in the WMI repository | admin | [T1546.003](https://attack.mitre.org/techniques/T1546/003/) |
| **Winlogon helpers** | `HKLM\...\Winlogon` `Userinit`, `Shell` values | admin | [T1547.004](https://attack.mitre.org/techniques/T1547/004/) |
| **IFEO debugger / silent exit** | `HKLM\...\Image File Execution Options\<exe>` `Debugger` | admin | [T1546.012](https://attack.mitre.org/techniques/T1546/012/) |
| **Accessibility features** | `sethc.exe`, `utilman.exe` replaced or given an IFEO debugger: a SYSTEM shell at the logon screen | admin | [T1546.008](https://attack.mitre.org/techniques/T1546/008/) |
| **COM hijack** | `HKCU\Software\Classes\CLSID\{…}\InprocServer32` shadows the HKLM entry for that user | user | [T1546.015](https://attack.mitre.org/techniques/T1546/015/) |
| **Logon script** | `HKCU\Environment\UserInitMprLogonScript` | user | [T1037.001](https://attack.mitre.org/techniques/T1037/001/) |
| **BITS job** | A transfer job with a "notify" command that re-runs | user | [T1197](https://attack.mitre.org/techniques/T1197/) |
| **Accounts** | A new local/domain user, or a backdoored existing one | admin | [T1098](https://attack.mitre.org/techniques/T1098/), [T1136.002](https://attack.mitre.org/techniques/T1136/002/) |
| **Web shell** | A script file in an IIS/Exchange/SharePoint web root | write to web root | [T1505.003](https://attack.mitre.org/techniques/T1505/003/) |

A WMI subscription has three parts, and each part is an object you can list:

```mermaid
flowchart LR
  F["__EventFilter<br/>WQL: 'every 60 s' or<br/>'when user logs on'"] --> B["__FilterToConsumerBinding"]
  C["Consumer<br/>CommandLineEventConsumer /<br/>ActiveScriptEventConsumer"] --> B
  B --> R["WmiPrvSE.exe runs the<br/>consumer as SYSTEM"]
```

Choosing between them is a trade-off between privilege needed, how often it fires, and how
unusual it looks. HKCU Run keys need nothing but are checked by everyone, while WMI and COM
hijacks are quieter but leave very specific traces.

## Linux / Windows

=== "Windows"

    ```powershell
    # Run keys (machine + current user)
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce' |
      ForEach-Object { Get-ItemProperty $_ -ErrorAction SilentlyContinue | Select-Object * -ExcludeProperty PS* }

    # Startup folders
    Get-ChildItem "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp"

    # Scheduled tasks that aren't Microsoft's, with what they run
    Get-ScheduledTask | Where-Object TaskPath -notlike '\Microsoft\*' |
      Select-Object TaskPath, TaskName, State, @{n='Action';e={$_.Actions.Execute + ' ' + $_.Actions.Arguments}}

    # Services whose binary isn't under Windows or Program Files
    Get-CimInstance Win32_Service | Where-Object { $_.PathName -notmatch 'C:\\Windows\\|C:\\Program Files' } |
      Select-Object Name, StartName, PathName

    # WMI persistence: all three parts
    Get-CimInstance -Namespace root/subscription -ClassName __EventFilter
    Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer
    Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding

    # IFEO debuggers and Winlogon values
    Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' |
      Where-Object { $_.GetValue('Debugger') } | ForEach-Object { "$($_.PSChildName) -> $($_.GetValue('Debugger'))" }
    Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' | Select-Object Userinit, Shell

    # Everything at once, with signatures and hashes, non-Microsoft only (Sysinternals)
    autorunsc64.exe -accepteula -a * -c -h -s -m -nobanner > autoruns-$(hostname).csv
    ```

    Diff two Autoruns CSVs (a clean snapshot and today) and you have a persistence hunt in one step.

=== "Linux"

    ```bash
    systemctl list-unit-files --state=enabled; ls /etc/cron.* /var/spool/cron/crontabs
    ```

    Same idea, different places: systemd units ≈ services, cron/timers ≈ scheduled tasks, shell
    rc files ≈ Run keys. See [Linux persistence](../10-linux/persistence.md).

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first.

- After access, attackers usually add **two** mechanisms at different privilege levels (for
  example an HKCU Run key and a SYSTEM scheduled task), so one cleanup doesn't remove both.
- **Blending in**: task and service names that imitate Microsoft's (`MicrosoftEdgeUpdateTaskCore2`),
  binaries in `C:\ProgramData\` or `%APPDATA%` with a vendor-like name, and living-off-the-land
  binaries from [LOLBAS](https://lolbas-project.github.io/) as the launcher (`rundll32`, `mshta`, `regsvr32`).
- **Domain-wide persistence** comes later and is covered in [AD attacks](ad-attacks.md): GPO
  changes ([T1484.001](https://attack.mitre.org/techniques/T1484/001/)), ACL backdoors on AD
  objects, golden tickets and ADCS certificates. Those survive a reimage of every workstation.

## Blue view
- **Artifacts:**
    - Registry: **Sysmon 12/13** for Run, Winlogon, IFEO, CLSID keys; **4657** with a SACL.
    - Files: **Sysmon 11** in Startup folders and `System32\Tasks`.
    - Tasks: **4698** created / **4702** updated (Security), **106** registered / **200** action
      started (`TaskScheduler/Operational`).
    - Services: **4697** / **7045**.
    - WMI: **Sysmon 19/20/21**, and **5861** in `WMI-Activity/Operational` (permanent consumer registered).
    - BITS: `Bits-Client/Operational` **3** / **59**. Accounts: **4720**, **4732** (added to local Administrators).
- **Detection:** SigmaHQ has many `registry_set` persistence rules (Run keys, IFEO, Winlogon) and
  `win_wmi_persistence`. A sketch:

    ```yaml
    title: Run key points to a user-writable or script host (lab sketch)
    logsource: { product: windows, category: registry_set }      # Sysmon 13
    detection:
      key:
        TargetObject|contains: '\Software\Microsoft\Windows\CurrentVersion\Run'
      bad_value:
        Details|contains: ['\AppData\', '\Temp\', '\ProgramData\', '\Users\Public\',
                           'powershell', 'mshta', 'rundll32', 'regsvr32', 'wscript', 'cscript']
      condition: key and bad_value
    falsepositives: [per-user installers such as Teams or OneDrive; allow-list by signed path]
    level: medium
    ```

- **Prevention / hardening:**
    - **Baseline**: run Autoruns (or Velociraptor's `Windows.Sys.StartupItems`) on a gold image, then diff on a schedule.
    - Application control (WDAC/AppLocker) stops most of these from *running* their payload, even
      when the autostart entry is written.
    - Limit local admin, which closes every HKLM/service/WMI/IFEO option at once.
    - Remove or restrict unused script hosts (`wscript`/`cscript`/`mshta`) where you can.
- **D3FEND:** Scheduled Job Analysis (D3-SJA), Service Binary Verification (D3-SBV), System
  Configuration Permissions (D3-SCP), Executable Allowlisting (D3-EAL).

## Lab it
1. **Lab:** home lab Windows VM with Sysmon (sysmon-modular config) shipping to your
   [SIEM stack](../lab/siem-stack.md). Snapshot it first.
2. **Baseline:** `autorunsc64 -a * -c -h -s -m > before.csv`.
3. **Attack side (benign stand-ins):** as admin, create five entries that all start `notepad.exe`:
   an HKCU Run value, a Startup-folder shortcut, a scheduled task at logon, a manual-start
   service, and a WMI subscription (filter: every 60 s, `CommandLineEventConsumer` running
   notepad). Reboot and log on.
4. **Detection side:** run Autoruns again and diff. Find each entry's event (13, 11, 4698/106,
   7045, 19–21/5861) in the SIEM. Then remove them all, confirm the deletions are logged, and
   revert the snapshot.

## Check yourself
1. Which mechanisms in the table need no admin rights at all?
2. Name the three WMI objects behind a permanent subscription and the Sysmon IDs for each.
3. Why does a COM hijack in HKCU work even though the original CLSID is in HKLM?
4. What makes `autorunsc -m -s` output a good first triage list, and what can it miss?
5. A 7045 shows a service named `WindowsUpdateSvc` running `C:\ProgramData\wu.exe`. List three things you check.

## Go deeper
- [Sysinternals Autoruns](https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns): the reference list of autostart locations.
- [MITRE ATT&CK - Persistence tactic](https://attack.mitre.org/tactics/TA0003/): every technique with detections.
- [ired.team](https://www.ired.team/) and [HackTricks](https://hacktricks.wiki/): Windows persistence write-ups.
- [Velociraptor](https://docs.velociraptor.app/): `Windows.Persistence.*` artifacts for hunting across many hosts.
- [SANS posters](https://www.sans.org/posters/): *Hunt Evil* covers persistence locations.
- Next: [privilege escalation](privilege-escalation.md) · [forensics artifacts](forensics-artifacts.md)
