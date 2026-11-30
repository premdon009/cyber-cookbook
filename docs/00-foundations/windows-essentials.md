# Windows essentials for security people

**Level:** L0 · **Platforms:** Windows (Linux equivalents shown) · **ATT&CK:** [T1059.001](https://attack.mitre.org/techniques/T1059/001/), [T1112](https://attack.mitre.org/techniques/T1112/), [T1543.003](https://attack.mitre.org/techniques/T1543/003/), [T1218](https://attack.mitre.org/techniques/T1218/) · **Lab:** [home lab](../lab/hypervisor-and-network.md) Windows VM

## What & why
Most corporate endpoints and almost every Active Directory domain run Windows, so most
intrusions touch it. You don't need to be a Windows admin to start in security, but you do need
to know the moving parts: core processes, the registry, services, scheduled tasks, accounts and
SIDs, event logs and the built-in defences. Attackers hide in exactly these places, and
defenders hunt in them. This L0 note is the map; the [Windows section](../20-windows/index.md)
(phase P2) goes deep on each part.

## How it works

**Core processes: know normal.** The tree below is what a healthy system looks like. Malware
often uses these names with the wrong parent, the wrong path or the wrong user.

```mermaid
flowchart TB
  sys["System (PID 4)"] --> smss[smss.exe]
  smss --> wininit[wininit.exe - session 0]
  smss --> winlogon[winlogon.exe - per user session]
  wininit --> services[services.exe]
  wininit --> lsass["lsass.exe (authentication, secrets)"]
  services --> svchost["svchost.exe -k ... (many)"]
  winlogon --> userinit[userinit.exe] --> explorer[explorer.exe]
  explorer --> apps[user programs]
```

Rules of thumb: `lsass.exe` has exactly one instance and lives in `C:\Windows\System32\`.
`svchost.exe` always has `services.exe` as parent and a `-k <group>` argument. `explorer.exe` runs
as the logged-on user, never as SYSTEM.

**The registry** is a hierarchical database of configuration:

| Hive | On disk | Holds |
|---|---|---|
| `HKLM\SYSTEM` | `C:\Windows\System32\config\SYSTEM` | Services, drivers, boot config |
| `HKLM\SOFTWARE` | `…\config\SOFTWARE` | Installed software, machine-wide Run keys |
| `HKLM\SAM` | `…\config\SAM` | Local account password hashes (locked while Windows runs) |
| `HKLM\SECURITY` | `…\config\SECURITY` | LSA secrets, cached domain credentials |
| `HKCU` | `C:\Users\<user>\NTUSER.DAT` | Per-user settings, per-user Run keys |

**Identities.** Every account and group has a **SID**, for example `S-1-5-21-<domain>-500`. RID 500
is the built-in Administrator and 512 is Domain Admins. Well-known SIDs: `S-1-5-18` = SYSTEM,
`S-1-5-19` = LocalService, `S-1-5-20` = NetworkService. **UAC** splits an admin's logon into a
filtered Medium-integrity token and a full High-integrity token that's used only after elevation.

**Services and tasks.** Services are long-running programs that `services.exe` starts (often as
SYSTEM), configured under `HKLM\SYSTEM\CurrentControlSet\Services`. Scheduled tasks live in
`C:\Windows\System32\Tasks` and the Task Scheduler. Both are top persistence spots.

**Logs and defences.** Event logs (`C:\Windows\System32\winevt\Logs\*.evtx`): **Security**
(logons, process creation if audited), **System** (service installs), **Microsoft-Windows-PowerShell/Operational**,
and **Sysmon** once you install it. The built-in defences are Microsoft Defender Antivirus, Windows
Firewall, SmartScreen, and on newer builds Credential Guard and LSA protection.

## Linux / Windows

=== "Windows"

    ```powershell
    # Who and where am I
    whoami /all                          # user SID, groups, privileges, integrity level
    hostname; [Environment]::OSVersion
    Get-ComputerInfo -Property OsName, OsVersion, OsBuildNumber, CsDomain
    Get-LocalUser; Get-LocalGroupMember -Group Administrators

    # Processes with parent and path (the "know normal" check)
    Get-CimInstance Win32_Process |
      Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine

    # Registry: read a Run key (autostart)
    Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'
    Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    reg query HKLM\SYSTEM\CurrentControlSet\Services\WinDefend

    # Services and scheduled tasks
    Get-CimInstance Win32_Service | Select-Object Name, State, StartMode, StartName, PathName
    Get-ScheduledTask | Where-Object State -ne 'Disabled' | Select-Object TaskPath, TaskName, State

    # Permissions on files
    Get-Acl C:\Windows\System32\drivers\etc\hosts | Format-List
    icacls "C:\Program Files"

    # Event logs
    Get-WinEvent -ListLog * | Where-Object RecordCount -gt 0 | Sort-Object RecordCount -Descending |
      Select-Object -First 15 LogName, RecordCount
    Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} -MaxEvents 5 | Format-List

    # Defences
    Get-MpComputerStatus | Select-Object AMServiceEnabled, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated
    Get-NetFirewallProfile | Select-Object Name, Enabled
    ```

=== "Linux"

    The same questions on Linux, for comparison (see [Linux shell essentials](linux-shell-essentials.md)):

    | Question | Windows | Linux |
    |---|---|---|
    | Who am I, what can I do | `whoami /all` | `id`, `sudo -l` |
    | Local accounts | `Get-LocalUser` | `/etc/passwd`, `getent passwd` |
    | Admins | `Administrators` group | `sudo` / `wheel` group, `/etc/sudoers` |
    | Config store | Registry | Text files in `/etc` |
    | Autostart | Run keys, services, tasks | systemd units, cron, shell rc files |
    | Services | `Get-Service`, `sc.exe` | `systemctl` |
    | Logs | `.evtx` + `Get-WinEvent` | `/var/log` + `journalctl` |
    | Process creation log | 4688 / Sysmon 1 | auditd `execve` |

## Red view
Only in your own lab or with written permission: see [Ethics & legal](../ethics-and-legal.md).

- **PowerShell and cmd ([T1059.001](https://attack.mitre.org/techniques/T1059/001/),
  [T1059.003](https://attack.mitre.org/techniques/T1059/003/))**: they're on every box, so
  attackers "live off the land" with them instead of bringing tools.
- **Living-off-the-land binaries ([T1218](https://attack.mitre.org/techniques/T1218/))**: signed
  Microsoft binaries (`rundll32`, `mshta`, `regsvr32`, `certutil`…) can be misused to run or download
  code. [LOLBAS](https://lolbas-project.github.io/) catalogues them, and defenders use it as a
  watch list.
- **Registry for persistence and config tampering ([T1112](https://attack.mitre.org/techniques/T1112/),
  [T1547.001](https://attack.mitre.org/techniques/T1547/001/))**: Run keys start a program at logon.
- **Services and tasks ([T1543.003](https://attack.mitre.org/techniques/T1543/003/),
  [T1053.005](https://attack.mitre.org/techniques/T1053/005/))**: a new service or task runs code as
  SYSTEM. Admins and attackers create them the same way, so it comes down to *who* created it and *what* it runs.
- **Credentials in LSASS and the SAM ([T1003.001](https://attack.mitre.org/techniques/T1003/001/),
  [T1003.002](https://attack.mitre.org/techniques/T1003/002/))**: the reason those hives and that
  process are protected. Covered in P2.

## Blue view
- **Artifacts:**

    | Event | Log | Meaning |
    |---|---|---|
    | 4624 / 4625 | Security | Logon success / failure (check the logon type) |
    | 4688 | Security | Process created (enable command-line capture by GPO) |
    | 4697 | Security | Service installed (needs auditing enabled) |
    | 7045 | System | Service installed (on by default) |
    | 4698 | Security | Scheduled task created |
    | 4720 / 4732 | Security | User created / added to a local group |
    | 1102 | Security | Security log cleared |
    | 4104 | PowerShell/Operational | Script block logged |
    | Sysmon 1 / 3 / 11 / 13 | Sysmon/Operational | Process, network, file create, registry value set |

    Look up any ID in the [Ultimate Windows Security encyclopedia](https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/).
- **Detection:** check core processes for the wrong parent or path, and watch for new services
  and tasks. A Sigma sketch for a new service whose binary lives in a user-writable path:

    ```yaml
    title: Service installed from a user-writable path
    logsource: { product: windows, service: system }
    detection:
      selection:
        EventID: 7045
        ImagePath|contains: ['\Users\', '\ProgramData\', '\Temp\', '\AppData\']
      condition: selection
    level: high
    ```

- **Prevention / hardening:** don't use admin accounts day to day; keep UAC on; turn on 4688
  command-line capture, PowerShell script block logging and Sysmon ([SIEM stack](../lab/siem-stack.md));
  enable LSA protection and Credential Guard where supported; use Defender attack-surface
  reduction rules; limit who can create services (local admin).
- **D3FEND:** Process Lineage Analysis (D3-PLA), Executable Allowlisting (D3-EAL).

## Lab it
1. Lab: your [home lab](../lab/hypervisor-and-network.md) Windows VM, with Sysmon installed from the
   [SIEM stack](../lab/siem-stack.md) page.
2. Attack side (benign stand-ins): create a Run key value that starts `notepad.exe`, a scheduled
   task that runs `cmd.exe /c echo hi`, and a local user `labuser`. These are the same actions
   persistence uses, with nothing harmful in them.
3. Detection side: find each one in the logs: Sysmon **13** (registry value set), **4698**
   (task), **4720** (user). Remove all three afterwards and confirm the removal is logged too.
   Then compare the live process tree with the "know normal" diagram above.

## Check yourself
1. What is the only legitimate parent of `lsass.exe`, and of `svchost.exe`?
2. Which hive holds local password hashes, and why can't you just copy the file while Windows runs?
3. What does RID 500 mean in a SID? What is `S-1-5-18`?
4. Event 7045 appears at 03:12 for a service running `C:\Users\Public\svc.exe`. What do you
   check next?
5. Why can't you count on 4688 events showing command lines by default?

## Go deeper
- [Microsoft Learn - Security documentation](https://learn.microsoft.com/en-us/security/)
- [Microsoft Learn - PowerShell](https://learn.microsoft.com/en-us/powershell/scripting/learn/ps101/00-introduction)
- [Sysinternals](https://learn.microsoft.com/en-us/sysinternals/): Process Explorer, Autoruns, Sysmon.
- [Ultimate Windows Security - Event ID encyclopedia](https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/)
- [LOLBAS](https://lolbas-project.github.io/): misusable built-in binaries.
- [SANS posters & cheat sheets](https://www.sans.org/posters/): *Hunt Evil* and *Windows Forensic Analysis*.
- Next: [PowerShell for security](powershell-for-security.md) · [Searching & locating](searching-and-locating.md)
