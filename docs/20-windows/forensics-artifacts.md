# Windows forensics artifacts: what ran, when, and from where

**Level:** L3 · **Platforms:** Windows (parsed on Linux too) · **ATT&CK (anti-forensics to spot):** [T1685.005](https://attack.mitre.org/techniques/T1685/005/) (formerly T1070.001), [T1070.004](https://attack.mitre.org/techniques/T1070/004/), [T1070.006](https://attack.mitre.org/techniques/T1070/006/), [T1490](https://attack.mitre.org/techniques/T1490/) · **Lab:** GOAD, EVTX-ATTACK-SAMPLES

## What & why
Event logs are rolled over, cleared or never enabled. When that happens, Windows still remembers
a lot by accident: it caches which programs ran so they start faster (Prefetch), keeps an
inventory of executables for compatibility (Amcache, Shimcache), counts network bytes per app
(SRUM), and remembers which folders and files a user opened (ShellBags, LNK, Jump Lists). Each
artifact answers a different question, with different reliability, so the skill is knowing
**which artifact proves what**. That's the core of incident response on Windows, and it builds on
[event logs](event-logs.md), [Sysmon](sysmon.md) and [persistence](persistence.md). L3 material.

## How it works

| Artifact | Where | What it tells you | Caveats |
|---|---|---|---|
| **Prefetch** | `C:\Windows\Prefetch\*.pf` | **Execution**: exe name, run count, up to 8 last run times, files and folders it loaded | Usually off on Windows Server; ~1024 files max |
| **Amcache** | `C:\Windows\appcompat\Programs\Amcache.hve` | Executables and drivers seen on the system, with path and **SHA1** | Presence, not proof of execution |
| **Shimcache** (AppCompatCache) | `SYSTEM` hive: `…\Session Manager\AppCompatCache` | Executables the system looked at, with file modified time, in order | Written at shutdown; on Windows 10+ it doesn't prove execution |
| **BAM/DAM** | `SYSTEM\…\Services\bam\State\UserSettings\<SID>` | Last execution time per exe, **per user** | Short-lived entries; Windows 10 1709+ |
| **UserAssist** | `NTUSER.DAT\…\Explorer\UserAssist` | GUI programs a user launched, count, last run (ROT13-encoded names) | GUI launches only |
| **SRUM** | `C:\Windows\System32\sru\SRUDB.dat` | Per-app **network bytes** sent/received and resource use, ~30–60 days | Hourly granularity; ESE database |
| **LNK files** | `%APPDATA%\Microsoft\Windows\Recent\` | Files opened, with target path, MAC times, **volume serial**, sometimes the remote host | Created by Explorer and apps |
| **Jump Lists** | `…\Recent\AutomaticDestinations\` | Per-app recently opened files (e.g. which hosts `mstsc` connected to) | App-specific IDs |
| **ShellBags** | `NTUSER.DAT`, `UsrClass.dat` | Folders a user browsed, including removable and network paths, even after deletion | Folder level, not file level |
| **$MFT** | NTFS metadata file | Every file's record: `$STANDARD_INFORMATION` and `$FILE_NAME` timestamps | `$SI` can be timestomped; `$FN` rarely is |
| **$UsnJrnl:$J** | `C:\$Extend\$UsnJrnl` | File create/rename/delete changes, with reasons | Rolls over; days to weeks on a busy disk |
| **Event logs** | `C:\Windows\System32\winevt\Logs\*.evtx` | Logons, services, tasks, PowerShell ([event logs](event-logs.md)) | Size limits; clearing leaves 1102/104 |
| **Memory** | RAM image | Processes, network connections, injected code, keys | Gone at reboot; capture first |

```mermaid
flowchart LR
  Q1{"Did evil.exe run?"} --> P[Prefetch] & B[BAM] & S["Sysmon 1 / 4688"]
  Q2{"Was it on disk?"} --> A[Amcache SHA1] & M["$MFT / USN"]
  Q3{"Did it talk out?"} --> R[SRUM bytes] & N["Sysmon 3, firewall"]
  Q4{"What did the user touch?"} --> L[LNK / Jump Lists] & SB[ShellBags]
  Q5{"How did it get here?"} --> E["4624/7045/4698<br/>lateral movement"]
```

**Order of volatility.** Collect memory first, then the live state (processes, connections), then
disk artifacts. Rebooting or "cleaning up" a host before collection destroys exactly the
evidence you need. Live artifacts are locked by the OS, so you collect them with a raw-NTFS
collector (Velociraptor) or from a Volume Shadow Copy, not with `copy`.

## Linux / Windows

=== "Windows"

    ```powershell
    # Eric Zimmerman's tools (free; run as admin on a COPY of the artifacts, not the live system)
    PECmd.exe   -d C:\Case\C\Windows\Prefetch                     --csv C:\Case\out   # Prefetch
    AmcacheParser.exe -f C:\Case\C\Windows\appcompat\Programs\Amcache.hve -i --csv C:\Case\out
    AppCompatCacheParser.exe -f C:\Case\C\Windows\System32\config\SYSTEM  --csv C:\Case\out
    SrumECmd.exe -d C:\Case\C                                     --csv C:\Case\out   # SRUM
    LECmd.exe   -d C:\Case\C\Users                                --csv C:\Case\out   # LNK
    JLECmd.exe  -d C:\Case\C\Users                                --csv C:\Case\out   # Jump Lists
    SBECmd.exe  -d C:\Case\C\Users                                --csv C:\Case\out   # ShellBags
    MFTECmd.exe -f 'C:\Case\C\$MFT'                               --csv C:\Case\out
    MFTECmd.exe -f 'C:\Case\C\$Extend\$J'                         --csv C:\Case\out   # USN journal
    EvtxECmd.exe -d C:\Case\C\Windows\System32\winevt\Logs        --csv C:\Case\out
    # Open the CSVs in Timeline Explorer; build one timeline across all of them

    # Quick live triage, before collection (read-only)
    Get-ChildItem C:\Windows\Prefetch | Sort-Object LastWriteTime -Descending | Select-Object -First 20 Name, LastWriteTime
    Get-WinEvent -FilterHashtable @{LogName='Security'; Id=1102} -ErrorAction SilentlyContinue
    vssadmin list shadows      # shadow copies hold older versions of everything above
    ```

=== "Linux"

    ```bash
    # Most Windows artifact parsing runs fine on a Linux analysis box
    hayabusa csv-timeline -d ./evtx -o hayabusa.csv                    # Sigma-based EVTX triage
    chainsaw hunt ./evtx -s ./sigma/ --mapping mappings/sigma-event-logs-all.yml
    log2timeline.py --storage-file case.plaso ./disk.E01               # Plaso super-timeline
    psort.py -o l2tcsv -w timeline.csv case.plaso
    vol -f mem.raw windows.pslist; vol -f mem.raw windows.netscan      # Volatility 3
    # EZ tools also run on Linux with the .NET runtime (e.g. dotnet MFTECmd.dll -f '$MFT' --csv out)
    ```

    For Linux hosts themselves, see [logging & auditd](../10-linux/logging-journald-auditd.md).

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first.

The anti-forensics ideas are named here so you know what to look for; they aren't instructions.

- **Clearing logs** ([T1685.005](https://attack.mitre.org/techniques/T1685/005/), formerly T1070.001) leaves
  event 1102 (Security) or 104 (System). The gap itself is evidence.
- **Deleting files and tools** ([T1070.004](https://attack.mitre.org/techniques/T1070/004/)) doesn't
  remove Prefetch, Amcache, Shimcache, the USN journal or `$MFT` records, which often outlive the file.
- **Timestomping** ([T1070.006](https://attack.mitre.org/techniques/T1070/006/)) usually changes
  `$STANDARD_INFORMATION` only. Compare it with `$FILE_NAME`, and look for zeroed sub-second values.
- **Deleting shadow copies** or the USN journal ([T1490](https://attack.mitre.org/techniques/T1490/)
  for recovery inhibition) is itself a loud, high-fidelity signal, and ransomware does it right before encryption.

## Blue view
- **Artifacts:** the table above. Remember what each one proves: *execution* (Prefetch, BAM,
  UserAssist, 4688/Sysmon 1), *existence* (Amcache, Shimcache, `$MFT`), *user access* (LNK,
  Jump Lists, ShellBags), *network use* (SRUM).
- **Detection:** the anti-forensics actions are rare in normal use and worth alerting on. A sketch:

    ```yaml
    title: Evidence or recovery destruction commands (lab sketch)
    logsource: { product: windows, category: process_creation }
    detection:
      usn:
        Image|endswith: '\fsutil.exe'
        CommandLine|contains|all: ['usn', 'deletejournal']
      logs:
        Image|endswith: '\wevtutil.exe'
        CommandLine|contains: [' cl ', ' clear-log ']
      shadows:
        - CommandLine|contains|all: ['vssadmin', 'delete', 'shadows']
        - CommandLine|contains|all: ['wmic', 'shadowcopy', 'delete']
      condition: usn or logs or shadows
    level: high
    ```

    SigmaHQ covers each of these with tuned rules. Pair them with event 1102/104 and with Sysmon 23/26 (file delete).
- **Prevention / readiness** (forensics is only as good as the preparation):
    - Forward logs off the host ([event logs](event-logs.md)), so clearing them locally doesn't erase the record.
    - Raise log sizes, enable PowerShell and process-creation logging, deploy [Sysmon](sysmon.md).
    - Deploy a collector (Velociraptor) **before** an incident, and practise collecting with it.
    - Keep Prefetch on where it's off (`EnablePrefetcher` on servers you care about), and protect shadow copies and backups.
    - Write down the IR order: isolate on the network, capture memory, collect, then remediate.
- **D3FEND:** File Analysis (D3-FA), Process Lineage Analysis (D3-PLA), Operating System Monitoring (D3-OSM).

## Lab it
1. **Logs only:** download [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES).
   Run Hayabusa and Chainsaw over the lateral movement and credential access folders, and compare
   what each tool flags.
2. **Your own incident:** in [GOAD](https://orange-cyberdefense.github.io/GOAD/), on one member
   server: run a PsExec-style command from [lateral movement](lateral-movement.md), drop and run a
   harmless renamed copy of `whoami.exe`, delete it, then clear the System log.
3. **Collect:** with [Velociraptor](https://docs.velociraptor.app/) (the `Windows.KapeFiles.Targets`
   artifact), collect the triage set and a memory image from that server.
4. **Prove it:** with EZ tools and Timeline Explorer, show that the renamed binary *ran* (Prefetch,
   BAM), when it *arrived* (`$MFT`, USN), that it was *deleted* (USN), and that the log was cleared (104).
   Write a one-page timeline.
5. **More practice:** the free Windows forensics challenges on [CyberDefenders](https://cyberdefenders.org/)
   and [Blue Team Labs Online](https://blueteamlabs.online/).

## Check yourself
1. Which artifacts prove *execution*, and which only prove a file *existed*?
2. Why doesn't a Shimcache entry on Windows 10 show that a program ran?
3. What does SRUM add that the event logs usually don't have?
4. How do you spot timestomping in `$MFT`?
5. Why capture memory before you pull the disk, and why never reboot first?

## Go deeper
- [13Cubed (YouTube)](https://www.youtube.com/@13Cubed): short, accurate videos on almost every artifact here.
- [Eric Zimmerman's tools](https://ericzimmerman.github.io/): the parsers and Timeline Explorer.
- [SANS posters](https://www.sans.org/posters/): *Windows Forensic Analysis* maps artifacts to questions.
- [Velociraptor](https://docs.velociraptor.app/) · [Plaso](https://plaso.readthedocs.io/) · [Volatility 3](https://volatility3.readthedocs.io/en/latest/) · [Hayabusa](https://github.com/Yamato-Security/hayabusa) · [Chainsaw](https://github.com/WithSecureOpenSource/chainsaw).
- [The DFIR Report](https://thedfirreport.com/): real intrusions written up with the artifacts that revealed them.
- Next: the blue team section ([blue team](../40-blue-team/index.md)) goes on to IR process and threat hunting.
