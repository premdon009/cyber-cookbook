# Atomic Red Team: test a detection

**Level:** L3 · **Platforms:** Linux / Windows · **ATT&CK:** [T1059](https://attack.mitre.org/techniques/T1059/) and any technique with an atomic · **Lab:** [Atomic Red Team](https://www.atomicredteam.io/)

## What & why
**Atomic Red Team** (by Red Canary) is a library of small, self-contained tests — "atomics" — each of
which executes **one** ATT&CK technique in the simplest possible way, so you can confirm whether your
telemetry and detections actually catch it. It is the fastest way to answer "would we see this?" for a
given technique. Each atomic is a documented command with inputs and a cleanup step, mapped to a
technique ID. This is where [purple-team exercises](exercise-design.md) usually begin: before chaining
behaviours with [Caldera](caldera.md), prove each link individually.

## How it works
Atomics live in YAML. The `Invoke-AtomicRedTeam` runner reads the test, runs its command on the host,
and you then check your SIEM for the expected artifact. The loop is deliberately tiny: one technique,
one observation, one verdict.

```mermaid
flowchart LR
  A[Pick technique Txxxx] --> B[Invoke atomic on test host]
  B --> C[Activity runs + leaves artifacts]
  C --> D[Check SIEM for expected log/alert]
  D --> E{Seen?}
  E -->|no| F[Gap: fix source or rule]
  E -->|yes| G[Covered]
  B --> H[Run cleanup]
```

Every atomic has three parts you should read before running it: the **command** (what executes), the
**input arguments** (paths, URLs — defaults are benign test values), and the **cleanup** (undoes the
change). Run only on a lab host you own; atomics make real system changes.

## Linux / Windows

=== "Linux"

    ```bash
    # The runner is PowerShell, and it runs on Linux too (PowerShell 7 / pwsh).
    pwsh -c 'Install-Module -Name invoke-atomicredteam,powershell-yaml -Scope CurrentUser'
    # Fetch the atomics folder as the runner's wiki describes (Install-AtomicsFolder).

    # Make sure you can SEE the test before running it: watch the cron locations.
    sudo auditctl -w /etc/crontab -p wa -k cron_persist
    sudo auditctl -w /var/spool/cron/ -p wa -k cron_persist

    # Read, check prerequisites, run, clean up (T1053.003 = Cron):
    pwsh -c 'Invoke-AtomicTest T1053.003 -ShowDetailsBrief'
    pwsh -c 'Invoke-AtomicTest T1053.003 -TestNumbers 1 -CheckPrereqs'
    pwsh -c 'Invoke-AtomicTest T1053.003 -TestNumbers 1'
    sudo ausearch -k cron_persist -i | tail -20        # did the write show up?
    pwsh -c 'Invoke-AtomicTest T1053.003 -TestNumbers 1 -Cleanup'
    ```

=== "Windows"

    ```powershell
    # Install the runner in a LAB VM only, then fetch the atomics folder
    # (Install-AtomicsFolder, per the runner's wiki):
    Install-Module -Name invoke-atomicredteam,powershell-yaml -Scope CurrentUser
    Import-Module invoke-atomicredteam

    # Always read first: the command, its input arguments and its cleanup.
    Invoke-AtomicTest T1053.005 -ShowDetailsBrief
    Invoke-AtomicTest T1053.005 -TestNumbers 1 -ShowDetails
    Invoke-AtomicTest T1053.005 -TestNumbers 1 -CheckPrereqs   # -GetPrereqs installs them

    # Run it, note the time, then clean up:
    Get-Date -Format o
    Invoke-AtomicTest T1053.005 -TestNumbers 1
    Invoke-AtomicTest T1053.005 -TestNumbers 1 -Cleanup

    # Optional: also enable the Security-log record of task creation (event 4698)
    auditpol /set /subcategory:"Other Object Access Events" /success:enable
    ```

## Red view
Atomics are pre-written emulations — the red contribution is choosing *which* techniques to test from
a [CTI](../40-blue-team/threat-intelligence.md)-driven profile and reporting results honestly. This is
authorised lab testing only ([ethics & legal](../ethics-and-legal.md)); atomics change real state, so
never run them outside a host you own and always run the cleanup.

- Map each atomic to the detection it is meant to exercise before you run it
- Tools: [Atomic Red Team](https://www.atomicredteam.io/) + the `Invoke-AtomicRedTeam` runner
- ATT&CK: whichever technique the atomic implements (the folder is named for it)

## Blue view
- **Artifacts:** the atomic's technique page lists what it should leave — e.g. [T1059](https://attack.mitre.org/techniques/T1059/)
  shows up as process-creation events ([Sysmon](../20-windows/sysmon.md) EID 1 / Windows 4688, or
  auditd execve on Linux)
- **Detection:** check the matching [Sigma rule](../40-blue-team/detection-engineering-sigma.md) fires;
  if not, the atomic just found your gap
- **Prevention / hardening:** where EDR/AV blocked the atomic, confirm the block was *also* logged
- **D3FEND:** n/a — a test harness, not a countermeasure; the technique it exercises carries the D3FEND mapping

### Detection in practice
Write the rule **before** you run the atomic, then let the atomic prove it. For
[T1053.005](https://attack.mitre.org/techniques/T1053/005/) Scheduled Task, a process-creation rule
catches `schtasks /create` (Sysmon EID 1 or Security 4688):

```yaml
title: Scheduled Task Created With schtasks.exe
id: 3f4555e2-8f20-41ed-ab63-f5af4d7d752a
status: experimental
description: Detects a scheduled task being created from the command line, as Atomic Red Team T1053.005 test 1 does.
references:
    - https://attack.mitre.org/techniques/T1053/005/
author: cyber-cookbook lab
date: 2026-12-02
tags:
    - attack.execution
    - attack.persistence
    - attack.t1053.005
logsource:
    category: process_creation
    product: windows
detection:
    selection_img:
        - Image|endswith: '\schtasks.exe'
        - OriginalFileName: 'schtasks.exe'
    selection_cli:
        CommandLine|contains|windash: ' -create '
    condition: all of selection_*
falsepositives:
    - Software installers and admin scripts that register tasks (baseline them by parent process)
level: low
```

This only sees `schtasks.exe`. A task registered through the COM API or `Register-ScheduledTask`
never spawns it, which is why the Security log's **4698** (task created) is the second source to
check, and why one atomic test can pass while a sibling test in the same technique reveals a gap.

On Linux, the auditd watches from the tab above give the cron equivalent
([T1053.003](https://attack.mitre.org/techniques/T1053/003/)); search with `ausearch -k cron_persist -i`.

## Lab it
1. **Lab:** a snapshotted Windows VM with [Sysmon](../20-windows/sysmon.md) shipping to Wazuh (or
   Elastic), or a Linux VM with auditd. Take a snapshot before you start.
2. **Read:** run `Invoke-AtomicTest T1053.005 -ShowDetails` and write down what test 1 creates, the
   expected log events, and what `-Cleanup` removes.
3. **Prepare the detection:** load the Sigma rule above (convert it with `sigma convert` for your
   SIEM), and enable 4698 with `auditpol`.
4. **Execute and clean up:** note the time, run test 1, then `-Cleanup`. Confirm the task is gone
   with `schtasks /query | findstr T1053`.
5. **Verdict:** search the SIEM for the window. You should see the process event and the alert
   (illustrative values); record "detected / logged only / missed" in your
   [coverage layer](attack-navigator-coverage.md):

    ```text
    rule: Scheduled Task Created With schtasks.exe   level: low   host: WIN10-LAB
    Sysmon EID 1  ParentImage: ...\powershell.exe  Image: C:\Windows\System32\schtasks.exe
    CommandLine: schtasks /create /tn "T1053_005_OnLogon" /sc onlogon /tr "cmd.exe /c calc.exe"
    Security 4698  TaskName: \T1053_005_OnLogon
    ```

## Check yourself
1. Why read an atomic's `-ShowDetails` and cleanup step before running it?
2. An atomic ran but your SIEM shows nothing. What are the two possible causes, and how do you tell them apart?
3. How does a single atomic differ from a Caldera operation?
4. The `schtasks` rule fired for test 1 but not for a test that uses `Register-ScheduledTask`. Why, and which log closes the gap?
5. Why write and load the rule before running the atomic, rather than running first and searching afterwards?

## Go deeper
- [Atomic Red Team docs](https://www.atomicredteam.io/) — the test library and runner
- [Caldera](caldera.md) — when you're ready to chain atomics into a full operation
- [Detection engineering with Sigma](../40-blue-team/detection-engineering-sigma.md) — writing the rule an atomic should trip
