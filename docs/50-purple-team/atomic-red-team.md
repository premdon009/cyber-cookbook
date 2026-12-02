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
    # Atomics for Linux run via the bash/sh executor. Read the test first:
    #   https://github.com/redcanaryco/atomic-red-team/tree/master/atomics/T1059.004
    # Example class of test: write a scheduled task (cron) as a persistence atomic.
    # Before running anything, make sure auditd is capturing execve so you can SEE it:
    sudo auditctl -l | grep -i execve
    ```

=== "Windows"

    ```powershell
    # Install the runner in a LAB VM only:
    Install-Module -Name invoke-atomicredteam -Scope CurrentUser
    Import-Module invoke-atomicredteam

    # Show what a test will do (no execution) — always read this first:
    Invoke-AtomicTest T1059.001 -ShowDetailsBrief
    Invoke-AtomicTest T1059.001 -ShowDetails

    # Run it, then clean up:
    Invoke-AtomicTest T1059.001 -TestNumbers 1
    Invoke-AtomicTest T1059.001 -TestNumbers 1 -Cleanup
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

## Lab it
1. Lab: a Windows VM with [Sysmon](../20-windows/sysmon.md) + Wazuh, or a Linux VM with auditd
2. Run `Invoke-AtomicTest T1053 -ShowDetails`, then execute test 1 and find the scheduled-task event in your SIEM
3. If nothing fired, add the source or write the rule, re-run, and record the before/after in your [coverage layer](attack-navigator-coverage.md)

## Check yourself
1. Why read an atomic's `-ShowDetails` and cleanup step before running it?
2. An atomic ran but your SIEM shows nothing. What are the two possible causes, and how do you tell them apart?
3. How does a single atomic differ from a Caldera operation?

## Go deeper
- [Atomic Red Team docs](https://www.atomicredteam.io/) — the test library and runner
- [Caldera](caldera.md) — when you're ready to chain atomics into a full operation
- [Detection engineering with Sigma](../40-blue-team/detection-engineering-sigma.md) — writing the rule an atomic should trip
