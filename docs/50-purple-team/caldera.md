# Caldera: automated adversary emulation

**Level:** L4 · **Platforms:** Linux / Windows · **ATT&CK:** [T1059](https://attack.mitre.org/techniques/T1059/), chained · **Lab:** [MITRE Caldera](https://caldera.mitre.org/)

## What & why
Where an [atomic](atomic-red-team.md) tests one technique, **MITRE Caldera** runs a whole *operation*:
an agent on a target host receives a sequence of abilities (each mapped to an ATT&CK technique), runs
them in order, and reports back — emulating how an adversary chains discovery → credential access →
lateral movement. It is open-source, maintained by MITRE, and is the standard free tool for
**automated adversary emulation** in a [purple-team exercise](exercise-design.md). You use it to test
not just single detections but whether your blue side can follow an attack *across* hosts and stages.

## How it works
Caldera has a **server** (the C2-style controller and web UI) and lightweight **agents** (e.g. Sandcat)
you deploy to lab hosts. You build an **adversary profile** from **abilities**, pick a **planner** (the
logic that decides ability order), and launch an **operation**. Each ability's output is parsed into
**facts** that later abilities can consume (e.g. a discovered hostname feeds the next step).

```mermaid
flowchart LR
  S[Caldera server + planner] -->|tasks| A[Agent on lab host]
  A -->|ability output → facts| S
  S --> P[Adversary profile: ordered abilities]
  P --> A
  A --> T[Telemetry to your SIEM]
  T --> B[Blue: did the chain light up end to end?]
```

Because it behaves like a C2 framework (beaconing agent, tasked abilities), the guardrails from
[C2 concepts](../30-red-team/c2-concepts.md) apply: in this cookbook Caldera is used **only** in an
isolated lab, for emulation and detection measurement — never against systems you don't own.

## Linux / Windows

=== "Linux"

    ```bash
    # Server: a lab VM on an isolated network (check the install docs for your version):
    #   https://github.com/mitre/caldera
    git clone https://github.com/mitre/caldera.git --recursive && cd caldera
    python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
    python3 server.py --insecure --build      # lab only: --insecure uses the default config

    # The UI's "Deploy an agent" page gives the one-liner that starts Sandcat on a target.
    # Blue side on the Linux target, while an operation runs:
    ps -ef --forest | grep -B1 -A5 splunkd    # the agent and the commands its abilities spawn
    sudo ausearch -m EXECVE -ts recent -i | tail -40

    # On the Zeek sensor: the agent's HTTP check-ins
    zeek-cut ts id.orig_h id.resp_h id.resp_p method uri < http.log | awk '$5 == "POST"' | head
    ```

=== "Windows"

    ```powershell
    # The default Windows deploy drops the agent in C:\Users\Public. Find what it ran:
    # Sysmon EID 1 events whose parent lives there are the abilities.
    Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1;
        StartTime=(Get-Date).AddHours(-1)} |
      Where-Object { $_.Message -match 'ParentImage: C:\\Users\\Public\\' } |
      ForEach-Object { ($_.Message -split "`r?`n" | Select-String '^CommandLine:').Line }

    # Sysmon EID 3 from the same image = the beacon. Look at the spacing of the times.
    Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=3} -MaxEvents 500 |
      Where-Object { $_.Message -match 'Image: C:\\Users\\Public\\' } |
      Select-Object -First 10 TimeCreated
    ```

## Red view
Red configures the adversary profile and planner, then runs the operation in the lab. Keep it
defender-first: the point is to generate a realistic, *logged* attack chain for blue to measure, not
to build an evasive implant. No custom obfuscation or product-evasion profiles — that crosses the
[guardrail](../30-red-team/c2-concepts.md) and the [ethics line](../ethics-and-legal.md).

- Build the profile from a named adversary's known techniques ([CTI](../40-blue-team/threat-intelligence.md)-driven)
- Tools: [Caldera](https://caldera.mitre.org/); compare with [stratus-red-team](https://github.com/DataDog/stratus-red-team) for the cloud
- ATT&CK: the operation is a chain of technique IDs — discovery, credential access, lateral movement

## Blue view
- **Artifacts:** the beacon is periodic outbound traffic ([Zeek](../40-blue-team/nsm-zeek-suricata.md)
  `conn.log` with regular intervals); abilities are process-creation events ([Sysmon](../20-windows/sysmon.md) EID 1)
- **Detection:** hunt the beacon interval and the ability commands; each ability maps to a technique
  you should have a [Sigma rule](../40-blue-team/detection-engineering-sigma.md) for
- **Prevention / hardening:** egress filtering and application allowlisting break the agent; note which
  abilities were blocked vs merely logged
- **D3FEND:** [Network Traffic Filtering](https://d3fend.mitre.org/technique/d3f:NetworkTrafficFiltering/)
  (contain the beacon) and [Executable Allowlisting](https://d3fend.mitre.org/technique/d3f:ExecutableAllowlisting/) (stop the agent)

### Detection in practice
Two layers, from specific to durable. The **lab-specific** one: the default Sandcat deploy runs
from a world-writable folder and spawns shells for every ability. A rule on "shell whose parent
lives in `C:\Users\Public`" catches it, and much real commodity malware too:

```yaml
title: Shell Spawned by a Binary in C:\Users\Public
id: 5b87e9f3-6060-4f10-bd00-6bf1d1fd61da
status: experimental
description: A process in the world-writable Public profile launching cmd or PowerShell, as a Caldera Sandcat agent does when it runs an ability.
references:
    - https://attack.mitre.org/techniques/T1059/
author: cyber-cookbook lab
date: 2026-12-02
tags:
    - attack.execution
    - attack.t1059.001
    - attack.t1059.003
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|startswith: 'C:\Users\Public\'
    selection_child:
        Image|endswith:
            - '\cmd.exe'
            - '\powershell.exe'
            - '\pwsh.exe'
    condition: all of selection_*
falsepositives:
    - Rare; some badly packaged installers unpack to Public. Baseline before alerting.
level: high
```

The **durable** one is behavioural: a burst of discovery commands (`whoami`, `net user`,
`ipconfig`, `tasklist`) from one parent within minutes, and outbound check-ins at a near-constant
interval. Use the beaconing hunt from [threat hunting](../40-blue-team/threat-hunting.md) for the
second; it survives a renamed binary and a moved folder.

**Use the operation report as the answer key.** After the run, download the operation report
(JSON) from the UI. Each step lists the ability, its ATT&CK technique, the command, the PID and
when it finished. For every step, mark whether your SIEM has the event (*logged*), an alert
(*detected*), or nothing (*missed*). That table becomes your [exercise](exercise-design.md) result.

## Lab it
1. **Lab:** a Caldera server VM plus one Windows and one Linux target, all on an isolated network,
   with [Sysmon](../20-windows/sysmon.md) and [Zeek](../40-blue-team/nsm-zeek-suricata.md) shipping
   to your SIEM. Snapshot the targets first.
2. **Deploy:** start one Sandcat agent per target from the UI's deploy page, and check that both
   appear as alive agents.
3. **Operate:** run a short discovery adversary profile with the atomic planner. Note the start and
   end times; don't look at the report yet.
4. **Reconstruct blind:** from telemetry alone, list each command that ran, in order, with its
   parent and time. Then compare your list with the operation report.
5. **Detect and re-run:** load the Sigma rule above plus a beacon-interval hunt, re-run the
   operation, and confirm both fire (illustrative values):

    ```text
    rule: Shell Spawned by a Binary in C:\Users\Public   level: high   host: WIN10-LAB
    ParentImage: C:\Users\Public\splunkd.exe
    Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
    CommandLine: powershell.exe -ExecutionPolicy Bypass -C "whoami /all"
    hunt: 10.10.20.15 -> 10.10.20.5:8888  check-ins 118  mean 60.2s  stdev 0.9s
    ```

## Check yourself
1. What is a "fact" in Caldera and why does it make an operation feel like a real intrusion?
2. Why is the beacon's *regular interval* often easier to catch than any single ability?
3. Where is the line between using Caldera for emulation and building something this cookbook won't cover?
4. Why does a rule on "shell spawned from C:\Users\Public" catch the lab agent, and how would a real intruder break it? What still catches them?
5. How do you use Caldera's operation report to turn a run into a detected / logged / missed table?

## Go deeper
- [Caldera documentation](https://caldera.mitre.org/) — plugins, planners and abilities
- [C2 concepts](../30-red-team/c2-concepts.md) — the architecture and detection of beaconing frameworks
- [Atomic Red Team](atomic-red-team.md) — test the individual links before chaining them here
