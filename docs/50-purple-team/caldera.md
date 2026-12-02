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
    # Server runs from the repo in a lab VM (read the official install docs first):
    #   https://github.com/mitre/caldera
    # A Linux agent is a single beaconing binary you start on the target lab host.
    # Blue side: confirm the beacon shows up as periodic outbound connections in Zeek:
    #   see ../40-blue-team/nsm-zeek-suricata.md
    ```

=== "Windows"

    ```powershell
    # The Sandcat agent beacons back to the Caldera server. On the lab target you watch
    # for the process-creation + network telemetry it generates:
    Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1,3} -MaxEvents 20 |
      Select-Object TimeCreated, Id, Message
    # Id 1 = process create (abilities), Id 3 = network connect (beacon).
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

## Lab it
1. Lab: a Caldera server VM + one Windows and one Linux agent, all on an isolated network, [Sysmon](../20-windows/sysmon.md) + [Zeek](../40-blue-team/nsm-zeek-suricata.md) watching
2. Run a short discovery operation; from blue's side, reconstruct the chain from telemetry alone
3. Write or tune a detection for the beacon interval and one ability, then re-run and confirm it fires

## Check yourself
1. What is a "fact" in Caldera and why does it make an operation feel like a real intrusion?
2. Why is the beacon's *regular interval* often easier to catch than any single ability?
3. Where is the line between using Caldera for emulation and building something this cookbook won't cover?

## Go deeper
- [Caldera documentation](https://caldera.mitre.org/) — plugins, planners and abilities
- [C2 concepts](../30-red-team/c2-concepts.md) — the architecture and detection of beaconing frameworks
- [Atomic Red Team](atomic-red-team.md) — test the individual links before chaining them here
