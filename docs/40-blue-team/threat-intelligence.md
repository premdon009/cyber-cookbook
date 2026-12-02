# Threat intelligence: CTI, IOCs vs TTPs

**Level:** L3 · **Platforms:** Linux / Windows · **ATT&CK:** TTP-centric intel maps directly to the [matrix](https://attack.mitre.org/) · **Lab:** [MISP](https://www.misp-project.org/), [OpenCTI](https://github.com/OpenCTI-Platform/opencti)

## What & why
Cyber threat intelligence (CTI) is the practice of turning information about adversaries into
decisions a defender can act on: which detections to prioritise, which indicators to block, which
TTPs to hunt. The pivotal concept is the difference between **IOCs** (indicators of compromise — a
hash, an IP, a domain: atomic, perishable, easy to change) and **TTPs** (tactics, techniques and
procedures — how an adversary operates: durable, expensive for them to change). A SOC that blocks
only IOCs plays whack-a-mole; one that detects TTPs forces the adversary to change *behaviour*. L3,
and the connective tissue between [detection engineering](detection-engineering-sigma.md),
[hunting](threat-hunting.md) and [IR](incident-response-lifecycle.md).

## How it works
CTI runs as a cycle, and its output feeds every other blue function.

```mermaid
flowchart LR
  D[Direction: what do we need to know?] --> C[Collection]
  C --> P[Processing + enrichment]
  P --> A[Analysis]
  A --> DI[Dissemination: detections, blocks, reports]
  DI --> F[Feedback] --> D
```

**The Pyramid of Pain** (David Bianco) ranks indicators by how much it hurts the adversary when you
deny them. Detecting higher up the pyramid is worth more:

| Level | Indicator | Pain to change |
|---|---|---|
| Trivial | Hash values | recompile |
| Easy | IP addresses | new host |
| Simple | Domain names | new domain |
| Annoying | Network/host artifacts | rework tooling |
| Challenging | Tools | find/build new ones |
| **Tough** | **TTPs** | **change how they operate** |

**Three altitudes of CTI:**

- **Tactical** — IOCs and signatures for immediate blocking/detection (short shelf life).
- **Operational** — campaigns and TTPs of specific actors; drives hunting and detection priorities.
- **Strategic** — trends and risk for leadership decisions.

**Structured sharing.** CTI is expressed in **STIX** (objects: indicators, actors, malware,
relationships) and shared over **TAXII** feeds. [MISP](https://www.misp-project.org/) stores and
correlates indicators and exports feeds straight into your SIEM; [OpenCTI](https://github.com/OpenCTI-Platform/opencti)
models the knowledge graph (who uses what, against whom) in STIX 2.1. Map everything to
[ATT&CK](https://attack.mitre.org/) so intel, detections and coverage speak one language.

**Attribution is seductive and usually irrelevant to the SOC.** Knowing a technique is used and how
to detect it matters more than naming the group; treat actor names as organising labels, and be
wary of false-flag and low-confidence claims.

## Linux / Windows

=== "Linux"

    ```bash
    # MISP: pull IOCs as a feed your SIEM can consume (REST API)
    curl -s -H "Authorization: $MISP_KEY" -H "Accept: application/json" \
      https://misp.lab/attributes/restSearch \
      -d '{"type":"ip-dst","to_ids":1,"last":"7d"}' | jq '.response.Attribute[].value'

    # Enrich an observable during triage (reputation lookup; never send sensitive data)
    #   hash -> VirusTotal, URL -> urlscan.io, domain -> passive DNS
    # Map an observed technique to ATT&CK for the report:
    #   e.g. scheduled task persistence -> T1053.005
    ```

=== "Windows"

    ```powershell
    # Consume a MISP/OpenCTI indicator feed into the SIEM, then match live telemetry against it.
    # Example idea (SPL): index=win | lookup misp_iocs value AS dest_ip OUTPUT threat
    #   | where isnotnull(threat)
    # Report the TTPs, not just the IOCs: tag each finding with its ATT&CK technique ID.
    ```

    Pair intel with [detection engineering](detection-engineering-sigma.md): an operational-level TTP
    becomes a durable Sigma rule, a tactical IOC becomes a (shorter-lived) block or lookup.

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first.

The Pyramid of Pain cuts both ways — it is also why attackers invest where they do:

- **IOC churn is cheap.** Rotating hashes, IPs and domains defeats IOC-only defences, which is
  exactly why defenders climb to TTPs.
- **Infrastructure reuse** (a TLS cert, a JARM/[JA4+](https://github.com/FoxIO-LLC/ja4) fingerprint,
  a hosting pattern) is more durable than any single IP — the "annoying" tier. Tracking it is how
  analysts cluster activity.
- **Emulation** — the [MITRE CTID Adversary Emulation Library](https://github.com/center-for-threat-informed-defense/adversary_emulation_library)
  turns a group's TTPs into a test plan, which is the purple-team bridge (P5): you detect what you
  can emulate.

## Blue view
- **Artifacts:** the intel platform ([MISP](https://www.misp-project.org/) /
  [OpenCTI](https://github.com/OpenCTI-Platform/opencti)) with STIX objects, enrichment history, and
  the feeds exported to the SIEM.
- **Detection:** tactical IOCs as SIEM lookups/blocks; operational TTPs as
  [Sigma rules](detection-engineering-sigma.md) and [hunt](threat-hunting.md) hypotheses. Track which
  ATT&CK techniques your intel says matter and whether you detect them
  ([ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)).
- **Prevention / hardening:** prioritise patching and controls by what intel shows is actually
  exploited (e.g. CISA KEV); block durable infrastructure; share back via MISP so the community
  gains.
- **D3FEND:** intel drives the selection of D3FEND countermeasures, mapping adversary techniques to
  the defences that counter them.

### Detection in practice
The same incident, written up two ways. First the **tactical IOC**, as a STIX 2.1 indicator you
would share through MISP/OpenCTI. Note `valid_until`: indicators rot, and a feed with no expiry
slowly fills your SIEM lookup with false positives.

```json
{
  "type": "indicator",
  "spec_version": "2.1",
  "id": "indicator--cf7971a3-9053-4fb1-ba6f-db4c806e5c4f",
  "created": "2026-12-02T10:00:00.000Z",
  "modified": "2026-12-02T10:00:00.000Z",
  "name": "Lab loader C2 domain",
  "indicator_types": ["malicious-activity"],
  "pattern": "[domain-name:value = 'update-check.example']",
  "pattern_type": "stix",
  "valid_from": "2026-12-02T10:00:00Z",
  "valid_until": "2026-12-16T10:00:00Z"
}
```

Then the **operational TTP** from the same report ("the loader runs PowerShell with an encoded
command", [T1059.001](https://attack.mitre.org/techniques/T1059/001/)), as a Sigma rule. The actor
changes the domain in an afternoon; changing *how* the loader starts costs them a rebuild.

```yaml
title: PowerShell Started With an Encoded Command
id: 0e7a3890-0201-4c4c-ada2-9d214e829dc6
status: experimental
description: TTP-level rule from a CTI report. Fires on the behaviour, so it survives new hashes and domains.
references:
    - https://attack.mitre.org/techniques/T1059/001/
author: cyber-cookbook lab
date: 2026-12-02
tags:
    - attack.execution
    - attack.t1059.001
logsource:
    category: process_creation
    product: windows
detection:
    selection_img:
        - Image|endswith:
              - '\powershell.exe'
              - '\pwsh.exe'
        - OriginalFileName:
              - 'PowerShell.EXE'
              - 'pwsh.dll'
    selection_cli:
        CommandLine|contains|windash:
            - ' -enc'
            - ' -ec '
    condition: all of selection_*
falsepositives:
    - Management agents (SCCM, some RMM tools) that wrap their scripts in -EncodedCommand
level: medium
```

In MISP, keep both in the **same event**: the indicator as an attribute (with an expiry/decay
model) and the technique as an ATT&CK galaxy tag. The tag is what lets you ask later "which
techniques does our intel say matter, and do we detect them?"

## Lab it
1. **Lab:** run [MISP](https://www.misp-project.org/) (or [OpenCTI](https://github.com/OpenCTI-Platform/opencti))
   in your home lab via its Docker setup, and enable one free public feed (e.g. abuse.ch
   [URLhaus](https://urlhaus.abuse.ch/)).
2. **Model an incident:** take one from an earlier lab (e.g. the [Sysmon](../20-windows/sysmon.md)
   or [dynamic analysis](malware-analysis-dynamic.md) lab). Create a MISP event with its observables
   as attributes *and* the ATT&CK techniques you saw as galaxy tags.
3. **Export the IOCs:** pull the event's indicators as STIX 2.1 or CSV and load them into your SIEM
   as a lookup table (Wazuh CDB list, Elastic enrich policy, or a Splunk lookup).
4. **Write the TTP rule:** take the Sigma rule above (or one for your own incident's technique), run
   `sigma check`, convert it for your SIEM, and replay the behaviour in the lab.
5. **Compare:** change the lab's "C2" domain and replay again. The IOC lookup goes quiet; the TTP
   rule still fires (illustrative values):

    ```text
    rule: PowerShell Started With an Encoded Command   level: medium
    host: WIN10-LAB   user: LAB\alice   parent: winword.exe
    CommandLine: powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBi...
    ```

## Check yourself
1. Explain the Pyramid of Pain and why detecting TTPs hurts an adversary more than blocking IOCs.
2. What are STIX and TAXII, and what role does MISP play?
3. Why is attribution usually less actionable for a SOC than the technique and its detection?
4. Why does a STIX indicator carry `valid_until`, and what happens to a SIEM lookup fed by IOCs that never expire?
5. Your TTP rule also fires on the SCCM agent. Why is "fall back to the IOC" the wrong fix, and what would you do instead?

## Go deeper
- [MITRE ATT&CK](https://attack.mitre.org/) — the shared language for TTP-centric intel.
- [MISP](https://www.misp-project.org/) and [OpenCTI](https://github.com/OpenCTI-Platform/opencti) —
  the two standard open CTI platforms; run one.
- [MITRE CTID Adversary Emulation Library](https://github.com/center-for-threat-informed-defense/adversary_emulation_library) —
  real groups' TTPs as ready-to-use emulation plans.
