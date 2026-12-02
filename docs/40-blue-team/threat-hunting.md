# Threat hunting with hypotheses

**Level:** L3 · **Platforms:** Linux / Windows · **ATT&CK:** hunts are framed around [techniques](https://attack.mitre.org/) and [TTPs](https://attack.mitre.org/) · **Lab:** [OTRF Security-Datasets](https://securitydatasets.com/), [Splunk BOTS v3](https://github.com/splunk/botsv3), [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)

## What & why
Threat hunting is the **proactive** search for adversary activity that your alerts did not catch. It
assumes breach: rather than waiting for a rule to fire, you form a hypothesis about how an attacker
would behave, then go look for the evidence in your data. The purpose is twofold — find the
intrusion, and turn every hunt into a new detection so you never have to hunt that way again. It is
an L3 skill that sits on top of [log sources](log-sources.md), the [SIEM](siem-wazuh-elastic-splunk.md)
and [detection engineering](detection-engineering-sigma.md): hunting finds the gaps, detection
engineering closes them.

## How it works
A hunt is a short, scoped investigation driven by a written hypothesis. The loop:

```mermaid
flowchart LR
  H[Hypothesis: 'attacker does X, leaving Y'] --> D[Pick data + scope]
  D --> Q[Query / pivot]
  Q --> F{Found?}
  F -->|evidence| IR[Hand to incident response]
  F -->|benign| B[Baseline learned]
  F -->|nothing| N[Absence is data]
  B --> R[New detection + doc]
  N --> R
  IR --> R
```

**Where hypotheses come from:**

| Source | Example hypothesis |
|---|---|
| ATT&CK technique | "An adversary uses WMI for lateral movement; look for `wmiprvse.exe` spawning shells." |
| Threat intel / TTP | "This group uses scheduled tasks for persistence; look for 4698 with suspicious actions." |
| Crown jewels | "If the DC were compromised, I'd see DCSync-like replication from a non-DC account." |
| Anomaly | "Which hosts made the fewest, rarest outbound connections?" (long-tail / stack-counting) |

**Core techniques of the hunt:**

- **Stack counting (long tail).** Aggregate something and look at the *rarest* values — the one
  parent process, the one signed-but-odd DLL, the single host beaconing on a round interval. Rare is
  not the same as malicious, but it is where you look first.
- **Grouping / clustering.** Group by user, host, or process and find the one that behaves unlike
  its peers.
- **Pivoting.** From one indicator (an IP, a hash, a ProcessGuid) expand outward — every process
  that touched it, every host that talked to it.
- **Baselining.** Much of hunting is learning what *normal* looks like, so the abnormal stands out
  next time. Document the baseline; it is reusable.

**Every hunt is documented** — hypothesis, data scope, queries, findings (including "found nothing,
here's what normal looks like"), and the detection it produced. A hunt with no write-up cannot be
repeated or improved, and *absence of evidence within a defined scope* is itself a useful result.

## Linux / Windows

=== "Linux"

    ```bash
    # Stack-count outbound destinations: the long tail is interesting
    zeek-cut id.resp_h < conn.log | sort | uniq -c | sort -n | head
    # Beaconing: regular intervals to one destination (rounded gaps)
    zeek-cut ts id.resp_h < conn.log | awk '{print $2}' | sort | uniq -c | sort -n
    # Rare parent/child on endpoints (auditd execve)
    ausearch -k exec --start today --raw | aureport -i --executable --summary | tail
    # Unusual persistence: recently changed cron / systemd units
    find /etc/cron* /etc/systemd/system -newermt "-7 days" -type f -ls
    ```

=== "Windows"

    ```powershell
    # Stack-count parents of powershell/cmd; the rarest are the hunt
    Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1} |
      ForEach-Object { ([xml]$_.ToXml()).Event.EventData.Data } | Where-Object {$_.Name -eq 'ParentImage'} |
      Group-Object '#text' | Sort-Object Count | Select-Object -First 15 Count, Name

    # Hypothesis: WMI lateral movement -> wmiprvse.exe spawning a shell
    # Sysmon 1 where ParentImage ends \wmiprvse.exe and Image in cmd/powershell
    # Hypothesis: DCSync from a non-DC -> Security 4662 with the replication GUIDs
    ```

    Run Sigma-based hunts over collected EVTX with
    [Chainsaw](https://github.com/WithSecureOpenSource/chainsaw) or
    [Hayabusa](https://github.com/Yamato-Security/hayabusa) when you don't have a live SIEM.

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first.

Hunting specifically targets behaviours that evade signatures, so the red perspective is: what does
the attacker do that *cannot* be made invisible?

- **Beaconing** has a rhythm; jitter hides it from the eye but stacking inter-arrival times still
  reveals regularity. C2 detection ([RITA](https://github.com/activecm/rita)-style analysis) is in
  the [C2 concepts](../30-red-team/c2-concepts.md) note.
- **Living-off-the-land** avoids dropped files but still produces unusual *parentage* and *argument*
  patterns ([LOLBAS](https://lolbas-project.github.io/)). The hunt is for the relationship, not the
  binary name.
- Clearing evidence ([T1070](https://attack.mitre.org/techniques/T1070/)) and disabling telemetry
  ([T1562.001 → T1685](https://attack.mitre.org/techniques/T1685/), formerly T1562.001) leave their
  own gaps — a hunt for *missing* data often finds the intruder.

## Blue view
- **Artifacts:** the hunt log (hypothesis → queries → findings → detection), saved baselines, and
  any new Sigma rules produced.
- **Detection:** the output of a good hunt is new [detection content](detection-engineering-sigma.md).
  Measure hunting by detections created and dwell-time reduced, not hours spent.
- **Prevention / hardening:** a hunt that finds a recurring benign anomaly often also finds a
  hardening opportunity (an over-permissive service account, an unneeded LOLBin). Feed those back.
- **D3FEND:** hunting exercises the *Analyze* countermeasures — e.g.
  [Network Traffic Analysis](https://d3fend.mitre.org/technique/d3f:NetworkTrafficAnalysis/) and
  process analysis — against hypotheses rather than fixed rules.

### Detection in practice
Three hunts written out in full, then the Sigma rule that turns the first finding into an alert.

=== "Rare parent/child (SPL)"

    ```text
    index=sysmon EventCode=1 earliest=-30d
    | stats count dc(host) as hosts values(host) as where by ParentImage, Image
    | where count < 5
    | sort count
    ```

    Stack counting finds pairs that happened only a handful of times across the whole estate.
    Most are benign one-offs; the ones you can't explain are the hunt.

=== "Beaconing (SPL over Zeek conn.log)"

    ```text
    index=zeek sourcetype=zeek_conn earliest=-24h
    | sort 0 _time
    | streamstats current=f last(_time) as prev by id.orig_h, id.resp_h
    | eval gap=_time-prev
    | stats count avg(gap) as avg_gap stdev(gap) as sd_gap by id.orig_h, id.resp_h
    | where count > 50 AND sd_gap < 0.1*avg_gap
    | sort - count
    ```

    Humans are irregular and implants are regular. A low standard deviation of the gap between
    connections, over many connections, is a beacon candidate. NTP, update checkers and monitoring
    agents will show up too, so allow-list them once and the list gets short.

=== "rundll32 with no arguments (SPL)"

    ```text
    index=sysmon EventCode=1 Image="*\\rundll32.exe" earliest=-30d
    | where NOT like(CommandLine, "%,%")
    | stats count values(host) as hosts by ParentImage, CommandLine
    ```

    Normal `rundll32` names a DLL and an export (`rundll32.exe shell32.dll,Control_RunDLL`). With
    no arguments at all it is often a process that was started only so code could be injected
    into it.

The hunt became a rule:

```yaml
title: Rundll32 Started Without Arguments
id: 49bab448-9a7d-424b-9af3-93ff0cea910b
status: experimental
description: rundll32.exe with no DLL/export on the command line, often a sacrificial process for injection (T1218.011).
references:
    - https://attack.mitre.org/techniques/T1218/011/
author: cyber-cookbook
date: 2026-12-02
tags:
    - attack.t1218.011
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\rundll32.exe'
        CommandLine|endswith:
            - '\rundll32.exe'
            - '\rundll32.exe"'
            - 'rundll32'
    condition: selection
falsepositives:
    - Rare; some installers. Verify the parent process.
level: high
```

## Lab it
1. **Lab:** load [OTRF Security-Datasets](https://securitydatasets.com/) or the
   [BOTS v3](https://github.com/splunk/botsv3) dataset into your SIEM.
2. **Hypothesis:** write one sentence, for example: "an adversary used `rundll32` to proxy
   execution; I will find `rundll32.exe` with no DLL argument or an unusual export." Name the data
   source you need (Sysmon 1 or 4688 with command line).
3. **Hunt:** run the matching query above and record the baseline: how many hits, on which hosts,
   from which parents.
4. **Beacon pass:** run the beaconing query over a day of Zeek data. Allow-list the explainable
   periodic traffic (NTP, updates, your SIEM agent), and look hard at what is left.
5. **Convert:** write the Sigma rule, `sigma check` it, and fire it against your finding. Keep the
   hunt log entry:

    ```text
    HUNT-007  2026-12-02  H: rundll32 w/o args as injection host (T1218.011)
    data: Sysmon 1, 30d, 41 hosts   result: 1 hit, ws07, parent=winword.exe -> escalated IR-19
    output: rule "Rundll32 Started Without Arguments" (status: test), baseline saved
    ```

## Check yourself
1. What is the difference between threat hunting and alert triage?
2. Why is "we hunted and found nothing" still a useful, documentable result?
3. Give a stack-counting hunt you could run with only process-creation data.
4. Why does the beaconing query use the standard deviation of the gaps, not just the count?
5. You found nothing on a hunt. What do you write down, and what do you keep for next time?

## Go deeper
- [MITRE ATT&CK](https://attack.mitre.org/) — pick a technique, read its procedure examples, and
  turn one into a hypothesis.
- [OTRF Security-Datasets](https://securitydatasets.com/) and the OTRF hunting material — recorded
  techniques to practise against.
- [JPCERT lateral-movement tool analysis](https://jpcertcc.github.io/ToolAnalysisResultSheet/) — the
  exact artifacts common tools leave, a hypothesis goldmine.
