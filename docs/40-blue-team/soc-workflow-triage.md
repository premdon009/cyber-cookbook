# SOC workflow & alert triage

**Level:** L2 · **Platforms:** Linux / Windows · **ATT&CK:** cross-cutting — triage decides which [technique](https://attack.mitre.org/) an alert maps to · **Lab:** [Blue Team Labs Online](https://blueteamlabs.online/), [LetsDefend](https://letsdefend.io/), [CyberDefenders](https://cyberdefenders.org/)

## What & why
A Security Operations Center (SOC) turns a flood of raw events into a small number of decisions:
*is this an incident, and what do we do about it?* The core skill is **triage** — looking at an
alert and quickly deciding whether it is a true positive worth escalating, a benign true positive
(the thing really happened but was authorised), or a false positive to tune away. Do this badly and
you either drown in noise (alert fatigue) or miss the one alert that mattered. This note is the
backbone of the blue side at L2: every later note (SIEM, detection engineering, hunting, IR) feeds
into or out of this loop.

## How it works
Most SOCs run a tiered model. Tier 1 triages and closes or escalates; Tier 2 investigates deeper;
Tier 3 / detection engineering and IR handle the hard cases and feed fixes back. The alert travels
through a pipeline:

```mermaid
flowchart LR
  S[Log sources] --> C[Collection / SIEM]
  C --> D[Detection rules]
  D --> Q[Alert queue]
  Q --> T1[Tier 1 triage]
  T1 -->|benign| X[Close + tune]
  T1 -->|suspicious| T2[Tier 2 investigate]
  T2 -->|confirmed| IR[Incident response]
  T2 -->|noise| X
  IR --> L[Lessons learned]
  L --> D
```

The loop only works if it closes: every false positive should become a tuning change, and every
real incident should become a new or improved detection. A SOC that never tunes is a SOC that
burns out.

**The triage questions**, in order, for any alert:

| Question | Why it matters |
|---|---|
| What fired, and what logic? | You cannot judge an alert without knowing what it actually looks for. |
| Who / what is the asset? | A domain controller firing differs hugely from a test VM. |
| Is it true? | Did the described activity really happen (check the raw events, not just the alert title)? |
| Is it authorised? | A pentest, an admin script or patching can look identical to an attack. Check change tickets. |
| What is the blast radius? | One host, or many? Any Tier 0 asset (DC, backup, PKI)? |
| What next? | Close with a reason, enrich and escalate, or declare an incident. |

**Severity** is usually impact × confidence. Keep a written rubric so two analysts rate the same
alert the same way, and record **why** you closed something — "benign, scheduled vuln scan from
10.0.0.5, ticket CHG123" is reusable; "false positive" is not.

## Linux / Windows

=== "Linux"

    ```bash
    # Quick host triage while a SIEM alert is open: who, what, from where
    last -20 -a                             # recent logins and source hosts
    journalctl -u ssh --since "-1h"         # auth events for a service
    ss -tnp state established               # live connections + owning process
    ps -ef --forest                         # process tree: parent of the suspicious child
    # Pull the exact log lines the alert is about (don't trust the title alone)
    grep -F "203.0.113.5" /var/log/auth.log /var/log/syslog
    ```

=== "Windows"

    ```powershell
    # Triage a process-creation / logon alert on the host
    Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625} -MaxEvents 20 |
      Select-Object TimeCreated, Id, @{n='User';e={$_.Properties[5].Value}}, @{n='Src';e={$_.Properties[18].Value}}
    # Process tree around a suspicious PID (Sysmon event 1 is richer; see the Sysmon note)
    Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, CommandLine |
      Where-Object CommandLine -match 'powershell|rundll32|mshta'
    ```

See [Windows event logs](../20-windows/event-logs.md) and [Sysmon](../20-windows/sysmon.md) for
what each ID means, and [Linux logging](../10-linux/logging-journald-auditd.md) for the journald /
auditd side.

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first.

Attackers study the SOC as much as the SOC studies them. What raises or lowers your visibility:

- **Timing.** Activity during a flood of benign noise, at shift change, or late on a Friday is more
  likely to sit in the queue. A tuned SOC watches queue age, not just the latest alert.
- **Blending in.** Using admin tools ([LOLBAS](https://lolbas-project.github.io/),
  [GTFOBins](https://gtfobins.org/)) and existing service accounts makes an action look authorised —
  which is exactly why the "is it authorised?" question needs a real answer, not a guess.
- **Alert-source tampering.** Stopping an agent or clearing a log is itself a high-signal event
  ([T1562.001 → T1685](https://attack.mitre.org/techniques/T1685/), formerly T1562.001;
  log clearing [T1070](https://attack.mitre.org/techniques/T1070/)). A good SOC alerts on *silence*
  (an agent that stopped reporting) as loudly as on activity.

## Blue view
- **Artifacts:** the alert queue itself, case notes, and the raw events behind each alert. Keep the
  trail from alert → raw log → decision; it is your audit record and your training data.
- **Detection:** this note is about the *process*, but the metrics are the detections of the SOC —
  mean time to detect (MTTD), mean time to respond (MTTR), queue age, false-positive rate per rule,
  and ATT&CK coverage (see [detection engineering](detection-engineering-sigma.md)).
- **Prevention / hardening:** a written triage playbook per alert type, an agreed severity rubric,
  and a feedback path so tuning actually happens. Enrich alerts automatically (asset owner, geo,
  [threat intel](threat-intelligence.md)) so Tier 1 spends time deciding, not gathering.
- **D3FEND:** the triage discipline maps loosely to the *Detect → Analyze* tactics of
  [D3FEND](https://d3fend.mitre.org/); specific countermeasures live in the technique notes.

### Detection in practice
Triage is a fixed set of pivots: from the alert to the **host**, then to the **user**, then to
**what else happened in that time window**. Save these as named searches so Tier 1 runs them in
seconds instead of rebuilding them each time.

=== "Wazuh / Elastic (KQL)"

    ```text
    # Pivot 1: everything the alerting host sent in the window (set the time picker to ±1 h)
    agent.name : "ws01"

    # Pivot 2: where else did this user log on? (Windows Security 4624)
    data.win.system.eventID : "4624" and data.win.eventdata.targetUserName : "jdoe"

    # Pivot 3: did anything else on this host alert at medium or above?
    agent.name : "ws01" and rule.level >= 7
    ```

=== "Splunk (SPL)"

    ```text
    index=wineventlog host=ws01 earliest=-1h@h latest=+1h@h
    | stats count by sourcetype, EventCode | sort - count

    index=wineventlog EventCode=4624 TargetUserName=jdoe earliest=-24h
    | stats count values(IpAddress) as src by host, LogonType

    # Silence is a signal: hosts that stopped sending events in the last hour
    | tstats latest(_time) as last_seen where index=* by host
    | where last_seen < relative_time(now(), "-60m")
    | eval last_seen=strftime(last_seen, "%F %T")
    ```

The last search answers question 3 below: a SOC should alert on a source that has gone quiet.

## Lab it
1. **Lab:** [LetsDefend](https://letsdefend.io/) or [Blue Team Labs Online](https://blueteamlabs.online/)
   free tier, which both give you a realistic alert queue. Then repeat the exercise in your own
   [SIEM stack](../lab/siem-stack.md), so you know where every field comes from.
2. **Attack side:** in your lab, run a benign but noisy burst on a Windows VM so you know exactly
   what *you* generated, for example `whoami /all`, `net group "Domain Admins" /domain`, then a
   new scheduled task.
3. **Triage:** open the alert it produced and run the three saved pivots above (host, user,
   window). Walk the six triage questions and write down your answer to each.
4. **Silence test:** stop the agent on one VM (`Stop-Service WazuhSvc`, or `systemctl stop
   wazuh-agent`) and confirm that the "stopped reporting" search lists it within the hour.
5. **Close it out:** write a closing note a teammate could act on. A good one reads like this:

    ```text
    ALERT  Discovery burst (net group / whoami) on ws01, 09:14 UTC
    VERDICT  Benign true positive. Lab exercise by jdoe, change ticket LAB-12.
    EVIDENCE  4688/Sysmon 1 x6 from explorer.exe > cmd.exe, no network egress, no new logons
    ACTION   none; tuned rule to exclude LAB-* hosts during exercise windows
    MTTD     4 min (event 09:14, decision 09:18)
    ```

## Check yourself
1. An alert says "suspicious PowerShell". What do you check before deciding true vs false positive?
2. Why is "benign true positive" a different outcome from "false positive", and why record which?
3. Your EDR agent on a server stopped sending events an hour ago and no alert fired. What is wrong
   with the SOC, and what detection would you add?
4. Which three pivots do you run on every alert, and why in that order?
5. What makes a closing note useful to the next analyst, and what would make you reopen a case?

## Go deeper
- [MITRE ATT&CK](https://attack.mitre.org/) — map every confirmed alert to a technique so coverage
  and gaps become visible.
- [MITRE Cyber Analytics Repository (CAR)](https://car.mitre.org/) — worked analytics with
  pseudocode, a good model for how an alert should be documented.
- [LetsDefend](https://letsdefend.io/) and [CyberDefenders](https://cyberdefenders.org/) — practise
  the full triage loop on realistic data.
