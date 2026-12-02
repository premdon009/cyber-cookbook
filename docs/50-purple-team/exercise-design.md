# Purple-team exercise design

**Level:** L4 · **Platforms:** Linux / Windows · **ATT&CK:** the whole [matrix](https://attack.mitre.org/) is the plan · **Lab:** [GOAD](https://orange-cyberdefense.github.io/GOAD/) + Wazuh, [Splunk Attack Range](https://github.com/splunk/attack_range)

## What & why
A **purple team** is not a third team — it is red and blue working the same timeline. Red emulates a
chosen adversary behaviour, blue watches what their telemetry and detections actually show, and the
two sides tune together until the behaviour is reliably caught. The output is not a "pass/fail" pentest
report; it is a measured, repeatable improvement in **detection coverage**. This is an L4 skill because
it ties together everything below it: ATT&CK ([detection engineering](../40-blue-team/detection-engineering-sigma.md)),
[threat hunting](../40-blue-team/threat-hunting.md), emulation tooling and honest metrics.

## How it works
A good exercise is a loop with a scope agreed up front. You pick a small set of ATT&CK techniques
(driven by [threat intelligence](../40-blue-team/threat-intelligence.md) about who actually targets
your sector), emulate each one, observe, and record the result per technique before tuning.

```mermaid
flowchart LR
  P[Plan: pick ATT&CK techniques from CTI] --> E[Emulate one technique]
  E --> O[Observe: telemetry + detections]
  O --> S{Detected?}
  S -->|no| G[Gap: missing data or rule]
  S -->|yes, noisy| T[Tune: cut false positives]
  S -->|yes, clean| R[Record as covered]
  G --> F[Fix: add source / write rule]
  T --> F
  F --> E
  R --> N[Next technique]
```

The scoring that makes it measurable — record one row per technique, agreed by both sides:

| Outcome | Meaning | Action |
|---|---|---|
| **No telemetry** | The activity left no log you collect | Add a [data source](../40-blue-team/log-sources.md) |
| **Telemetry, no detection** | Logged, but nothing alerted | Write a [Sigma rule](../40-blue-team/detection-engineering-sigma.md) |
| **Detection, not actionable** | Alert fired but was ignorable / unclear | Tune content, enrich, re-triage |
| **Detected & actionable** | Analyst could act on the alert | Covered — move on |
| **Prevented** | A control blocked it outright | Note the control; still verify logging |

Run it in one of two cadences: a **tabletop** (discuss how an attack would unfold and whether you'd
see it — cheap, no lab needed) or a **live-fire** exercise (actually execute the techniques in a lab
or a scoped production window). Start with tabletops; graduate to live-fire in a lab like GOAD.

## Linux / Windows

=== "Linux"

    ```bash
    # The plan is a tracked list, one technique per row, kept in git next to the rules:
    #   technique_id, name, emulation, expected_source, detection_rule, outcome
    cat > exercise-2026-12.csv <<'EOF'
    T1059.004,Unix shell,atomic T1059.004 test 1,auditd execve,lnx_shell_susp,TODO
    T1053.003,Cron job,atomic T1053.003 test 1,auditd key cron_persist,lnx_cron_persist,TODO
    EOF

    # Pre-flight: prove each expected source is ON before you emulate anything.
    sudo auditctl -l                      # are the execve / cron watches loaded?
    systemctl is-active auditd wazuh-agent
    timedatectl | grep -i synchronized   # skewed clocks break the timeline
    ```

=== "Windows"

    ```powershell
    # Pre-flight on each Windows target: sources on, clocks synced.
    Get-WinEvent -ListLog Microsoft-Windows-Sysmon/Operational |
      Select-Object LogName, IsEnabled, RecordCount
    auditpol /get /subcategory:"Process Creation","Other Object Access Events"
    Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' `
      -ErrorAction SilentlyContinue                    # EnableScriptBlockLogging = 1 ?
    w32tm /query /status | Select-String 'Source|Last Successful'
    ```

## Red view
Red's job in a purple exercise is **honest, in-scope emulation**, not winning. Keep every action
inside the lab or the agreed production window, log your own actions with timestamps so blue can line
them up, and emulate the *behaviour* an adversary uses rather than reaching for a zero-day. This is
authorised testing only — see [ethics & legal](../ethics-and-legal.md).

- Emulate from a named adversary profile (CTI-driven) so the technique list is realistic
- Tools: [Atomic Red Team](atomic-red-team.md) for single techniques, [Caldera](caldera.md) for chains
- ATT&CK: whichever techniques the exercise scopes — the plan *is* a list of technique IDs

## Blue view
- **Artifacts:** for each technique, the exact log source and field that should carry evidence
  (Sysmon event ID, auditd key, cloud log) — see [log sources](../40-blue-team/log-sources.md)
- **Detection:** the rule that should fire; if none does, that is the finding, not a failure
- **Prevention / hardening:** note where a control *prevented* the technique — but still confirm it
  was logged, because prevention without visibility hides repeat attempts
- **D3FEND:** n/a — exercise design is a process, not a single countermeasure; each technique in the
  plan maps to its own D3FEND control, tracked per row

### Detection in practice
**The scorecard.** Fill one row per technique as you go; this table *is* the exercise's output.
Score logging and alerting separately, because "logged but no alert" and "not even logged" need
different fixes (a rule vs a data source):

| Technique | Emulation | Expected source | Rule | Logged? | Alerted? | Gap → action |
|---|---|---|---|---|---|---|
| T1053.005 | Atomic test 1 | Sysmon 1 + Sec 4698 | schtasks_create | ✅ | ✅ | none |
| T1059.001 | Atomic test 1 | Sysmon 1 + PS 4104 | ps_encoded_cmd | ✅ | ❌ | rule missed `-ec`; fix + add test |
| T1003.001 | Atomic test 1 | Sysmon 10 | lsass_access | ❌ | ❌ | Sysmon config drops EID 10; add source |
| T1021.002 | Caldera step 7 | Sec 5140/5145 | smb_admin_share | ✅ | ⚠️ noisy | tune on host baseline |

**The window query.** For each row, pull everything the target logged in the emulation window,
then everything that alerted. In Splunk:

```spl
index=* host="WIN10-LAB" earliest="12/02/2026:14:00:00" latest="12/02/2026:14:15:00"
| stats count by sourcetype, EventCode
```

In Wazuh (Discover, same window): `agent.name: "WIN10-LAB" and rule.level >= 7`. If the first
query shows the events and the second is empty, the gap is the rule; if the first is empty too,
it is the source.

When a spreadsheet stops scaling, move the same fields into [VECTR](https://github.com/SecurityRiskAdvisors/VECTR),
which tracks each test case's technique, outcome and evidence per campaign and reports the trend
across exercises.

## Lab it
1. **Lab:** [GOAD](https://orange-cyberdefense.github.io/GOAD/) with Wazuh and Sysmon, or
   [Splunk Attack Range](https://github.com/splunk/attack_range). Snapshot everything first.
2. **Plan:** pick **five** techniques from one adversary profile in your
   [CTI](../40-blue-team/threat-intelligence.md). Fill the plan table (emulation, expected source,
   rule) *before* running anything, and agree the time window and the stop condition.
3. **Pre-flight:** run the source checks from the tabs above on every target. Fix what's off now,
   not after the run.
4. **Emulate and score:** run each technique with [Atomic Red Team](atomic-red-team.md), write the
   exact time against the row, and fill *Logged?* and *Alerted?* from the window queries.
5. **Tune, re-run, report:** fix the top gaps, re-run only those rows, and record before/after in
   an [ATT&CK Navigator layer](attack-navigator-coverage.md). The summary line reads like this
   (illustrative values):

    ```text
    Exercise 2026-12 (5 techniques): logged 4/5, alerted 2/5 -> after tuning: logged 5/5, alerted 4/5
    Open: T1021.002 noisy (baseline pending); owner: detection eng; retest: 2027-01-15
    ```

## Check yourself
1. Why is "the attack succeeded" *not* the goal of a purple-team exercise?
2. A technique was prevented by a control but left no log. Why is that still a gap?
3. What drives the choice of which techniques to emulate, and why not just "all of them"?
4. Why score *Logged?* and *Alerted?* as separate columns instead of a single pass/fail?
5. What pre-flight checks do you run before emulating, and what goes wrong in the scorecard if you skip them?

## Go deeper
- [Atomic Red Team](https://www.atomicredteam.io/) — the technique library you'll emulate from
- [VECTR](https://github.com/SecurityRiskAdvisors/VECTR) — self-hosted tool built specifically to plan and score these exercises
- [ATT&CK Navigator](attack-navigator-coverage.md) — how to turn the scores into a coverage picture
