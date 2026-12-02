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
    # A minimal exercise plan is just a tracked list. One technique per row:
    #   technique_id, name, emulation_cmd, expected_source, detection_rule, outcome
    # Keep it in git next to your Sigma rules (detection-as-code).
    cat > exercise-2026-02.csv <<'EOF'
    T1059.004,Unix shell,bash reverse-shell in lab,auditd execve,lnx_shell_susp,TODO
    T1053.003,Cron job,crontab -e persistence,auditd + /var/spool/cron,lnx_cron_persist,TODO
    EOF
    ```

=== "Windows"

    ```powershell
    # On Windows the same plan maps techniques to Sysmon/4688 + the rule that should fire.
    # Confirm the data source is actually on BEFORE emulating, or you measure nothing:
    Get-WinEvent -ListLog Microsoft-Windows-Sysmon/Operational |
      Select-Object LogName, IsEnabled, RecordCount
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

## Lab it
1. Lab: [GOAD](https://orange-cyberdefense.github.io/GOAD/) with Wazuh + Sysmon, or [Splunk Attack Range](https://github.com/splunk/attack_range)
2. Pick **five** techniques from one adversary profile. Write the plan table first (expected source + rule per row)
3. Emulate each with [Atomic Red Team](atomic-red-team.md), score every row, then tune and re-run — track the before/after with an [ATT&CK Navigator layer](attack-navigator-coverage.md)

## Check yourself
1. Why is "the attack succeeded" *not* the goal of a purple-team exercise?
2. A technique was prevented by a control but left no log. Why is that still a gap?
3. What drives the choice of which techniques to emulate, and why not just "all of them"?

## Go deeper
- [Atomic Red Team](https://www.atomicredteam.io/) — the technique library you'll emulate from
- [VECTR](https://github.com/SecurityRiskAdvisors/VECTR) — self-hosted tool built specifically to plan and score these exercises
- [ATT&CK Navigator](attack-navigator-coverage.md) — how to turn the scores into a coverage picture
