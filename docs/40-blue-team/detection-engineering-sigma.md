# Detection engineering with Sigma

**Level:** L3 · **Platforms:** Linux / Windows · **ATT&CK:** every rule maps to a [technique](https://attack.mitre.org/) · **Lab:** [SigmaHQ rules](https://sigmahq.io/), [sigma-cli](https://github.com/SigmaHQ/sigma-cli), [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)

## What & why
Detection engineering is the discipline of turning "we should catch X" into a tested, versioned,
documented rule — and of measuring what you catch. **Sigma** is the generic, YAML-based rule format
that makes detections portable: you write the logic once and compile it to Splunk SPL, Elastic
ES|QL/EQL, Microsoft KQL, or others. It is to detections what Snort/Suricata rules are to network
traffic. This is the L3 heart of the blue side: the SIEM gives you the data, Sigma gives you a
shareable, backend-independent way to express and manage the logic. It builds on the Sigma sketches
already scattered through the Linux and Windows notes.

## How it works
A Sigma rule names a **logsource** (product/service/category) and a **detection** (selections and a
condition over them), plus metadata: a stable `id`, `level`, `tags` (ATT&CK technique), and
`falsepositives`. A converter (`sigma` CLI, backed by `pySigma`) applies a **pipeline** that maps
Sigma's generic fields to a specific backend's field names, then emits the query.

```mermaid
flowchart LR
  R[Sigma rule YAML] --> C[sigma convert]
  P[pipeline: field mapping] --> C
  C --> S[Splunk SPL]
  C --> E[Elastic ES-QL / EQL]
  C --> K[Microsoft KQL]
```

A minimal rule — suspicious parent/child (Office spawning a shell):

```yaml
title: Office application spawns command shell
id: 7e1b2c9a-0f3d-4a7e-9c21-office-spawn-shell
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    ParentImage|endswith:
      - '\winword.exe'
      - '\excel.exe'
      - '\powerpnt.exe'
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
      - '\wscript.exe'
  condition: selection
falsepositives:
  - Legitimate document automation / add-ins
level: high
tags:
  - attack.execution
  - attack.t1059          # Command and Scripting Interpreter
```

**The lifecycle that makes it engineering, not guessing:**

| Stage | What you do |
|---|---|
| Hypothesis | Pick a technique/behaviour and the [data source](log-sources.md) that shows it |
| Write | Encode it in Sigma; prefer behaviour (parent/child, flags) over brittle IOCs |
| Test positive | Fire it against known-malicious data (EVTX-ATTACK-SAMPLES, your lab attack) |
| Test negative | Run it over a week of benign data; measure false positives |
| Tune | Add exclusions by **full path + signature/hash**, never by name alone |
| Ship | Version in git (detection-as-code), convert to your SIEM, document FPs |
| Review | Re-test when the environment changes; retire dead rules |

**Robust beats brittle.** A rule matching a specific hash dies at the next recompile; a rule
matching *the behaviour* (e.g. LSASS access with a suspicious access mask, or encoded-command
PowerShell) survives. Pyramid-of-Pain thinking: detect TTPs, not just atomic indicators (see
[threat intelligence](threat-intelligence.md)).

## Linux / Windows

=== "Linux"

    ```bash
    pipx install sigma-cli
    sigma plugin install splunk elasticsearch        # install backends
    # Convert one rule to a Splunk search
    sigma convert -t splunk -p sysmon office_spawn_shell.yml
    # Lint and bulk-convert a rule directory
    sigma check ./rules/
    sigma convert -t 'lucene' -p ecs_windows ./rules/ > out.txt

    # Test a Windows EVTX sample on Linux with the generic log hunters
    # (Chainsaw/Hayabusa run Sigma against EVTX directly)
    chainsaw hunt ./EVTX-ATTACK-SAMPLES -s ./sigma_rules --mapping mappings/sigma-event-logs-all.yml
    ```

=== "Windows"

    ```powershell
    # Run Sigma against local/collected EVTX with Hayabusa or Chainsaw (no SIEM needed)
    .\hayabusa.exe csv-timeline -d C:\evtx -o timeline.csv     # bundles a Sigma ruleset
    .\chainsaw.exe hunt C:\evtx -s .\sigma --mapping .\mappings\sigma-event-logs-all.yml

    # Or convert and paste into your SIEM
    sigma convert -t splunk -p sysmon .\office_spawn_shell.yml
    ```

    [Chainsaw](https://github.com/WithSecureOpenSource/chainsaw) and
    [Hayabusa](https://github.com/Yamato-Security/hayabusa) are the fastest way to test Windows rules
    without standing up a SIEM; they read [Sysmon](../20-windows/sysmon.md) and
    [event log](../20-windows/event-logs.md) data directly.

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first.

- Attackers assume defenders run **public rulesets**, and shape activity to miss them — renaming
  binaries, splitting commands, avoiding the exact flags a rule keys on. This is why behaviour-based
  logic and negative testing matter: a rule you never tested against evasion is a rule you only
  *think* works.
- Tampering with the telemetry a rule depends on (disabling script-block logging, stopping Sysmon:
  [T1562.001 → T1685](https://attack.mitre.org/techniques/T1685/), formerly T1562.001) blinds the
  rule at the source. Pair content detections with **source-health** detections.

## Blue view
- **Artifacts:** the rule repository (git history is your changelog), test fixtures (malicious and
  benign samples), and per-rule FP notes.
- **Detection:** the rules themselves. Track **ATT&CK coverage** with the
  [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) — colour techniques by
  whether you have a tested rule — so gaps are visible and prioritised.
- **Prevention / hardening:** detection-as-code — rules in git, peer review, CI that lints
  (`sigma check`) and runs each rule against its test data on every change (a P5 purple-team note
  extends this to regression testing). Give every rule a stable `id` and an owner.
- **D3FEND:** the output analytics implement D3FEND *Analyze* techniques such as
  [Process Analysis](https://d3fend.mitre.org/technique/d3f:ProcessAnalysis/).

## Lab it
1. Lab: [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) — pre-recorded
   malicious Windows events, plus a week of your own benign lab logs.
2. Attack/positive side: run the office-spawn-shell rule (above) against the matching sample with
   [Chainsaw](https://github.com/WithSecureOpenSource/chainsaw); confirm it fires.
3. Detection/negative side: run the same rule over your benign logs. Count false positives, then add
   a path+signature exclusion and re-test. Commit the rule and its FP note to a git repo.

## Check yourself
1. Why is a Sigma rule that matches a file hash weaker than one matching parent/child behaviour?
2. What is a `pipeline` in sigma-cli, and why can't one rule convert cleanly without it?
3. You wrote a rule but never ran it against benign data. What do you not yet know about it?

## Go deeper
- [SigmaHQ rules](https://sigmahq.io/) — thousands of community rules to read, convert and adapt.
- [MITRE Cyber Analytics Repository (CAR)](https://car.mitre.org/) — analytics with pseudocode and
  the data model each needs.
- [Elastic detection rules](https://github.com/elastic/detection-rules) — a mature detection-as-code
  repository showing CI, testing and metadata conventions.
