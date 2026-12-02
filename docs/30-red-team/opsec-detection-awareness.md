# OPSEC & detection awareness

**Level:** L4 · **Platforms:** any · **ATT&CK:** [TA0005](https://attack.mitre.org/tactics/TA0005/) Stealth (formerly Defense Evasion) and [TA0112](https://attack.mitre.org/tactics/TA0112/) Defense Impairment, as the things defenders watch for · **Lab:** GOAD + a SIEM

## What & why
Every action on a system can leave a trace. **Operational security** for a red teamer means
understanding those traces well enough to work realistically and to explain to the client exactly
what their defenders would have seen. The most useful way to learn it is from the **defender's
chair**: if you know which logs capture what, you understand both why an adversary is careful and
where your detection gaps are. This note is framed that way on purpose — it is about
*detection awareness*, not about defeating security products. The honest red-team goal is to help
the blue team see more, and this cookbook does not teach evasion of real defences (see
[Ethics & legal](../ethics-and-legal.md)). L4 material; it ties the whole section to
[blue team](../40-blue-team/index.md) and [purple team](../50-purple-team/index.md).

## How it works

**Where traces come from.** Think of five layers; an action usually touches several:

| Layer | Examples of what it records |
|---|---|
| **Network** | NetFlow, Zeek, firewall/proxy logs, DNS logs, TLS fingerprints |
| **Endpoint** | EDR telemetry, Sysmon, process creation (4688), PowerShell 4104, file and registry writes |
| **Identity** | Logons (4624/4625), Kerberos (4768/4769), group changes, cloud sign-in logs |
| **Application** | Web server logs, database audit, SaaS audit trails |
| **Human** | A user who notices something odd and reports it |

```mermaid
flowchart LR
  A[An action] --> N[Network trace]
  A --> E[Endpoint trace]
  A --> I[Identity trace]
  A -.sometimes.-> AP[App trace]
  N & E & I & AP --> SIEM[(SIEM / correlation)]
  SIEM --> AL{Alert?}
  AL -- tuned & covered --> SOC[Analyst investigates]
  AL -- gap --> MISS[Missed: your detection backlog]
```

**The attacker's dilemma, stated plainly:** the quieter an action, the more limited it usually is;
the more powerful an action, the louder it tends to be. A defender who understands this builds
detection where power and noise meet — DCSync, new services, mass file access — rather than trying
to log literally everything.

**Attacker time vs defender time.** The useful metric is **dwell time**: how long between first
access and detection. Good detection engineering shrinks it. A red team report that includes a
timeline of *what should have alerted and when* is what drives that number down.

## Linux / Windows
Defender-side: understand the coverage you have before you reason about gaps.

=== "Linux"

    ```bash
    # What am I actually capturing on this host?
    auditctl -l                      # auditd rules in force (execve, identity files, etc.)
    systemctl status auditd rsyslog  # are the collectors running and shipping?
    journalctl -u sshd --since '-1h' # example: are logons recorded and forwarded?
    ```

=== "Windows"

    ```powershell
    # Confirm the telemetry that most detections depend on is on
    auditpol /get /category:*                      # which audit subcategories are enabled
    Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -EA SilentlyContinue | Select RecordCount
    Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -EA SilentlyContinue
    # If these are off, the matching attacks are effectively invisible — that's finding #1 in the report
    ```

## Red view
Only in a lab or an authorised engagement; read [Ethics & legal](../ethics-and-legal.md) first.

- **Know the trace before the action.** For each technique, a good operator can name the log it
  produces (this whole section's blue views are that map). That knowledge is legitimate and
  valuable; it's what makes a red team report actionable.
- **Live off the land** ([lateral movement](../20-windows/lateral-movement.md) shows why built-in
  admin tools blend in): the point for the defender is that "no malware" doesn't mean "no trace" —
  it moves the trace from the AV log to the process and identity logs.
- **The line this cookbook holds:** it does not teach how to disable or bypass specific security
  products, tamper with logging, or craft payloads to dodge detection. Real adversaries do those
  things; documenting them here would be building offensive capability, not teaching defence. The
  value of OPSEC knowledge here is *awareness* — predicting what's seen — reported so defenders can
  close the gap.
- **Clean up and de-conflict:** record every artifact you create (accounts, files, services) with
  timestamps and source IPs, so the blue team can separate you from a genuine intruder and verify
  removal. This is OPSEC *for the engagement*, and it's non-negotiable.

## Blue view
- **Artifacts:** the whole table above — but the meta-skill is knowing **what you don't collect**.
  The most common finding in real tests is not a clever bypass; it's that PowerShell logging,
  process-creation auditing or Sysmon simply weren't enabled, so the activity left no usable trace.
- **Detection:** turn every red-team step into a *detection coverage* question. For each ATT&CK
  technique the test used, record:

    | Technique | Logged? | Alerted? | Gap / action |
    |---|---|---|---|
    | e.g. T1003 (cred dump) | yes (Sysmon 10) | no | write Sigma rule, tune noise |
    | e.g. T1059.001 (PowerShell) | no | no | enable ScriptBlockLogging first |

    Track the result as an [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
    coverage layer, before and after — the [purple team](../50-purple-team/index.md) section does this in full.
- **Prevention / readiness:**
    - **Centralise and protect logs** so local tampering doesn't erase the record
      ([event logs](../20-windows/event-logs.md)): forward off-host in near-real-time.
    - **Enable the high-value telemetry** first: process creation + command line, PowerShell
      script-block, Sysmon, auditd execve, DNS and proxy logs, cloud audit trails.
    - **Baseline normal** so anomalies (new service, odd parent process, beaconing) stand out.
    - **Measure and shrink dwell time**; run regular purple-team exercises to validate coverage.
- **D3FEND:** the *Detect* tactic broadly — Process Spawn/Lineage Analysis, User Behavior Analysis,
  Network Traffic Analysis, plus Platform Monitoring to ensure the sensors themselves are healthy
  (see [D3FEND](https://d3fend.mitre.org/)).

## Lab it
1. **Lab:** [GOAD](https://orange-cyberdefense.github.io/GOAD/) with full logging and a
   [SIEM](../lab/siem-stack.md) collecting from every host.
2. **Run a known chain** you already practised in this section (say: name poisoning → relay →
   lateral movement → credential access). Keep a timestamped log of each action.
3. **Build the coverage table:** for every step, find the log that recorded it, note whether an
   alert fired, and mark the gaps. Then *turn off* one telemetry source and rerun — watch steps go dark.
4. **Shrink the gap:** enable the missing telemetry, write one detection for a step that was silent,
   and prove it fires on replay. Record the before/after in a Navigator layer.

## Check yourself
1. Name the five layers where an action can leave a trace, and give one log for each.
2. Why does "no malware used" not mean "no detection opportunity"?
3. What is dwell time, and how does a red-team report help reduce it?
4. Why is a missing log source usually a bigger finding than a clever evasion?
5. How does an ATT&CK Navigator coverage layer make the value of a test visible to management?

## Go deeper
- [MITRE ATT&CK - Stealth (TA0005, formerly Defense Evasion)](https://attack.mitre.org/tactics/TA0005/) and
  [Defense Impairment (TA0112)](https://attack.mitre.org/tactics/TA0112/): what defenders map detections against.
- [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/): build coverage layers.
- [The DFIR Report](https://thedfirreport.com/): see which traces actually revealed real intrusions.
- [SigmaHQ](https://sigmahq.io/): the detections you'll write to close the gaps.
- Next: [reporting](reporting.md) · [Blue team](../40-blue-team/index.md) · [Purple team](../50-purple-team/index.md)
