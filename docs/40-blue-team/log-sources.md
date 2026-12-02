# Log sources & what each one sees

**Level:** L2 · **Platforms:** Linux / Windows · **ATT&CK:** data sources underpin [Detection](https://attack.mitre.org/datasources/) across the matrix · **Lab:** home lab + [Wazuh](https://wazuh.com/), [OTRF Security-Datasets](https://securitydatasets.com/)

## What & why
Every detection is only as good as the telemetry under it. Before you write a single Sigma rule you
need to know **what each log source can and cannot see**, where it lives, and how to get it off the
host. A whole class of "we have no visibility" incidents is really "we were not collecting the one
log that would have shown it." This note is the map: it pairs each ATT&CK **data source** (process
creation, network traffic, authentication, …) with the real logs that provide it on Linux and
Windows, so later notes can assume you know where the evidence comes from.

## How it works
Think in layers. An attack touches several of them, and each layer has its own log with its own
blind spots. Good coverage means at least one reliable source per layer.

```mermaid
flowchart TB
  N[Network: firewall, NSM, DNS, proxy] 
  E[Endpoint: process, file, registry, EDR/Sysmon/auditd]
  I[Identity: auth, Kerberos, VPN, IdP]
  A[Application: web server, DB, cloud control plane]
  N --- E --- I --- A
```

| ATT&CK data source | Linux | Windows |
|---|---|---|
| Process creation | auditd `execve`, `/proc`, eBPF | Security 4688 (+ cmdline), **Sysmon 1** |
| Command line | auditd, shell history, eBPF | 4688 (if enabled), Sysmon 1, PowerShell 4104 |
| Network connection | NSM (Zeek/Suricata), conntrack, eBPF | **Sysmon 3**, firewall 5156 |
| Authentication | `/var/log/auth.log`, `journalctl -u sshd`, PAM | Security 4624/4625/4768/4769, DC logs |
| File / module | auditd watches, `fanotify` | Sysmon 11/7, 4663 (object auditing) |
| Registry | n/a | Sysmon 12/13/14, 4657 |
| DNS | NSM, resolver logs | **Sysmon 22**, DNS debug log, NSM |
| Scheduled task / service | cron, systemd journal | 4698/4702 (task), 7045 (service) |
| Cloud / SaaS control plane | — | CloudTrail / Entra sign-in & audit (see cloud phase) |

**Three properties decide if a source is useful:**

- **Fidelity** — does it record *what you need*? 4688 without command-line auditing tells you a
  process ran but not what it did; Sysmon 1 tells you the full command line, hashes and parent.
- **Integrity** — can the attacker trivially erase or forge it? Local logs are tamperable; ship them
  off-host fast (see below). Clearing them is itself detectable ([T1070](https://attack.mitre.org/techniques/T1070/)).
- **Retention** — a log you overwrite in 24 hours cannot answer "when did this start?" during an IR
  that begins weeks later.

**Centralise.** Forward everything to a [SIEM](siem-wazuh-elastic-splunk.md) so logs survive the
host, are searchable together, and can be correlated across layers. The time between an event and
its safe arrival off-host is the window an attacker has to delete it.

## Linux / Windows

=== "Linux"

    ```bash
    # What's being logged, and where
    journalctl --list-boots                       # journald scope
    sudo auditctl -l                               # active audit rules (empty = little visibility)
    ls -l /var/log/{auth.log,syslog,audit/audit.log} 2>/dev/null

    # Add high-value auditd coverage (execve = every process with its args)
    sudo auditctl -a always,exit -F arch=b64 -S execve -k exec
    sudo ausearch -k exec --start recent | aureport -i --summary

    # Ship off-host: journald -> remote, or a Wazuh/agent forwarder
    journalctl -o json -f | head                   # the structured stream a shipper reads
    ```

    Details and the auditd rule set are in [Linux logging: journald, rsyslog, auditd](../10-linux/logging-journald-auditd.md).

=== "Windows"

    ```powershell
    # Which channels exist and are enabled
    Get-WinEvent -ListLog * | Where-Object RecordCount -gt 0 |
      Sort-Object RecordCount -Descending | Select-Object -First 15 LogName, RecordCount

    # Turn on the high-value ones (GPO is the real way; this shows the levers)
    auditpol /set /subcategory:"Process Creation" /success:enable   # 4688
    # + enable "Include command line in process creation events" via GPO
    wevtutil sl Microsoft-Windows-PowerShell/Operational /e:true    # 4104 script-block logging

    # Forward with Windows Event Forwarding (WEF) or an agent; see the SIEM note
    ```

    What each channel and ID means is in [Windows event logs](../20-windows/event-logs.md); Sysmon's
    richer events are in the [Sysmon deep dive](../20-windows/sysmon.md).

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first.

Attackers map your logging to find the gaps:

- **Blind spots are targets.** No command-line auditing, no Sysmon, no NSM, DNS not logged — each is
  a place to operate unseen. Living-off-the-land tools exist partly because built-in binaries are
  less likely to be logged than dropped ones.
- **Defense impairment against the source** ([TA0112](https://attack.mitre.org/tactics/TA0112/)): disabling ETW providers or stopping agents
  ([T1685](https://attack.mitre.org/techniques/T1685/), formerly T1562.001) and clearing logs
  ([T1070](https://attack.mitre.org/techniques/T1070/)). The old "Impair Defenses" (T1562)
  subtechniques were promoted to top-level IDs — [T1562.001 is now T1685](https://attack.mitre.org/techniques/T1685/)
  and [T1562.002 is now T1685.001](https://attack.mitre.org/techniques/T1685/001/). Off-host copies
  defeat this: the local log is gone, but the forwarded copy already left.

## Blue view
- **Artifacts:** this note *is* the artifact catalogue — the logs every other detection reads.
- **Detection:** monitor the **health of your sources**. Alert when an agent stops reporting, when
  audit policy changes (4719), when a log is cleared (1102 / auditd `audit log` events), or when
  Sysmon config changes (event 4/16). Silence is a signal.
- **Prevention / hardening:** enable command-line / script-block logging, deploy Sysmon with a
  tuned config, add NSM at a choke point, forward off-host within seconds, and set retention to
  match how late an investigation can start (90+ days is a common floor).
- **D3FEND:** [System Call Analysis](https://d3fend.mitre.org/technique/d3f:SystemCallAnalysis/) and
  platform monitoring techniques depend entirely on having these sources enabled.

### Detection in practice
Write the source-health detections first, because every other rule depends on the sources being
alive. These two Sigma rules cover log clearing on Windows and audit tampering on Linux.

```yaml
title: Windows Security Event Log Cleared
id: 9770d45e-2846-4689-8b3d-26d8ec042fce
status: experimental
description: The Security log was cleared (event 1102). Attackers do this to remove evidence (T1685.005, formerly T1070.001).
references:
    - https://attack.mitre.org/techniques/T1685/005/
author: cyber-cookbook
date: 2026-12-02
tags:
    - attack.defense-impairment
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 1102
    condition: selection
falsepositives:
    - Documented maintenance by an administrator (rare; check the change ticket)
level: high
```

```yaml
title: Linux Audit Rules Removed or Auditing Disabled
id: bd9e72e3-659e-4ca6-b97d-bebc67a45e85
status: experimental
description: auditd rules were deleted (auditctl -D) or auditing was turned off (auditctl -e 0) (T1685.004).
references:
    - https://attack.mitre.org/techniques/T1685/004/
author: cyber-cookbook
date: 2026-12-02
tags:
    - attack.defense-impairment
logsource:
    product: linux
    service: auditd
detection:
    selection_remove:
        type: CONFIG_CHANGE
        op: remove_rule
    selection_disable:
        type: CONFIG_CHANGE
        audit_enabled: 0
    condition: 1 of selection_*
falsepositives:
    - augenrules --load or a config-management run reloading the rule set
level: high
```

Pair each rule with a **heartbeat** check in the SIEM (see the "stopped reporting" search in
[SOC triage](soc-workflow-triage.md)). The rules catch a noisy clear; the heartbeat catches a
source that just goes quiet.

## Lab it
1. **Lab:** your home lab with [Wazuh](https://wazuh.com/) collecting from one Linux and one
   Windows VM ([SIEM stack](../lab/siem-stack.md)). To explore without running anything, load a
   recorded dataset from [OTRF Security-Datasets](https://securitydatasets.com/).
2. **Attack side:** run one small action, such as a new scheduled task, an outbound `curl` to a
   lab web server, or a login from a second VM.
3. **Coverage map:** find that one action in **every** layer it should appear in (endpoint,
   identity, network). Note in a three-column table which layers missed it and why. That gap is
   your next collection task.
4. **Tamper test:** on the Windows VM, clear the Security log (`wevtutil cl Security`, lab only).
   On Linux, run `auditctl -D`. Check that both Sigma rules above fire once converted for your SIEM.
5. **Expected evidence:**

    ```text
    Windows: Security 1102  "The audit log was cleared."  SubjectUserName=labadmin
    Linux:   type=CONFIG_CHANGE msg=audit(...): auid=1000 ses=3 op=remove_rule key="exec" list=4 res=1
    ```

    Reload your rules afterwards (`augenrules --load`) and confirm that the reload is the one
    benign match you expected.

## Check yourself
1. A host ran `powershell -enc <base64>`. Which log source shows the decoded script, and which only
   shows that *a* PowerShell ran?
2. Why forward logs off-host, and what attack does that specifically defeat?
3. You have endpoint and identity logs but no DNS logging. Name one technique you would now miss.
4. Why should the source-health rules be the first detections you deploy?
5. The Security log on a server was cleared but the SIEM still holds the events. What made that
   possible, and which event tells you who cleared it?

## Go deeper
- [MITRE ATT&CK data sources](https://attack.mitre.org/datasources/) — the authoritative map of
  technique → telemetry needed.
- [OTRF Security-Datasets](https://securitydatasets.com/) — pre-recorded logs of real techniques to
  explore the sources without running anything.
- [Ultimate Windows Security event encyclopedia](https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/) —
  look up any Windows event ID.
