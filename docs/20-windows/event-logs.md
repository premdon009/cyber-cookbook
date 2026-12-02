# Windows event logs: the IDs that matter

**Level:** L1 · **Platforms:** Windows (Linux equivalents noted) · **ATT&CK:** [T1685.005](https://attack.mitre.org/techniques/T1685/005/) (formerly T1070.001), [T1685.001](https://attack.mitre.org/techniques/T1685/001/) (formerly T1562.002) · **Lab:** EVTX-ATTACK-SAMPLES + home lab Windows VM

## What & why
Windows event logs are the main record of who logged on, what ran, what changed and what was
created. Most Windows detections and most incident timelines start here. The catch is that the
**defaults are thin**: process command lines, Kerberos detail, share access and object changes are
often not recorded until you turn them on, and the Security log is small enough to roll over in
hours. This note covers how to configure auditing, which event IDs to know by heart, how to read
a logon event, and how to get logs off the box before an attacker clears them. L1 material. It
pairs with [Sysmon](sysmon.md) and [Linux logging](../10-linux/logging-journald-auditd.md).

## How it works
Logs are `.evtx` files in `C:\Windows\System32\winevt\Logs\`, written by the **EventLog** service.
There are the three classic logs (**Security**, **System**, **Application**) and hundreds of
"Applications and Services" channels. Only LSASS may write to the Security log, and what it writes
is governed by the **audit policy**. Use the **Advanced Audit Policy** (about 60 subcategories), and
set "Force audit policy subcategory settings to override audit policy category settings" so the
legacy nine categories don't silently override it.

**The IDs that matter** (each links to its page in the [Ultimate Windows Security encyclopedia](https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/)):

| Area | Event IDs | Log / audit subcategory |
|---|---|---|
| Logon / logoff | **4624** success, **4625** failure, 4634/4647 logoff, **4648** explicit credentials, **4672** admin logon | Security / Logon, Special Logon |
| Domain auth (on DCs) | **4768** TGT, **4769** service ticket, **4771** pre-auth failed, **4776** NTLM validation | Security / Kerberos, Credential Validation |
| Process | **4688** created (+ command line if enabled), 4689 exited | Security / Process Creation |
| Services & tasks | **4697** service installed, **7045** service installed, 7036 state, **4698**/4699/4702 task created/deleted/updated | Security, System, Security / Other Object Access |
| Accounts & groups | **4720** user created, 4722 enabled, **4724** password reset, 4738 changed, **4728/4732/4756** added to global/local/universal group, 4740 locked out | Security / User & Security Group Management |
| AD objects (DCs) | **5136** object modified, 4662 operation on object, 5137/5141 created/deleted | Security / Directory Service Changes, Access |
| Shares | 5140 share accessed, **5145** file in share checked | Security / File Share, Detailed File Share |
| Tampering | **1102** Security log cleared, **104** other log cleared, **4719** audit policy changed | Security, System |
| PowerShell | **4104** script block, 4103 module, 400 engine start | PowerShell/Operational, Windows PowerShell |
| RDP | 1149 (RemoteConnectionManager), 21/24/25 (LocalSessionManager), 4778/4779 reconnect/disconnect | TerminalServices channels, Security |

**Reading a 4624.** The fields that tell the story are `LogonType`, `TargetUserName`,
`IpAddress`/`WorkstationName`, `LogonProcessName`/`AuthenticationPackageName` (Kerberos vs NTLM),
`ElevatedToken` and `TargetLogonId` (which joins this logon to the 4688s it spawned).

| Logon type | Meaning | Typical source |
|---|---|---|
| 2 | Interactive | Console keyboard logon |
| 3 | Network | SMB share, WMI, PsExec-style, `net use` |
| 4 / 5 | Batch / Service | Scheduled task / service start |
| 7 | Unlock | Screen unlock |
| 8 | NetworkCleartext | IIS basic auth, some PowerShell (password sent in clear to the host) |
| 9 | NewCredentials | `runas /netonly`, and a classic sign of pass-the-hash tooling |
| 10 | RemoteInteractive | RDP |
| 11 | CachedInteractive | Laptop logon without a DC |

For 4625, read `Status`/`SubStatus`: `0xC000006A` wrong password, `0xC0000064` no such user,
`0xC0000234` locked out, `0xC0000072` disabled account. Many `0xC0000064` errors from one source
point to user enumeration, and many `0xC000006A` errors across many users point to password spraying.

```mermaid
flowchart LR
  H[Endpoints & servers<br/>audit policy + Sysmon] -->|WEF over WinRM<br/>or Wazuh / Winlogbeat agent| C[Collector]
  C --> S[SIEM<br/>Wazuh / Elastic / Splunk Free]
  H -. local .evtx rolls over<br/>or gets cleared .-> X[lost]
```

## Linux / Windows

=== "Windows"

    ```powershell
    # What is being audited? (run elevated)
    auditpol /get /category:*
    auditpol /set /subcategory:"Process Creation" /success:enable
    # Command lines in 4688: GPO "Include command line in process creation events", i.e.
    # HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit\ProcessCreationIncludeCmdLine_Enabled = 1

    # Log sizes (the Security log defaults to 20 MB)
    wevtutil gl Security
    wevtutil sl Security /ms:1073741824          # 1 GB

    # Query: last hour of failed logons, with the useful fields
    Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddHours(-1)} |
      ForEach-Object { $x=[xml]$_.ToXml(); [pscustomobject]@{
        Time=$_.TimeCreated; User=($x.Event.EventData.Data|?{$_.Name -eq 'TargetUserName'}).'#text'
        Src=($x.Event.EventData.Data|?{$_.Name -eq 'IpAddress'}).'#text'
        Sub=($x.Event.EventData.Data|?{$_.Name -eq 'SubStatus'}).'#text' } }

    # XPath, works with wevtutil and Event Viewer's custom views too
    wevtutil qe Security /q:"*[System[(EventID=4624)] and EventData[Data[@Name='LogonType']='10']]" /c:5 /rd:true /f:text

    # Which channels exist and have data
    Get-WinEvent -ListLog * | Where-Object RecordCount -gt 0 | Sort-Object RecordCount -Descending | Select-Object -First 20 LogName, RecordCount
    ```

    [EnableWindowsLogSettings](https://github.com/Yamato-Security/EnableWindowsLogSettings) has
    a ready-made script that sets sensible audit subcategories and log sizes in one go. Read it before running it.

=== "Linux"

    ```bash
    journalctl -u ssh --since "1 hour ago"        # ≈ Get-WinEvent with a filter
    ausearch -m USER_LOGIN --success no -i         # ≈ 4625
    ```

    auditd rules play the part of the audit policy. See [logging: journald, rsyslog, auditd](../10-linux/logging-journald-auditd.md).

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first.

- **Clearing logs** ([T1685.005](https://attack.mitre.org/techniques/T1685/005/), formerly
  T1070.001): `wevtutil cl`, `Clear-EventLog` or the Event Viewer button. This is loud, because
  clearing the log itself writes 1102/104, so attackers more often…
- **Turning logging down** ([T1685.001](https://attack.mitre.org/techniques/T1685/001/), formerly
  T1562.002): change the audit policy, shrink a log so it rolls over, disable a channel, or stop
  the EventLog service. This cookbook names these so you can detect them. It does not teach how.
- **Choosing quiet paths**: attackers know which actions are logged by default (4624 logon
  type 3) and which aren't (process command lines, share file access), so the default
  configuration is the one they hope to meet.

## Blue view
- **Artifacts:** 1102, 104, 4719; System 7036/7040 for the EventLog service stopping or changing
  start type; a **gap in `EventRecordID`** sequence; a sudden log size change (`wevtutil gl`).
- **Detection:** SigmaHQ has `win_security_event_log_cleared` / `win_system_eventlog_cleared`
  and audit-policy-change rules. A combined sketch:

    ```yaml
    title: Windows event log cleared or audit policy changed (lab sketch)
    logsource: { product: windows, service: security }
    detection:
      cleared:   { EventID: 1102 }
      policy:    { EventID: 4719 }
      condition: cleared or policy
    level: high
    ---
    title: Password spraying from one source (lab sketch, needs a SIEM aggregation)
    logsource: { product: windows, service: security }
    detection:
      selection: { EventID: 4625, SubStatus: '0xc000006a' }
      condition: selection | count(TargetUserName) by IpAddress > 10   # within 10 minutes
    level: medium
    ```

- **Prevention / hardening:**
    - Use the Microsoft or CIS baseline audit policy ([Security Compliance Toolkit](https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/windows-security-configuration-framework/security-compliance-toolkit-10)),
      plus the DC events in Microsoft's [Appendix L: events to monitor](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/appendix-l--events-to-monitor).
    - **Forward everything off the host** in near real time: [Windows Event Forwarding](https://learn.microsoft.com/en-us/windows/win32/wec/windows-event-collector)
      or an agent ([Wazuh](https://wazuh.com/), Winlogbeat). Once the events have left the host,
      clearing the local log doesn't remove them.
    - Raise the log sizes, turn on 4688 command lines, PowerShell 4104 and [Sysmon](sysmon.md).
    - Alert on 1102/104/4719 regardless of who did it. Legitimate clears are rare and should be ticketed.
- **D3FEND:** Operating System Monitoring (D3-OSM), Authentication Event Thresholding (D3-ANET).

## Lab it
1. **Lab:** [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (pre-recorded
   attacks, no VM needed) and your home lab Windows VM.
2. **Read recorded attacks:** run [Hayabusa](https://github.com/Yamato-Security/hayabusa)
   (`hayabusa csv-timeline -d <folder> -o timeline.csv`) or [Chainsaw](https://github.com/WithSecureOpenSource/chainsaw)
   over the samples. Pick three detections and find the raw events behind them in Event Viewer.
3. **Make your own:** on the VM, enable the audit subcategories above, then produce a bad password
   (4625), an RDP logon (4624 type 10), a `runas /netonly` (type 9), a new local user (4720) and a
   scheduled task (4698). Find each one with `Get-WinEvent`.
4. **Tamper and catch it:** clear the Security log and confirm 1102 arrived in your SIEM
   ([SIEM stack](../lab/siem-stack.md)) even though it's gone locally.

## Check yourself
1. Which logon type does RDP produce, and which does a `net use \\host\c$` produce?
2. You see 4624 logon type 9 with `LogonProcessName` = `seclogo`. What happened?
3. Why can the legacy audit policy silently override the advanced one, and how do you stop it?
4. What does `SubStatus 0xC0000064` tell you that `0xC000006A` doesn't?
5. Why is "forward the logs" a better defence against log clearing than "protect the log file"?

## Go deeper
- [Ultimate Windows Security - Event ID encyclopedia](https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/): every field of every Security event.
- [Microsoft: Appendix L, events to monitor](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/appendix-l--events-to-monitor) and the [advanced audit policy settings](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings).
- [JPCERT - Detecting lateral movement](https://jpcertcc.github.io/ToolAnalysisResultSheet/): which events each attacker tool leaves.
- [SANS posters](https://www.sans.org/posters/): *Hunt Evil* and the Windows forensic poster list the key IDs.
- [OTRF Security-Datasets](https://securitydatasets.com/): more recorded attacks, mapped to ATT&CK.
- Next: [Sysmon deep dive](sysmon.md) · [lateral movement](lateral-movement.md) · [forensics artifacts](forensics-artifacts.md)
