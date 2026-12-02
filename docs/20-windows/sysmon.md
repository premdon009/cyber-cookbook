# Sysmon deep dive

**Level:** L2 · **Platforms:** Windows (Sysmon for Linux noted) · **ATT&CK:** detects many; tampering is [T1685](https://attack.mitre.org/techniques/T1685/) (formerly T1562.001) · **Lab:** home lab Windows VM + Wazuh/Elastic, OTRF Security-Datasets

## What & why
[Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) (System Monitor) is a
free Sysinternals driver and service that writes much richer telemetry than the built-in
[event logs](event-logs.md): process creation with hashes and the parent's command line, network
connections per process, image loads, process access (who opened LSASS), registry changes, WMI
persistence, DNS queries and file creation. Most public detection content (SigmaHQ, Elastic,
Splunk) assumes it is there. The skill is less about installing it and more about the
**configuration**: too broad and you drown in volume, too narrow and the attack isn't recorded.
L2 material. Read it after [event logs](event-logs.md).

## How it works
A kernel driver (`SysmonDrv`, a minifilter) plus a service (`Sysmon64`) watch the system and write
to `Microsoft-Windows-Sysmon/Operational`. An XML config decides, per event type, what to
**include** or **exclude**. Each process gets a **ProcessGuid** that, unlike a PID, is never reused,
so you can chain events reliably.

| ID | Event | What it's good for |
|---|---|---|
| **1** | Process create | Command line, parent, hashes, user, IntegrityLevel, LogonGuid: the backbone |
| 2 | File creation time changed | Timestomping |
| **3** | Network connection | Which process talked to which IP/port |
| 4 / 16 | Sysmon state / config changed | Tampering with Sysmon itself |
| 5 | Process terminated | Lifetimes |
| 6 / 7 | Driver / image (DLL) loaded | Vulnerable drivers ([LOLDrivers](https://www.loldrivers.io/)), DLL hijacking |
| 8 | CreateRemoteThread | Classic process injection |
| 9 | RawAccessRead | Reading the disk under the filesystem (for example to copy locked hives) |
| **10** | Process access | Who opened `lsass.exe`, and with which access mask |
| **11** | File create | Payloads dropped in Temp, Startup, ProgramData |
| **12/13/14** | Registry create-delete / value set / rename | Run keys, services, IFEO |
| 15 | FileCreateStreamHash | Alternate data streams, Mark-of-the-Web |
| 17/18 | Named pipe created / connected | Many C2 frameworks and lateral movement tools use pipes |
| **19/20/21** | WMI filter / consumer / binding | WMI persistence |
| **22** | DNS query | The process behind every lookup |
| 23/26 | File delete (archived / detected) | Wipers, cleanup |
| 24 | Clipboard change | Off by default (privacy) |
| 25 | Process tampering | Process hollowing / herpaderping |
| 27/28/29 | File block executable / shredding, executable detected | Sysmon 14+ blocking features |

```mermaid
flowchart LR
  E1["1: winword.exe → cmd.exe<br/>ProcessGuid A → B"] --> E2["1: cmd.exe → powershell.exe<br/>B → C"]
  E2 --> E3["22: C queried evil.example"]
  E2 --> E4["3: C → 203.0.113.5:443"]
  E2 --> E5["11: C wrote C:\Users\Public\x.dll"]
  E5 --> E6["13: C set HKCU\...\Run\updater"]
```

That chain, joined on ProcessGuid, *is* the alert. Each event alone looks harmless.

**Config philosophies.** Two widely used open configs:

- [SwiftOnSecurity sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config): a single,
  heavily commented file. It is mostly *exclude known-good*, a good first config to read and learn from.
- [sysmon-modular](https://github.com/olafhartong/sysmon-modular) (Olaf Hartong): one module per
  technique, mapped to ATT&CK, merged into prebuilt variants (default, verbose, a few specialised
  ones). Easier to maintain and tune at scale.

Rules of tuning: measure volume per event ID before and after a change. Exclude by **full path
plus signature or hash**, never by image name alone (an attacker can name a binary anything).
Keep 10 (process access) narrow, to `lsass.exe` and a few other targets. Keep 3 and 7 selective,
because they are the noisiest.

## Linux / Windows

=== "Windows"

    ```powershell
    # Install / update / inspect (elevated). Download from Sysinternals first.
    .\Sysmon64.exe -accepteula -i .\sysmonconfig.xml     # install with a config
    .\Sysmon64.exe -c .\sysmonconfig.xml                 # replace the config in place
    .\Sysmon64.exe -c                                    # print the active config
    Get-Service Sysmon64; fltmc filters | findstr /i sysmon

    # Query: last 20 process creations with parent and command line
    Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1} -MaxEvents 20 |
      ForEach-Object { $d=@{}; ([xml]$_.ToXml()).Event.EventData.Data | % { $d[$_.Name]=$_.'#text' }
        [pscustomobject]@{Time=$_.TimeCreated; Parent=$d.ParentImage; Image=$d.Image; Cmd=$d.CommandLine} }

    # Who opened LSASS? (event 10)
    Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=10} |
      Where-Object { $_.Message -match 'TargetImage: .*lsass.exe' } | Select-Object -First 10 TimeCreated, Message
    ```

    A minimal config fragment, to show the shape:

    ```xml
    <Sysmon schemaversion="4.90">
      <HashAlgorithms>SHA256,IMPHASH</HashAlgorithms>
      <EventFiltering>
        <RuleGroup name="lsass access" groupRelation="or">
          <ProcessAccess onmatch="include">
            <TargetImage condition="is">C:\Windows\System32\lsass.exe</TargetImage>
          </ProcessAccess>
        </RuleGroup>
      </EventFiltering>
    </Sysmon>
    ```

    Set `schemaversion` to the value your Sysmon binary prints with `-s`, or start from one of the
    configs above. Microsoft has announced Sysmon as a built-in optional Windows feature. Check the
    [Sysmon page](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) for the current state on your build.

=== "Linux"

    Sysmon for Linux uses the same XML idea on top of eBPF and writes to syslog. auditd plus the
    [Neo23x0 rules](https://github.com/Neo23x0/auditd) covers similar ground. See
    [logging: journald, rsyslog, auditd](../10-linux/logging-journald-auditd.md).

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first.

- Attackers **check whether Sysmon is present** (service names, the driver in `fltmc`, the
  config in the registry) and **read its config** to find the exclusions. Any exclusion by image
  name is a hiding place.
- **Tampering** ([T1685](https://attack.mitre.org/techniques/T1685/), formerly T1562.001):
  unloading the driver, stopping the service, or replacing the config with an empty one. All of
  these need admin and all leave traces (below). This cookbook names them so you can detect them.
  It does not teach how.
- Sysmon only records what the config asks for. Techniques that aren't covered (for example a
  disabled event type) leave nothing behind. That is a config gap, not a Sysmon bypass.

## Blue view
- **Artifacts:** Sysmon **4** (service state changed), **16** (config changed), **255** (error);
  System **7036** (Sysmon64 stopped); `fltmc unload` in a process-creation event; changes under
  `HKLM\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters`; a host that suddenly stops sending Sysmon events.
- **Detection:** SigmaHQ's `sysmon` category rules plus the tampering ones. Two sketches:

    ```yaml
    title: Non-system process opens LSASS with read access (lab sketch)
    logsource: { product: windows, category: process_access }   # Sysmon 10
    detection:
      selection:
        TargetImage|endswith: '\lsass.exe'
        GrantedAccess|contains: ['0x1010', '0x1410', '0x1438', '0x143a', '0x1fffff']
      filter_known:
        SourceImage|startswith: ['C:\Windows\System32\', 'C:\Program Files\']   # tune to your AV/EDR
      condition: selection and not filter_known
    level: high
    ---
    title: Sysmon driver unloaded or config changed (lab sketch)
    logsource: { product: windows, category: process_creation }
    detection:
      unload: { Image|endswith: '\fltMC.exe', CommandLine|contains|all: ['unload', 'sysmon'] }
      config: { CommandLine|contains: ['sysmon64.exe -c', 'sysmon.exe -c'] }
      condition: unload or config
    level: high
    ```

    Also run a **heartbeat** check in the SIEM: alert when a host that normally sends Sysmon
    events goes quiet for more than N minutes.
- **Prevention / hardening:** keep the config in source control and deploy it centrally, so drift
  shows up. Restrict local admin, because every tampering method needs it. Rename the service and
  driver only as defence in depth, not as a control. Forward events off the host immediately.
- **D3FEND:** Process Spawn Analysis (D3-PSA), Process Lineage Analysis (D3-PLA), Operating System
  Monitoring (D3-OSM).

## Lab it
1. **Lab:** home lab Windows VM shipping to [Wazuh](https://wazuh.com/) or Elastic
   ([SIEM stack](../lab/siem-stack.md)), plus [OTRF Security-Datasets](https://securitydatasets.com/)
   for recorded attacks.
2. **Install twice:** first with the SwiftOnSecurity config, then with sysmon-modular's default.
   Use the VM normally for 30 minutes each time and compare event counts per ID.
3. **Generate activity:** run benign [Atomic Red Team](https://www.atomicredteam.io/) tests for a
   Run key (T1547.001) and a scheduled task (T1053.005), or just create them by hand. Find the
   1 → 11 → 13 chain by ProcessGuid.
4. **Detection side:** in a Security-Datasets LSASS-access sample, find the Sysmon 10 event and
   note the `GrantedAccess` and `CallTrace`. Then stop Sysmon on your VM and confirm that the
   heartbeat alert fires.

## Check yourself
1. Why join events on ProcessGuid rather than ProcessId?
2. Which Sysmon events would show WMI persistence being set up?
3. Why is `<Image condition="end with">svchost.exe</Image>` a dangerous exclusion?
4. Which two event IDs tell you Sysmon itself was changed or stopped?
5. Event 10 shows `GrantedAccess 0x1010` on `lsass.exe` from `C:\Users\Public\a.exe`. What do you do next?

## Go deeper
- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon): the official event list and config schema.
- [sysmon-modular](https://github.com/olafhartong/sysmon-modular) and [SwiftOnSecurity sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config): read the comments, which explain each choice.
- [SigmaHQ rules](https://sigmahq.io/): most Windows rules assume Sysmon field names.
- [OTRF Security-Datasets](https://securitydatasets.com/) and [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES): recorded Sysmon data from real techniques.
- Next: [persistence](persistence.md) · [credential storage](credential-storage.md)
