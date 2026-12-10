# Lateral movement: SMB, WinRM, WMI, RDP

**Level:** L3 · **Platforms:** Windows (Linux equivalents noted) · **ATT&CK:** [T1021.001](https://attack.mitre.org/techniques/T1021/001/), [T1021.002](https://attack.mitre.org/techniques/T1021/002/), [T1021.003](https://attack.mitre.org/techniques/T1021/003/), [T1021.006](https://attack.mitre.org/techniques/T1021/006/), [T1047](https://attack.mitre.org/techniques/T1047/), [T1569.002](https://attack.mitre.org/techniques/T1569/002/), [T1550.002](https://attack.mitre.org/techniques/T1550/002/) · **Lab:** GOAD

## What & why
Lateral movement is using credentials from one machine to run code on the next. On Windows it
almost always goes through the **same remote administration features admins use every day**: SMB
admin shares plus the service manager (PsExec-style), WMI, PowerShell remoting (WinRM), RDP,
scheduled tasks, DCOM. So the attacker doesn't need malware to move. The defender's job is to
know what each method leaves on the **source** and the **destination**, and to limit who can
administer what, from where. It ties together [credential storage](credential-storage.md),
[Kerberos & NTLM](kerberos-ntlm.md) and [event logs](event-logs.md). L3 material.

## How it works

| Method | Transport | What runs on the target | ATT&CK |
|---|---|---|---|
| **SMB + service** (PsExec-style) | 445: copy to `ADMIN$`, then SVCCTL RPC over a named pipe | A new service started by `services.exe` | [T1021.002](https://attack.mitre.org/techniques/T1021/002/), [T1569.002](https://attack.mitre.org/techniques/T1569/002/) |
| **Scheduled task** | 445 / RPC (`schtasks /s`, Task Scheduler RPC) | `svchost` (Schedule) → your task | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) |
| **WMI** | 135 + dynamic RPC (DCOM) | `WmiPrvSE.exe` → your process | [T1047](https://attack.mitre.org/techniques/T1047/) |
| **WinRM / PowerShell remoting** | 5985 HTTP / 5986 HTTPS | `wsmprovhost.exe` → your commands | [T1021.006](https://attack.mitre.org/techniques/T1021/006/) |
| **RDP** | 3389 | A full interactive session (`rdpclip`, `explorer`…) | [T1021.001](https://attack.mitre.org/techniques/T1021/001/) |
| **DCOM** objects (MMC20, ShellWindows) | 135 + dynamic RPC | `mmc.exe` / `explorer.exe` → your process | [T1021.003](https://attack.mitre.org/techniques/T1021/003/) |

With what credentials? A password, an **NT hash** (pass-the-hash,
[T1550.002](https://attack.mitre.org/techniques/T1550/002/)) or a **Kerberos ticket**
(pass-the-ticket, [T1550.003](https://attack.mitre.org/techniques/T1550/003/)). Everything above
except plain RDP accepts all three. RDP takes a hash only in Restricted Admin mode.

**Where the evidence lands**, the most useful table in this note (see JPCERT's
[Tool Analysis Result Sheet](https://jpcertcc.github.io/ToolAnalysisResultSheet/) for more detail):

| Method | Source host | Destination host |
|---|---|---|
| SMB + service | 4648 (explicit creds); Sysmon 1 for the tool; Sysmon 3 → :445 | **4624 type 3** + 4672; **5140/5145** `ADMIN$`/`IPC$`; **7045/4697** new service; Sysmon 1 with parent `services.exe`; Sysmon 17/18 pipe; Sysmon 11 binary in `C:\Windows\` |
| Scheduled task | 4648; `schtasks.exe /s` | 4624 type 3; **4698**/4702; TaskScheduler **106/200/201** |
| WMI | 4648; `wmic /node:` or `Invoke-CimMethod`; Sysmon 3 → :135 | 4624 type 3; Sysmon 1 parent **`WmiPrvSE.exe`**; WMI-Activity/Operational |
| WinRM | 4648; `Enter-PSSession`/`Invoke-Command`/`winrs`; Sysmon 3 → :5985 | 4624 type 3; parent **`wsmprovhost.exe`**; WinRM/Operational **91**; PowerShell **4103/4104** |
| RDP | 4648; `mstsc.exe`; HKCU `Terminal Server Client\Servers`; bitmap cache; Jump Lists | **4624 type 10** (or 7 on reconnect); **4778/4779**; RemoteConnectionManager **1149**; LocalSessionManager **21/22/24/25** |
| Pass-the-hash | **4624 type 9**, `LogonProcessName seclogo` (from in-memory PtH tools) | 4624 type 3, `AuthenticationPackageName NTLM` where Kerberos is normal |

```mermaid
sequenceDiagram
  participant A as WS01 (attacker, admin creds)
  participant T as SRV02
  A->>T: SMB session setup (NTLM/Kerberos)   [4624 type 3 + 4672]
  A->>T: write svc.exe to \\SRV02\ADMIN$   [5145]
  A->>T: SVCCTL: CreateService + StartService   [7045 / 4697]
  T->>T: services.exe → svc.exe → cmd.exe   [Sysmon 1]
  A->>T: read output over a named pipe   [Sysmon 17/18]
```

## Linux / Windows

=== "Windows"

    ```powershell
    # The same features, used the legitimate way (lab admin account)
    Invoke-Command -ComputerName SRV02 -ScriptBlock { hostname; whoami }     # WinRM
    Get-CimInstance -ComputerName SRV02 -ClassName Win32_OperatingSystem     # WMI/CIM (WinRM by default)
    .\PsExec64.exe -accepteula \\SRV02 cmd /c hostname                       # Sysinternals PsExec: SMB + service
    mstsc /v:SRV02 /remoteGuard                                              # RDP with Remote Credential Guard

    # On the destination: who logged on over the network in the last day, and how?
    Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624; StartTime=(Get-Date).AddDays(-1)} |
      ForEach-Object { $d=@{}; ([xml]$_.ToXml()).Event.EventData.Data | % { $d[$_.Name]=$_.'#text' }
        if ($d.LogonType -in '3','10') { [pscustomobject]@{Time=$_.TimeCreated; Type=$d.LogonType;
          User="$($d.TargetDomainName)\$($d.TargetUserName)"; From=$d.IpAddress; Auth=$d.AuthenticationPackageName } } } |
      Where-Object User -notmatch '\$$' | Format-Table

    # Who may administer this host remotely?
    Get-LocalGroupMember Administrators
    Get-LocalGroupMember 'Remote Desktop Users'; Get-LocalGroupMember 'Remote Management Users'
    ```

=== "Linux"

    ```bash
    # Same protocols from Linux (Impacket ships psexec/wmiexec/smbexec/atexec equivalents),
    # and Linux-to-Linux lateral movement is mostly SSH:
    grep -E 'Accepted (password|publickey)' /var/log/auth.log | tail
    ```

    See [SSH hardening](../10-linux/ssh-hardening.md) for the Linux side.

## Red view
Only in GOAD or a lab you own; read [Ethics & legal](../ethics-and-legal.md) first.

- **Choosing a method** is a trade-off. SMB + service is reliable but noisy (a new service and
  a binary on disk). WMI and WinRM leave no service and no binary, but run under distinctive
  parents. RDP gives a full desktop and leaves the most artifacts. DCOM is rarer and less often monitored.
- **Credentials drive everything**: a reused local admin password (no LAPS) or one domain group
  that is local admin everywhere turns one compromised host into all of them. That's what
  BloodHound's `AdminTo` edges show ([AD attacks](ad-attacks.md)).
- **Lateral tool transfer** ([T1570](https://attack.mitre.org/techniques/T1570/)) over SMB is
  often the first thing on the target. Many tools copy themselves to `ADMIN$` with random names.
- Impacket implements each method from Linux, and its examples are worth reading to see the RPC
  calls behind every row of the table.

## Blue view
- **Artifacts:** the source/destination table above.
- **Detection:** SigmaHQ has rules for PsExec-style services, `WmiPrvSE`/`wsmprovhost` child
  processes, and pass-the-hash logon patterns. A sketch:

    ```yaml
    title: Shell spawned by a remote-execution host process (lab sketch)
    logsource: { product: windows, category: process_creation }
    detection:
      parent:
        ParentImage|endswith: ['\WmiPrvSE.exe', '\wsmprovhost.exe', '\mmc.exe']
      child:
        Image|endswith: ['\cmd.exe', '\powershell.exe', '\pwsh.exe', '\rundll32.exe', '\mshta.exe']
      condition: parent and child
    falsepositives: [management tooling such as SCCM; allow-list by command line]
    level: medium
    ```

    Also baseline **who-logs-on-where**: a user account with 4624 type 3 + 4672 on many hosts in
    an hour is lateral movement until proven otherwise.
- **Prevention / hardening:**
    - **Windows LAPS** for unique local admin passwords, and the GPO "Deny access to this computer
      from the network" for `Local account and member of Administrators group` (S-1-5-114).
    - Leave UAC remote restrictions on (`LocalAccountTokenFilterPolicy` absent or 0).
    - **Host firewall**: allow 445/135/5985/3389 inbound only from admin jump hosts or PAWs.
      Workstations rarely need to accept any of them from each other.
    - **Tiering** and Protected Users, so admin credentials never land on low-tier hosts. Use RDP
      with **Remote Credential Guard** ([AD hardening](ad-hardening.md)).
    - The Defender ASR rule "Block process creations originating from PSExec and WMI commands",
      where your management tools allow it. Disable SMBv1.
- **D3FEND:** Network Traffic Filtering (D3-NTF), Remote Terminal Session Detection (D3-RTSD),
  Process Lineage Analysis (D3-PLA), User Behavior Analysis (D3-UBA).

## Lab it
1. **Lab:** [GOAD](https://orange-cyberdefense.github.io/GOAD/) with Sysmon on every host and the
   SIEM collecting from all of them ([SIEM stack](../lab/siem-stack.md)).
2. **Attack side:** with one lab admin account, run `hostname` on a second host using each method:
   Sysinternals PsExec, `schtasks /s`, `Invoke-CimMethod Win32_Process`, `Invoke-Command`, and RDP.
3. **Detection side:** fill in the source/destination table for your lab yourself, with the exact
   event IDs you saw and their key fields. Compare it with JPCERT's sheet.
4. **Close it:** apply the firewall rule (admin subnet only) and the S-1-5-114 deny-network-logon
   GPO. Retry each method with a local admin account and record which ones now fail, and with which error.

## Check yourself
1. Which logon type and which parent process show WinRM on the destination?
2. What three events on the destination reveal PsExec-style movement?
3. Why does `4624 type 9` with `seclogo` on a workstation deserve a look?
4. How does LAPS limit lateral movement, and what does it *not* stop?
5. Why does a host firewall rule that only admits admin subnets break most of this table?

## Go deeper
- [JPCERT - Detecting lateral movement](https://jpcertcc.github.io/ToolAnalysisResultSheet/): per-tool artifacts on source and destination.
- [SANS posters](https://www.sans.org/posters/): *Hunt Evil* has a lateral movement section.
- [Microsoft - Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview).
- [Impacket](https://github.com/fortra/impacket): psexec/wmiexec/smbexec/atexec, to understand the protocols.
- [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES): the lateral movement folder has recorded examples.
- Case study: [RDP password spray → RansomHub](../90-case-studies/ransomware-worms/rdp-spray-ransomhub.md) — RDP, RMM tools (Atera, Splashtop) and ransomware pushed over SMB as services
- Next: [AD hardening](ad-hardening.md) · [forensics artifacts](forensics-artifacts.md)
