# PowerShell for security

**Level:** L0 · **Platforms:** Windows (PowerShell 7 also runs on Linux) · **ATT&CK:** [T1059.001](https://attack.mitre.org/techniques/T1059/001/) · **Lab:** home-lab Windows VM + Wazuh/Sysmon

## What & why
PowerShell is the admin shell of Windows. It reaches almost everything (WMI/CIM, the registry,
event logs, Active Directory, .NET) and returns **objects**, not text. That makes it the best tool a
Windows defender has, and the favourite tool of anyone who has broken into Windows. ATT&CK lists it as
**Command and Scripting Interpreter: PowerShell (T1059.001)**, one of the most commonly reported
techniques. The good news for defenders is that PowerShell can log in more detail than almost any
other interpreter, but only if you switch the logging on. This note is L0. The Windows section (P2)
builds on it.

## How it works
Two editions exist side by side: **Windows PowerShell 5.1** (`powershell.exe`, built into Windows) and
**PowerShell 7+** (`pwsh.exe`, cross-platform, installed separately). Commands are **cmdlets** named
`Verb-Noun` (`Get-Process`), and the pipeline passes .NET objects, so you filter on properties
(`Where-Object CPU -gt 100`) instead of parsing text.

Before a script block runs, the engine can hand it to two security hooks: **AMSI** (the
Antimalware Scan Interface), which lets the installed antivirus inspect the content after it has been
de-obfuscated, and **script block logging**, which records the code that actually ran.

```mermaid
flowchart LR
  U[User / script / encoded command] --> E[PowerShell engine<br/>parses + de-obfuscates]
  E --> AMSI{AMSI<br/>AV scans content}
  AMSI -- blocked --> X[Error, AV alert]
  AMSI -- allowed --> R[Run]
  E --> SB[Script block logging<br/>4104]
  R --> ML[Module logging<br/>4103]
  R --> TR[Transcription<br/>text file per session]
  SB & ML --> EV[(Microsoft-Windows-PowerShell/Operational)]
  EV --> SIEM[Wazuh / SIEM]
  TR --> SIEM
```

**Execution policy is not a security boundary.** `Restricted`, `RemoteSigned` and the other modes
stop *accidental* script runs. Microsoft documents that a user can bypass the policy for their own
session in several supported ways, so don't count it as a control. The real controls are application
control (WDAC/AppLocker, which force **Constrained Language Mode**), logging, and AMSI.

| Logging feature | What it records | Where it lands |
|---|---|---|
| Script block logging | The full text of each script block as it is compiled, **after** de-obfuscation | Event **4104** in `Microsoft-Windows-PowerShell/Operational` |
| Module logging | Pipeline execution details: commands and their parameters | Event **4103**, same log |
| Transcription | A text record of the whole session: input and output | One file per session in the folder you configure |
| Classic engine events | Engine start/stop and pipeline execution, little detail | Events **400**, **403**, **800** in `Windows PowerShell` log |

PowerShell 5+ logs script blocks it considers suspicious as **warning-level 4104** events even when
script block logging is off. Don't rely on that; turn on full logging. PowerShell 7 writes to
`PowerShellCore/Operational` and has its own policy keys under `...\Policies\Microsoft\PowerShellCore`.

## Linux / Windows

=== "Windows"

    ```powershell
    $PSVersionTable.PSVersion                  # which edition / version am I in?
    Get-ExecutionPolicy -List                  # convenience setting, not a boundary
    $ExecutionContext.SessionState.LanguageMode  # FullLanguage or ConstrainedLanguage

    # Turn on script block + module logging and transcription (lab VM; in a domain use GPO:
    # Computer Configuration > Administrative Templates > Windows Components > Windows PowerShell)
    $base = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
    New-Item "$base\ScriptBlockLogging" -Force | Out-Null
    Set-ItemProperty "$base\ScriptBlockLogging" EnableScriptBlockLogging 1
    New-Item "$base\ModuleLogging\ModuleNames" -Force | Out-Null
    Set-ItemProperty "$base\ModuleLogging" EnableModuleLogging 1
    Set-ItemProperty "$base\ModuleLogging\ModuleNames" '*' '*'
    New-Item "$base\Transcription" -Force | Out-Null
    Set-ItemProperty "$base\Transcription" EnableTranscripting 1
    Set-ItemProperty "$base\Transcription" EnableInvocationHeader 1
    Set-ItemProperty "$base\Transcription" OutputDirectory 'C:\PSTranscripts'

    # Read the logs back
    Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104} -MaxEvents 20 |
      Select-Object TimeCreated, @{n='Script';e={$_.Properties[2].Value}}

    # Everyday defensive one-liners
    Get-Process | Sort-Object CPU -Descending | Select-Object -First 10 Name, Id, Path
    Get-CimInstance Win32_Service | Where-Object State -eq Running | Select-Object Name, StartName, PathName
    Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess
    Get-ScheduledTask | Where-Object State -ne Disabled | Select-Object TaskPath, TaskName
    Get-LocalGroupMember Administrators
    ```

=== "Linux"

    ```bash
    # PowerShell 7 runs on Linux (pwsh). Useful to learn the language from your Kali/Linux VM,
    # and some admins use it to manage Windows remotely.
    pwsh -NoProfile -Command '$PSVersionTable.PSVersion; Get-Process | Select-Object -First 5'

    # On Linux, pwsh logs to syslog/journald rather than an event log:
    journalctl -t powershell --since today
    ```

### A small, honest triage script (the Windows half of the L1 capstone)

```powershell
# triage.ps1 - read-only host snapshot. Run as Administrator in the lab.
$out = Join-Path $PWD ("triage-{0}-{1:yyyyMMddTHHmmssZ}" -f $env:COMPUTERNAME, (Get-Date).ToUniversalTime())
New-Item -ItemType Directory -Path $out | Out-Null

function Save($name, [scriptblock]$cmd) {
    try   { & $cmd | Out-File -Width 300 (Join-Path $out "$name.txt") }
    catch { "ERROR: $_" | Out-File (Join-Path $out "$name.txt") }
}

Save '00-host'       { Get-ComputerInfo | Select-Object CsName, OsName, OsVersion, OsLastBootUpTime }
Save '10-users'      { Get-LocalUser | Select-Object Name, Enabled, LastLogon }
Save '11-admins'     { Get-LocalGroupMember Administrators }
Save '20-listening'  { Get-NetTCPConnection -State Listen | Sort-Object LocalPort }
Save '21-established'{ Get-NetTCPConnection -State Established }
Save '30-services'   { Get-CimInstance Win32_Service | Select-Object Name, State, StartMode, StartName, PathName }
Save '31-tasks'      { Get-ScheduledTask | Where-Object State -ne Disabled | Select-Object TaskPath, TaskName, State }
Save '32-run-keys'   { Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Run, HKCU:\Software\Microsoft\Windows\CurrentVersion\Run }
Save '40-processes'  { Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, CommandLine }

Get-ChildItem $out -Filter *.txt | Get-FileHash -Algorithm SHA256 |
  Select-Object Hash, Path | Out-File (Join-Path $out 'SHA256SUMS.txt')
"Report written to $out"
```

It mirrors the Bash `triage.sh` in [Bash scripting](bash-scripting.md), so that together they make
up the L1 capstone in the [roadmap](../roadmap.md).

## Red view
Only in your own lab or platforms that invite you; read [Ethics & legal](../ethics-and-legal.md).

- **Execution (T1059.001):** after initial access (a malicious document, a stolen credential, a
  remote service), PowerShell gives the attacker discovery, downloads, and remote execution through
  WinRM (`Enter-PSSession`, `Invoke-Command`, see
  [T1021.006](https://attack.mitre.org/techniques/T1021/006/)).
- **Hiding intent:** commands are often passed as base64 with `-EncodedCommand` (and its short
  forms), or built up from string tricks, so the command line in event 4688 is unreadable
  ([T1027.010, Command Obfuscation](https://attack.mitre.org/techniques/T1027/010/)). Script block
  logging defeats much of this because it records the code **after** it has been decoded.
- **Downloading and running in memory** ("download cradles"), so nothing obvious lands on disk:
  combined with [T1105 Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/).
- **Going after the defences:** attackers try to turn off PowerShell logging
  ([T1685.001, Disable or Modify Windows Event Log](https://attack.mitre.org/techniques/T1685/001/), formerly T1562.002),
  interfere with AMSI or the antivirus
  ([T1685, Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/), formerly T1562.001), or start
  the old PowerShell 2.0 engine, which has no script block logging or AMSI. This cookbook names those
  ideas so that you can detect them. It does not teach how to do them.
- **Living off the land:** [LOLBAS](https://lolbas-project.github.io/) lists signed Windows binaries
  and scripts that attackers chain with PowerShell.

## Blue view
- **Artifacts:**
    - `Microsoft-Windows-PowerShell/Operational`: **4104** (script block text), **4103** (module and
      pipeline), **4105/4106** (script block start/stop, verbose and noisy).
    - `Windows PowerShell` log: **400** engine start (shows `HostVersion`, so a `2.0` here is a red
      flag), **800** pipeline execution.
    - Security log **4688** process creation with the command line (turn on "Include command line in
      process creation events"), or **Sysmon event 1** with parent, hashes and command line.
    - Transcript files in the folder you configured, and `PSReadLine` history at
      `%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt` (per user, easy to
      delete, but often forgotten).
    - Registry changes under `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell` (someone
      turning logging off), which show as Sysmon event 13.
- **Detection:** two Sigma sketches. SigmaHQ has maintained, tuned versions of both; see
  [sigmahq.io](https://sigmahq.io/).

    ```yaml
    title: PowerShell encoded command on the command line (lab sketch)
    logsource: { product: windows, category: process_creation }
    detection:
      selection_img:
        Image|endswith: ['\powershell.exe', '\pwsh.exe']
      selection_flag:
        CommandLine|contains: [' -enc ', ' -EncodedCommand ', ' -ec ', ' -e ']
      condition: selection_img and selection_flag
    falsepositives: [some management agents; allow-list them by parent process]
    level: medium
    ---
    title: Script block decodes base64 at run time (lab sketch)
    logsource: { product: windows, category: ps_script }   # = event 4104
    detection:
      selection:
        ScriptBlockText|contains|all: ['FromBase64String', 'Invoke-Expression']
      condition: selection
    level: high
    ```

    Also alert on event **400** with `HostVersion=2.0`, and on any change to the PowerShell logging
    policy keys.
- **Prevention / hardening:**
    - Turn on script block logging, module logging and transcription by GPO, and forward the
      events to the SIEM ([SIEM stack](../lab/siem-stack.md)). Write transcripts to a share that
      users can write to but not read or delete.
    - Remove the **Windows PowerShell 2.0** optional feature where it still exists
      (`Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root`), so
      nobody can downgrade past the logging.
    - Enforce **WDAC or AppLocker**, which puts PowerShell into Constrained Language Mode for
      anything that isn't allow-listed.
    - Use **JEA** (Just Enough Administration) endpoints for remote admin, so that helpdesk roles get
      a few cmdlets instead of a full shell.
    - Keep antivirus with AMSI support switched on, and treat AMSI as one layer, not a wall.
- **D3FEND:** Script Execution Analysis (D3-SEA), Executable Allowlisting (D3-EAL). See
  [d3fend.mitre.org](https://d3fend.mitre.org/).

## Lab it
1. **Lab:** your [home-lab](../lab/index.md) Windows VM with Sysmon and the Wazuh agent from
   [SIEM stack](../lab/siem-stack.md).
2. **Attack side (harmless simulation):** without logging, run
   `powershell -EncodedCommand` with a base64-encoded `Get-Date` or `Write-Output "hello lab"`
   (encode it with `[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Get-Date'))`).
   Then turn on the three logging features above and run it again.
3. **Detection side:** look at event 4688/Sysmon 1 (you see only base64), then at **4104** (you see
   `Get-Date` in clear text) and at the transcript file. Find the same events in Wazuh. Paste the
   4104 event into your write-up.
4. **Capstone piece:** run `triage.ps1`, keep the report, and diff it against a run after your next
   lab.

## Check yourself
1. Why is execution policy not a security boundary, and what controls actually limit PowerShell?
2. Which event ID shows the de-obfuscated script text, and in which log?
3. What does event 400 with `HostVersion=2.0` tell you, and how do you stop it from happening?
4. What does AMSI see that a command-line rule on event 4688 cannot?
5. Where does PSReadLine keep a user's command history, and why is it weaker evidence than 4104?

## Go deeper
- [Microsoft Learn - PowerShell 101](https://learn.microsoft.com/en-us/powershell/scripting/learn/ps101/00-introduction) -
  the free official course, start here.
- [about_Logging_Windows](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows) -
  Microsoft's reference for script block and module logging.
- [about_Execution_Policies](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies) -
  read the part saying it is not a security system.
- [Ultimate Windows Security event encyclopedia](https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/) -
  what 4688 and its fields mean.
- [LOLBAS](https://lolbas-project.github.io/) and [SigmaHQ](https://sigmahq.io/) - what to watch, and
  rules that watch it.
- Related notes: [Windows essentials](windows-essentials.md), [Bash scripting](bash-scripting.md),
  [Python for security](python-for-security.md).
