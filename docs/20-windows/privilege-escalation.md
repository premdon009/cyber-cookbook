# Windows local privilege escalation

**Level:** L2 · **Platforms:** Windows (Linux equivalents noted) · **ATT&CK:** [T1574.009](https://attack.mitre.org/techniques/T1574/009/), [T1574.010](https://attack.mitre.org/techniques/T1574/010/), [T1574.011](https://attack.mitre.org/techniques/T1574/011/), [T1134.001](https://attack.mitre.org/techniques/T1134/001/), [T1548.002](https://attack.mitre.org/techniques/T1548/002/), [T1068](https://attack.mitre.org/techniques/T1068/) · **Lab:** Metasploitable 3 (Windows) + home lab Windows VM

## What & why
Local privilege escalation on Windows is going from the account you landed as (a user, a service
account, an IIS app pool) to **local Administrator or SYSTEM**. SYSTEM unlocks the credential
stores in [credential storage](credential-storage.md), lets you install services and drivers, and
turns off defences. As on [Linux](../10-linux/privilege-escalation.md), most real paths are
**misconfigurations you can find and fix in advance**: weak service permissions, stored passwords,
dangerous privileges. Kernel bugs come last. This note uses the vocabulary from
[internals](internals-tokens-services-registry.md). L2 material.

## How it works

| Class | Mechanism | ATT&CK |
|---|---|---|
| **Weak service permissions** | A low user can change a service's config (`SERVICE_CHANGE_CONFIG`) or its registry key, so they point `ImagePath` at their own program | [T1574.011](https://attack.mitre.org/techniques/T1574/011/) |
| **Writable service binary or folder** | Replace the binary that a SYSTEM service runs | [T1574.010](https://attack.mitre.org/techniques/T1574/010/) |
| **Unquoted service path** | `C:\Apps\My Tool\svc.exe` unquoted makes Windows try `C:\Apps\My.exe` first. If you can write to `C:\Apps\`, you win | [T1574.009](https://attack.mitre.org/techniques/T1574/009/) |
| **DLL search-order hijack** | A privileged program loads a DLL by name, and an earlier search location (its own folder, a writable `PATH` folder) is writable | [T1574.001](https://attack.mitre.org/techniques/T1574/001/) |
| **AlwaysInstallElevated** | Both `HKLM` and `HKCU\...\Policies\Microsoft\Windows\Installer\AlwaysInstallElevated = 1`: any user's MSI installs as SYSTEM | no single ID (a misconfiguration) |
| **Token privileges ("Potato" class)** | An account with `SeImpersonatePrivilege` (service accounts, IIS, SQL Server) coerces a SYSTEM component to authenticate to it, then impersonates that token | [T1134.001](https://attack.mitre.org/techniques/T1134/001/) |
| **Stored credentials** | `C:\Windows\Panther\Unattend.xml`, Winlogon `DefaultPassword`, saved `cmdkey` credentials, PowerShell history, old GPP `cpassword` in SYSVOL | [T1552.001](https://attack.mitre.org/techniques/T1552/001/), [T1552.002](https://attack.mitre.org/techniques/T1552/002/), [T1555.004](https://attack.mitre.org/techniques/T1555/004/), [T1552.006](https://attack.mitre.org/techniques/T1552/006/) |
| **Scheduled task / script** | A SYSTEM task runs a script in a folder users can write | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) |
| **UAC bypass** | An admin at Medium integrity reaches High without a prompt, via auto-elevating binaries. Microsoft does not treat this as crossing a security boundary | [T1548.002](https://attack.mitre.org/techniques/T1548/002/) |
| **Kernel / driver bugs** | A Windows or third-party driver bug, or loading a signed-but-vulnerable driver (BYOVD) | [T1068](https://attack.mitre.org/techniques/T1068/) |

A sensible order to check them, cheapest and most reliable first:

```mermaid
flowchart TD
  S[Low-priv shell] --> P{whoami /priv:<br/>SeImpersonate / SeBackup / SeDebug?}
  P -- yes --> P1[Token-privilege path<br/>usually SYSTEM in minutes]
  P -- no --> C{Stored credentials?<br/>Unattend, history, cmdkey, GPP}
  C -- yes --> C1[Reuse them: runas, RDP, SMB]
  C -- no --> V{Service / task / folder<br/>permissions weak?}
  V -- yes --> V1[Service config, binary,<br/>unquoted path, DLL]
  V -- no --> M{AlwaysInstallElevated?}
  M -- no --> K[Missing patches / drivers<br/>last resort: unstable, loud]
```

## Linux / Windows

=== "Windows"

    ```powershell
    # Who am I, and what can my token do?
    whoami /all
    # Patch level (compare with the CISA KEV catalog / Microsoft advisories)
    systeminfo | findstr /B /C:"OS Name" /C:"OS Version"; Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5

    # Unquoted service paths with spaces, outside Windows
    Get-CimInstance Win32_Service | Where-Object { $_.PathName -notmatch '^"' -and $_.PathName -match ' ' -and $_.PathName -notmatch '^C:\\Windows' } |
      Select-Object Name, StartName, PathName

    # Services the current user can reconfigure (Sysinternals)
    accesschk64.exe -accepteula -uwcqv $env:USERNAME *

    # AlwaysInstallElevated (both must be 1)
    reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
    reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated

    # Stored credentials
    cmdkey /list
    Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' | Select-Object DefaultUserName, DefaultPassword, AutoAdminLogon
    Test-Path C:\Windows\Panther\Unattend.xml, C:\Windows\Panther\Unattend\Unattend.xml
    Get-Content (Get-PSReadLineOption).HistorySavePath -ErrorAction SilentlyContinue | Select-String -Pattern 'pass|cred|secret'

    # All of the above and more, in one readable report
    Import-Module .\PrivescCheck.ps1; Invoke-PrivescCheck -Extended -Report privesc-$env:COMPUTERNAME -Format HTML
    ```

    [PrivescCheck](https://github.com/itm4n/PrivescCheck) is readable PowerShell and useful for
    defenders auditing a gold image. [winPEAS](https://github.com/peass-ng/PEASS-ng) is broader
    and very loud, which makes it good practice for your detections.

=== "Linux"

    ```bash
    sudo -l; find / -perm -4000 -type f 2>/dev/null; getcap -r / 2>/dev/null
    ```

    The ideas map closely: service permissions ≈ writable systemd units, `SeImpersonate` ≈ a
    dangerous capability, stored creds are the same everywhere. See
    [Linux privilege escalation](../10-linux/privilege-escalation.md).

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first.

- **Web shell → SYSTEM** is the classic chain. IIS and SQL Server accounts hold
  `SeImpersonatePrivilege` by design, so a token-privilege escalation is almost always available
  from them. That is why the "Potato" tools exist. Learn the *mechanism* (coerced local
  authentication + impersonation) from their write-ups.
- **Misconfigurations first**: service and folder permissions in custom software (`C:\Apps\`,
  `C:\Tools\`) are the most common real finding in internal tests.
- **Credentials beat exploits**: an `Unattend.xml` or a reused local admin password (no LAPS) moves
  you to every machine built from the same image ([lateral movement](lateral-movement.md)).
- **Kernel and driver bugs** ([T1068](https://attack.mitre.org/techniques/T1068/)) are the last resort.
  Famous examples, covered later as [case studies](../90-case-studies/index.md): PrintNightmare (CVE-2021-34527).
  Vulnerable signed drivers are tracked by [LOLDrivers](https://www.loldrivers.io/).

## Blue view
- **Artifacts:**
    - **Sysmon 1 / 4688**: a shell (`cmd`, `powershell`, `whoami`) whose parent is `w3wp.exe`,
      `sqlservr.exe` or a service binary, and especially one running as SYSTEM
      (`IntegrityLevel=System`) from a user-writable path.
    - **7045 / 4697 / 7040**: a service created or reconfigured. **Sysmon 13** on `...\Services\*\ImagePath`.
    - **Sysmon 17/18**: named pipes created by non-system processes, which Potato-style tools rely on.
    - **Sysmon 7**: a DLL loaded by a SYSTEM process from a user-writable folder. **Sysmon 6**: an unusual driver load.
    - `MsiInstaller` events **1033/11707** in the Application log, for MSIs installed by standard users.
- **Detection:** SigmaHQ covers web-server-spawns-shell, UAC-bypass registry keys and service
  binpath changes. A sketch:

    ```yaml
    title: Web or database server spawns a shell or recon tool (lab sketch)
    logsource: { product: windows, category: process_creation }
    detection:
      parent:
        ParentImage|endswith: ['\w3wp.exe', '\sqlservr.exe', '\httpd.exe', '\tomcat9.exe']
      child:
        Image|endswith: ['\cmd.exe', '\powershell.exe', '\pwsh.exe', '\whoami.exe', '\net.exe', '\certutil.exe']
      condition: parent and child
    level: high
    ```

- **Prevention / hardening:**
    - Quote every service `ImagePath`, and give `C:\Apps`-style folders the same DACL as `Program Files`.
    - Disable AlwaysInstallElevated (it should never be on). Delete `Unattend.xml` after
      deployment, remove old GPP files from SYSVOL, and turn off autologon.
    - Deploy **Windows LAPS** so local admin passwords are unique ([AD hardening](ad-hardening.md)).
    - Enable the Microsoft **vulnerable driver blocklist** and HVCI (memory integrity). Patch monthly,
      prioritising the [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) list.
    - Run web apps and SQL Server with the least-privileged identity, and assume `SeImpersonate`
      on those hosts means SYSTEM. Segment them accordingly.
    - Set UAC to "Always notify" for admins, and keep day-to-day accounts as standard users.
- **D3FEND:** System Configuration Permissions (D3-SCP), User Account Permissions (D3-UAP),
  Process Spawn Analysis (D3-PSA), Executable Allowlisting (D3-EAL).

## Lab it
1. **Lab:** [Metasploitable 3](https://github.com/rapid7/metasploitable3) (Windows Server 2008
   build) on the isolated lab network, plus your own Windows VM with Sysmon.
2. **Build the misconfigurations yourself** on your VM: an unquoted service path under `C:\Apps\My Tool\`
   with `Users` write on `C:\Apps`, a service whose DACL grants `Users` `SERVICE_CHANGE_CONFIG`,
   both AlwaysInstallElevated values, and an `Unattend.xml` with a dummy password.
3. **Attack side:** as a standard user, find each one with PrivescCheck and with the manual checks
   above. Prove each path with a **benign** action (make the service run `cmd /c whoami > C:\Lab\proof.txt`).
4. **Detection side:** for each path, find the event that proves it in your SIEM (7045/Sysmon 13,
   Sysmon 1 with `IntegrityLevel=System`, MsiInstaller events). Fix each one and re-run PrivescCheck clean.

## Check yourself
1. Why is `SeImpersonatePrivilege` on a service account effectively SYSTEM?
2. Which directories must be writable for `C:\Apps\My Tool\svc.exe` (unquoted) to be exploitable?
3. Why does AlwaysInstallElevated need *both* the HKLM and HKCU values?
4. Why doesn't Microsoft service UAC bypasses as vulnerabilities, and what does that mean for your defaults?
5. Which three Sysmon event IDs would you look at for a service-based escalation?

## Go deeper
- [PrivescCheck](https://github.com/itm4n/PrivescCheck): read the check list and the author's blog.
- [HackTricks](https://hacktricks.wiki/): Windows local privilege escalation checklist.
- [PayloadsAllTheThings](https://swisskyrepo.github.io/PayloadsAllTheThings/): Windows privesc cheat sheet.
- [LOLBAS](https://lolbas-project.github.io/) and [LOLDrivers](https://www.loldrivers.io/): built-in binaries and drivers that get misused.
- [ired.team](https://www.ired.team/): token and service abuse explained.
- Related: [credential storage](credential-storage.md) (what SYSTEM unlocks) · [persistence](persistence.md) · [case studies](../90-case-studies/index.md)
