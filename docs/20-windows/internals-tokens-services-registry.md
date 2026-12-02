# Windows internals: processes, tokens, services, registry

**Level:** L1 · **Platforms:** Windows (Linux equivalents noted) · **ATT&CK:** [T1134](https://attack.mitre.org/techniques/T1134/), [T1543.003](https://attack.mitre.org/techniques/T1543/003/), [T1574.011](https://attack.mitre.org/techniques/T1574/011/), [T1112](https://attack.mitre.org/techniques/T1112/) · **Lab:** home lab Windows VM + Sysinternals

## What & why
[Windows essentials](../00-foundations/windows-essentials.md) showed *what normal looks like*:
the core process tree, the hives and the main logs. This note explains the machinery underneath,
which is how Windows decides **who may do what**. That means access tokens, privileges, integrity
levels, security descriptors, the Service Control Manager and the registry keys that hold the
security settings. Every Windows privilege escalation, persistence and credential-theft technique
in this section abuses one of these pieces, and every detection reads one of them. Learn the
vocabulary here once and the rest of the section will make sense. This is L1 material.

## How it works

**Access tokens.** When you log on, LSASS builds an **access token** and every process you start
gets a copy. The token carries:

| Field | Meaning |
|---|---|
| User SID + group SIDs | Who you are and which groups you belong to (`whoami /groups`) |
| Privileges | System-wide rights such as `SeDebugPrivilege`. They are present (enabled or disabled) or absent |
| Integrity level | Untrusted, Low, Medium, High or System (Mandatory Integrity Control) |
| Logon session (LUID) | Links the token to one logon and its cached credentials |
| Type | **Primary** (owned by a process) or **impersonation** (a thread borrowing another identity) |

Threads can **impersonate**: a server thread temporarily takes the client's token so access checks
run as the client. The client chooses how far that can go (Anonymous, Identification,
Impersonation, Delegation). That feature is legitimate, and it is also the root of the whole
"Potato" family of privilege escalations (see [privilege escalation](privilege-escalation.md)).

**Privileges that matter** (full list: [privilege constants](https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants)):

| Privilege | Normally held by | Why attackers want it |
|---|---|---|
| `SeDebugPrivilege` | Administrators | Open any process, including LSASS, for read/write |
| `SeImpersonatePrivilege` | Service accounts, IIS app pools, SQL Server | Turn a coerced SYSTEM connection into a SYSTEM token |
| `SeBackupPrivilege` / `SeRestorePrivilege` | Backup Operators, Administrators | Read or write any file, ignoring its DACL (for example the SAM/SYSTEM hives, NTDS.dit) |
| `SeTakeOwnershipPrivilege` | Administrators | Become the owner of any object, then rewrite its DACL |
| `SeLoadDriverPrivilege` | Administrators | Load a kernel driver, the step "bring your own vulnerable driver" needs |
| `SeTcbPrivilege` | SYSTEM | "Act as part of the operating system": mint arbitrary tokens |

**Integrity levels and UAC.** An admin who logs on gets two linked tokens: a filtered
**Medium** token (admin group set to deny-only, most privileges removed) and a full **High** token
that is used only after the UAC prompt. Mandatory Integrity Control stops a lower-integrity process
from writing to a higher-integrity object ("no write up"). A browser sandbox runs at **Low**. UAC
is a convenience boundary, and Microsoft does not treat it as a security boundary.

**Security descriptors.** Every securable object (file, registry key, service, process, AD object)
has a security descriptor: **owner**, **DACL** (who is allowed or denied what) and **SACL** (what to
audit). The access check walks the DACL's ACEs in order, and explicit deny ACEs come first. Two
edge cases are worth remembering: a **NULL DACL** grants everyone full access, and an **empty DACL**
grants nobody anything. Descriptors are written in SDDL, for example `D:(A;;GA;;;SY)(A;;GR;;;BU)`,
which means "allow SYSTEM generic-all, allow Builtin\Users generic-read".

```mermaid
flowchart LR
  P[Process<br/>token: user SID, groups,<br/>privileges, integrity] -->|requests WRITE| C{Access check}
  O[Object<br/>owner, DACL, SACL,<br/>integrity label] --> C
  C -->|1. integrity: no write-up| D1[deny]
  C -->|2. walk DACL ACEs in order| D2[allow / deny]
  C -->|3. SACL match| A[audit event 4656/4663]
```

**Services.** `services.exe`, the **Service Control Manager (SCM)**, starts services from
`HKLM\SYSTEM\CurrentControlSet\Services\<name>`. The key fields are `ImagePath` (the binary and its
arguments), `Start` (0 boot, 1 system, 2 automatic, 3 manual, 4 disabled), `ObjectName` (the
account: `LocalSystem`, `NT AUTHORITY\LocalService`, `NT AUTHORITY\NetworkService`, a virtual
account `NT SERVICE\<name>`, or a gMSA), plus `Type` (own process, shared `svchost` or a driver).
A service has **three** separate permission sets, and all three need to be right: the service
object's DACL (who may reconfigure or start it), the registry key's DACL, and the binary's
file/folder DACL. See [service security and access rights](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights).

**Registry keys that matter for security:**

| Key | Why |
|---|---|
| `HKLM\...\CurrentVersion\Run`, `RunOnce`; the same under `HKCU` | Autostart programs ([persistence](persistence.md)) |
| `HKLM\SYSTEM\CurrentControlSet\Services` | Services and drivers |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` | `Userinit`, `Shell`: what runs at logon |
| `HKLM\...\Image File Execution Options\<exe>` | `Debugger` value hijacks a program's launch |
| `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` | `RunAsPPL`, `LmCompatibilityLevel`, `DisableRestrictedAdmin` |
| `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` | `EnableLUA` (UAC), `LocalAccountTokenFilterPolicy` |
| `HKLM\...\SecurityProviders\WDigest` | `UseLogonCredential=1` keeps plaintext passwords in LSASS |

## Linux / Windows

=== "Windows"

    ```powershell
    # Your token: user, groups (with integrity label), privileges
    whoami /all
    whoami /priv

    # A file's DACL, two ways
    icacls C:\ProgramData
    (Get-Acl C:\ProgramData).Access | Format-Table IdentityReference, FileSystemRights, AccessControlType

    # Services: config, account and binary path
    Get-CimInstance Win32_Service | Select-Object Name, StartName, StartMode, PathName | Sort-Object StartName
    sc.exe qc Spooler
    sc.exe sdshow Spooler            # the service object's DACL in SDDL
    ConvertFrom-SddlString (sc.exe sdshow Spooler)[1] | Select-Object -ExpandProperty DiscretionaryAcl

    # Registry: read a key, and who may write to it
    Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' | Select-Object RunAsPPL, LmCompatibilityLevel
    (Get-Acl 'HKLM:\SYSTEM\CurrentControlSet\Services\Spooler').Access | Format-Table IdentityReference, RegistryRights

    # Sysinternals: find weak permissions as a given user/group
    accesschk64.exe -accepteula -uwcqv "Authenticated Users" *   # services they can modify
    accesschk64.exe -accepteula -uwdqs Users C:\                 # folders Users can write
    ```

    Process Explorer → a process → **Properties → Security** shows its token: groups, integrity
    level and each privilege's state.

=== "Linux"

    ```bash
    id; cat /proc/$$/status | grep -E 'Uid|Gid|Cap'   # identity + capabilities ≈ token
    getfacl /etc                                       # ACL ≈ DACL
    systemctl cat ssh                                  # unit file ≈ service registry key
    ```

    The mapping is rough. Capabilities play the role of privileges, and file modes plus POSIX
    ACLs play the role of DACLs. Linux has no general equivalent of impersonation tokens or a
    registry. See [users, groups, sudo & ACLs](../10-linux/users-permissions-acls.md).

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first.

- **Token theft and impersonation** ([T1134.001](https://attack.mitre.org/techniques/T1134/001/),
  [T1134.002](https://attack.mitre.org/techniques/T1134/002/)): with `SeDebugPrivilege` or
  `SeImpersonatePrivilege`, an attacker duplicates a more privileged token (often SYSTEM, or a
  logged-on domain admin's) and starts a process with it.
- **Weak service permissions**: if a low user can change a service's config
  ([T1574.011](https://attack.mitre.org/techniques/T1574/011/)) or overwrite its binary
  ([T1574.010](https://attack.mitre.org/techniques/T1574/010/)), the next start runs their code as
  the service account, often SYSTEM. Creating a new service needs admin
  ([T1543.003](https://attack.mitre.org/techniques/T1543/003/)) and is a persistence and lateral
  movement favourite.
- **Registry as a control panel** ([T1112](https://attack.mitre.org/techniques/T1112/)): flipping
  `WDigest\UseLogonCredential`, `LocalAccountTokenFilterPolicy` or the UAC values weakens defences
  with one write, and needs no new binary.
- **Dangerous privileges = dangerous groups**: Backup Operators, Server Operators and Print
  Operators hold privileges that lead to SYSTEM or to domain compromise. On a DC they count as Tier 0.

## Blue view
- **Artifacts:**
    - **4672**: special privileges assigned to a new logon (admin-equivalent logons). Baseline which
      accounts produce it.
    - **4673 / 4674**: a privileged service or object operation was called (noisy; use it selectively).
    - **4703**: a token's privileges were enabled or disabled.
    - **4697** (Security) and **7045** (System): a service was installed. **7040**: a start type was changed.
    - **4657**: a registry value was modified (needs a SACL on the key). **4670**: an object's permissions changed.
    - **Sysmon 12/13/14**: registry create/delete, value set, rename. Sysmon **1** records
      `IntegrityLevel` and `LogonId` for every new process.
- **Detection:** a Sigma sketch for the classic service-binary-path tampering. SigmaHQ has
  maintained versions (search for `sc config binpath` on [sigmahq.io](https://sigmahq.io/)).

    ```yaml
    title: Service ImagePath changed to a user-writable location (lab sketch)
    logsource: { product: windows, category: registry_set }   # Sysmon 13
    detection:
      selection:
        TargetObject|startswith: 'HKLM\System\CurrentControlSet\Services\'
        TargetObject|endswith: '\ImagePath'
        Details|contains: ['\Users\', '\ProgramData\', '\Temp\', '\Public\']
      condition: selection
    level: high
    ```

- **Prevention / hardening:**
    - Least privilege: remove users from local Administrators, and keep Backup/Server/Print
      Operators empty on DCs.
    - Run services as virtual accounts or gMSAs, not LocalSystem or a domain user with a password.
    - Audit service, binary and folder DACLs (`accesschk`, [PrivescCheck](https://github.com/itm4n/PrivescCheck)),
      and quote every `ImagePath` that contains spaces.
    - Set `WDigest\UseLogonCredential=0` (the default since 8.1/2012 R2) and alert if it changes.
    - Keep UAC at its default or higher. It isn't a boundary, but turning it off makes things easier for attackers.
- **D3FEND:** User Account Permissions (D3-UAP), System Configuration Permissions (D3-SCP),
  Service Binary Verification (D3-SBV). See [d3fend.mitre.org](https://d3fend.mitre.org/).

## Lab it
1. **Lab:** your [home lab](../lab/hypervisor-and-network.md) Windows VM with Sysmon (config from
   the [SIEM stack](../lab/siem-stack.md)) and [Sysinternals](https://learn.microsoft.com/en-us/sysinternals/).
2. **Explore:** run `whoami /all` in a normal prompt and in an elevated prompt, and compare the
   integrity label and privileges. Open Process Explorer and compare the tokens of `explorer.exe`,
   a `svchost.exe` and `lsass.exe` (you'll be refused, and that's the lesson).
3. **Create a misconfiguration:** make a test service (`sc.exe create LabSvc binPath= "C:\Lab\svc.exe"`
   pointing at a copy of `notepad.exe`) and grant `Users` write access to `C:\Lab`. Find it with
   `accesschk` as a normal user.
4. **Detection side:** change the service's `ImagePath` and find the Sysmon 13 event and the 7045
   from the creation. Fix the DACL, delete the service, and confirm 4697/7045 and the deletion are in the logs.

## Check yourself
1. Which two tokens does an admin user get at logon, and what separates them?
2. What is the difference between a NULL DACL and an empty DACL?
3. Why does `SeImpersonatePrivilege` on an IIS app pool account matter so much?
4. A service has a safe binary DACL but a writable service object DACL. Why is it still exploitable?
5. Which registry value makes LSASS keep plaintext passwords, and which event would show it being set?

## Go deeper
- [Access tokens](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens) and
  [privilege constants](https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants) on Microsoft Learn.
- [How UAC works](https://learn.microsoft.com/en-us/windows/security/identity-protection/user-account-control/how-user-account-control-works).
- [Sysinternals](https://learn.microsoft.com/en-us/sysinternals/): Process Explorer, AccessChk, Autoruns.
- [OpenSecurityTraining2](https://ost2.fyi/): free Windows internals and security courses.
- [ired.team](https://www.ired.team/): token manipulation explained step by step.
- Next: [event logs](event-logs.md) · [privilege escalation](privilege-escalation.md) · [credential storage](credential-storage.md)
