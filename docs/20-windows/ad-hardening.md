# AD hardening: tiering, LAPS, Protected Users, ADCS hygiene

**Level:** L3 · **Platforms:** Windows (audited from Linux too) · **ATT&CK (what it defends against):** [T1558](https://attack.mitre.org/techniques/T1558/), [T1550.002](https://attack.mitre.org/techniques/T1550/002/), [T1003.006](https://attack.mitre.org/techniques/T1003/006/), [T1649](https://attack.mitre.org/techniques/T1649/), [T1078.002](https://attack.mitre.org/techniques/T1078/002/) · **Lab:** GOAD

## What & why
Every attack in [AD attacks](ad-attacks.md) and [lateral movement](lateral-movement.md) works
because of a configuration choice that can be changed: admin credentials on workstations, one
shared local admin password, weak service account passwords, legacy protocols left on, certificate
templates nobody reviewed. Hardening AD means **closing whole classes of path, not chasing tools**.
The order matters, because some fixes (tiering, LAPS) remove many paths at once and others
(disabling RC4) break old applications if you don't audit first. This note is the defender's half
of the AD notes. It's L3 because each change has trade-offs that you have to test before you roll
it out.

## How it works

**The tier model** (Microsoft now calls it the *enterprise access model*, with a control plane,
management plane, and data/workload plane; "tiers" is still the common shorthand):

```mermaid
flowchart TB
  T0["Tier 0: control plane<br/>DCs, ADCS, AD Connect, ADFS, PAWs for T0 admins<br/>Domain/Enterprise Admins"]
  T1["Tier 1: servers & apps<br/>server admins"]
  T2["Tier 2: workstations & users<br/>helpdesk"]
  T0 -->|administers| T1 -->|administers| T2
  T2 -.->|"credentials must never flow up:<br/>a T0 account never logs on to T1/T2"| T0
```

The rule is **a higher-tier credential never touches a lower-tier machine**. If a Domain Admin
never logs on to a workstation, then dumping that workstation's LSASS can't yield Domain Admin.
Enforce it with "Deny log on" user rights in GPO, or with **Authentication Policies and Silos**.
Tier 0 admins work from **PAWs** (privileged access workstations) that do nothing else.

**What each control closes:**

| Control | What it closes | Watch out for |
|---|---|---|
| **Tiering + PAWs** | Credential theft from low-tier hosts leading to Domain Admin | Process and culture; start with Tier 0 only |
| **Windows LAPS** | One local admin password reused across every host ([lateral movement](lateral-movement.md)) | Who can *read* the password attribute is now Tier-relevant |
| **Protected Users** group | NTLM, RC4/DES pre-auth, delegation and credential caching for its members; TGT lifetime 4 h | Members can't use NTLM at all; never add service or computer accounts |
| **"Account is sensitive and cannot be delegated"** | Delegation abuse of admin accounts | Set it on every privileged account |
| **gMSAs** for services | Kerberoasting (240-char managed password, rotated every 30 days) | The app must support gMSA; restrict `PrincipalsAllowedToRetrieveManagedPassword` |
| **krbtgt reset (twice)** | Golden tickets forged with an old krbtgt key | Wait for replication and the max ticket lifetime (10 h default) between the two resets |
| **NTLMv1 off, then NTLM restricted** | Downgrade and cracking, relay | Audit with NTLM Operational events before you block |
| **RC4 off for Kerberos** | Cheap Kerberoasting and RC4-based forged tickets | Old apps and keytabs; audit 4768/4769 `TicketEncryptionType` first |
| **SMB signing, LDAP signing + channel binding, EPA on HTTP services** | NTLM relay ([Kerberos & NTLM](kerberos-ntlm.md)) | Non-Windows clients and old appliances |
| **`ms-DS-MachineAccountQuota` = 0** | RBCD and other machine-account tricks by any user | Delegate joins to a named group |
| **ADCS hygiene** | ESC1–ESC8 ([AD attacks](ad-attacks.md)) | Inventory templates first; certificates already issued stay valid |
| **Print Spooler off on DCs** | Coercion of DC authentication, PrintNightmare-class bugs | Only DCs that are print servers need it (they shouldn't be) |
| **Security baselines** | Dozens of OS-level defaults at once | Test on a pilot OU before you link at the domain |

## Linux / Windows

=== "Windows"

    ```powershell
    # --- Windows LAPS (built into current Windows; schema update once per forest) ---
    Update-LapsADSchema
    Set-LapsADComputerSelfPermission -Identity 'OU=Workstations,DC=lab,DC=local'
    # then GPO: Computer > Admin Templates > System > LAPS (backup directory = AD, complexity, age)
    Get-LapsADPassword -Identity WS01 -AsPlainText              # as an authorised reader
    Find-LapsADExtendedRights -Identity 'OU=Workstations,DC=lab,DC=local'   # who can read them?

    # --- Protected Users and delegation flags on privileged accounts ---
    Add-ADGroupMember 'Protected Users' -Members t0-alice
    Get-ADUser -LDAPFilter '(adminCount=1)' -Properties AccountNotDelegated |
      Where-Object { -not $_.AccountNotDelegated } | Select-Object SamAccountName
    Set-ADUser t0-alice -AccountNotDelegated $true

    # Unconstrained delegation outside DCs should be empty
    Get-ADComputer -Filter 'TrustedForDelegation -eq $true -and PrimaryGroupID -ne 516' | Select-Object Name

    # --- gMSA instead of a password-in-a-spreadsheet service account ---
    Add-KdsRootKey -EffectiveImmediately            # once per forest; takes effect after replication
    New-ADServiceAccount svc-sql -DNSHostName svc-sql.lab.local -PrincipalsAllowedToRetrieveManagedPassword 'SQL-Servers'
    Install-ADServiceAccount svc-sql; Test-ADServiceAccount svc-sql   # on the SQL host

    # --- Machine account quota and krbtgt age ---
    Set-ADDomain -Identity lab.local -Replace @{'ms-DS-MachineAccountQuota'=0}
    Get-ADUser krbtgt -Properties PasswordLastSet | Select-Object PasswordLastSet

    # --- Legacy protocol state on a DC ---
    Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa -Name LmCompatibilityLevel -ErrorAction SilentlyContinue  # want 5
    Get-SmbServerConfiguration | Select-Object RequireSecuritySignature, EnableSMB1Protocol
    Get-Service Spooler | Select-Object Status, StartType

    # --- Audit tools ---
    .\PingCastle.exe --healthcheck --server lab.local    # scored report of AD risks
    Invoke-Locksmith -Mode 0                             # ADCS misconfigurations (Locksmith module)
    ```

=== "Linux"

    ```bash
    # Verify the result from an attacker's point of view (any domain user)
    ldapsearch -H ldap://dc01.lab.local -x -D 'user@lab.local' -W -b 'DC=lab,DC=local' -s base ms-DS-MachineAccountQuota
    certipy find -u user@lab.local -p '...' -dc-ip 10.0.0.10 -vulnerable -stdout   # should list nothing
    bloodhound-python -u user -p '...' -d lab.local -ns 10.0.0.10 -c All           # re-graph after each fix
    ```

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first.

- Hardening is tested by **re-running the attacks**: after each change, repeat the matching
  [AD attacks](ad-attacks.md) step in GOAD and confirm it fails, and that it fails for the reason you expect.
- Attackers go for what hardening usually **misses**: LAPS password readers who are themselves
  low-tier, a forgotten unconstrained-delegation server, a template that was fixed while its old
  certificates are still valid, a Tier 0 account that logs on to one jump box everyone uses,
  service accounts excluded from Protected Users with old RC4 passwords.
- BloodHound CE re-run after hardening is the honest scorecard: count paths to Tier 0 before and after.

## Blue view
- **Artifacts:**
    - LAPS: `Microsoft-Windows-LAPS/Operational` on the client (password updates and failures).
      Reads of the password attribute show as 4662 when the SACL is set.
    - Protected Users and authentication policies: `Microsoft-Windows-Authentication/ProtectedUserFailures-DomainController`
      and `AuthenticationPolicyFailures-DomainController` on DCs (enable them).
    - NTLM auditing: `Microsoft-Windows-NTLM/Operational` (8001–8004) once "Restrict NTLM: Audit…" is set.
    - LDAP: Directory Service **2887** (daily count of unsigned binds) and **2889** (each one, with
      the client IP, at diagnostic level 2). **3039** for binds without channel binding.
    - Kerberos encryption: 4768/4769 `TicketEncryptionType` 0x17 = RC4.
    - 4738/5136 when someone clears `AccountNotDelegated` or edits delegation attributes.
- **Detection:** alert on anyone **undoing** hardening. A sketch:

    ```yaml
    title: Delegation or machine account quota changed (lab sketch)
    logsource: { product: windows, service: security }
    detection:
      selection:
        EventID: 5136
        AttributeLDAPDisplayName:
          - 'msDS-AllowedToDelegateTo'
          - 'msDS-AllowedToActOnBehalfOfOtherIdentity'
          - 'userAccountControl'
          - 'ms-DS-MachineAccountQuota'
      condition: selection
    falsepositives: [planned changes by Tier 0 admins; correlate with change tickets]
    level: medium
    ```

- **Prevention, in a sensible order:**
    1. **Visibility first**: audit policy on DCs ([event logs](event-logs.md)), [Sysmon](sysmon.md), a PingCastle baseline.
    2. **Quick wins**: MachineAccountQuota 0, Spooler off on DCs, empty operators groups, remove
       unconstrained delegation, fix Locksmith's ADCS findings, set `AccountNotDelegated` on admins.
    3. **Credentials**: Windows LAPS everywhere, gMSAs for services, long random passwords on any
       remaining SPN accounts, krbtgt reset twice (then on a schedule).
    4. **Protocols**: NTLMv1 off (LmCompatibilityLevel 5), SMB signing required, LDAP signing and
       channel binding required, EPA on ADCS web enrollment (or turn web enrollment off). Audit,
       then enforce; then move to RC4 off and NTLM restricted.
    5. **Tiering**: Tier 0 admins on PAWs, separate admin accounts, deny-logon rights, then
       Protected Users for every human admin account.
    6. **Baselines**: Microsoft's security baselines from the
       [Security Compliance Toolkit](https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/windows-security-configuration-framework/security-compliance-toolkit-10),
       compared against current GPOs with Policy Analyzer.
    7. **Recovery**: an offline, tested AD backup (forest recovery is the plan for the worst day).
- **D3FEND:** Credential Hardening (D3-CH), Credential Rotation (D3-CRO), User Account Permissions (D3-UAP),
  Strong Password Policy (D3-SPP), Multi-factor Authentication (D3-MFA), Domain Account Monitoring (D3-DAM).

## Lab it
1. **Lab:** [GOAD](https://orange-cyberdefense.github.io/GOAD/) from the `goad-clean` snapshot ([AD lab](../lab/ad-lab.md)).
2. **Baseline:** run PingCastle, Locksmith and a BloodHound CE collection. Save the score, the ADCS
   findings, and the number of shortest paths to Domain Admins.
3. **Harden in order:** apply steps 2–4 of the list above in one domain (e.g. `north`). Keep a
   change log, and record which lab services broke and how you fixed them.
4. **Re-attack:** repeat Kerberoasting, the ESC1 request, NTLM relay to LDAP and pass-the-hash
   with a local admin from [AD attacks](ad-attacks.md) and [lateral movement](lateral-movement.md).
   For each one, note *fails / still works* and which control stopped it.
5. **Rescore:** rerun all three tools and compare with step 2. Snapshot as `goad-hardened`.

## Check yourself
1. State the tier model's one rule. Which attack does it stop?
2. What do members of Protected Users lose, and why should a service account never be added?
3. Why must krbtgt be reset twice, and why wait between the two resets?
4. Which events let you find out who still uses unsigned LDAP binds before you enforce signing?
5. Fixing an ESC1 template leaves one risk behind. What is it, and how do you deal with it?

## Go deeper
- [Microsoft - Privileged access strategy](https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model): the enterprise access model and PAWs.
- [Microsoft - Best practices for securing Active Directory](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory).
- [Microsoft - Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview).
- [PingCastle](https://www.pingcastle.com/) · [Locksmith](https://github.com/jakehildreth/Locksmith) · [BloodHound CE](https://bloodhound.specterops.io/).
- [Certified Pre-Owned](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf): the ADCS paper, with a defensive section for each ESC.
- [Active Directory Security (adsecurity.org)](https://adsecurity.org/): years of hardening write-ups.
- Next: [forensics artifacts](forensics-artifacts.md) · case studies such as Zerologon and Certifried in [case studies](../90-case-studies/index.md).
