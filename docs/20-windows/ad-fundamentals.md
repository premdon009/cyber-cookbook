# Active Directory fundamentals: domains, trusts, GPO, ACLs

**Level:** L2 · **Platforms:** Windows (queried from Linux too) · **ATT&CK:** [T1087.002](https://attack.mitre.org/techniques/T1087/002/), [T1069.002](https://attack.mitre.org/techniques/T1069/002/), [T1482](https://attack.mitre.org/techniques/T1482/), [T1615](https://attack.mitre.org/techniques/T1615/), [T1484.001](https://attack.mitre.org/techniques/T1484/001/) · **Lab:** GOAD

## What & why
Active Directory (AD) is the identity and policy system behind almost every corporate Windows
network: it holds the users, computers and groups, decides who can log on where, and pushes
configuration to every machine. That makes it the **centre of gravity** in Windows attacks. Once
an attacker controls AD, they control everything joined to it, which is why ransomware crews aim
for "Domain Admin" before they deploy. It's also mostly a **configuration problem**: years of
delegated rights, stale accounts and nested groups create paths that nobody designed. This note
explains the objects and mechanisms, which the next three notes ([Kerberos & NTLM](kerberos-ntlm.md),
[AD attacks](ad-attacks.md), [AD hardening](ad-hardening.md)) build on. L2 material.

## How it works

**Structure.** A **forest** is the security boundary. It holds one or more **domains** (each one a
replication and admin unit with its own DCs), arranged in trees. Inside a domain, **OUs**
(organisational units) hold objects and are where you link policy and delegate admin rights.
**Domain controllers (DCs)** hold a writable copy of the directory (`NTDS.dit`) and answer
Kerberos, LDAP and DNS. Clients find DCs through DNS SRV records (`_ldap._tcp.dc._msdcs.<domain>`).

**Objects.** Users; **computers** (a machine account `NAME$` with its own password, rotated every
30 days); **groups**, with a scope (domain local, global, universal) and a type (security,
distribution); **service accounts**, ideally gMSAs. Any account with a `servicePrincipalName`
(SPN) can receive Kerberos service tickets, which matters for [Kerberoasting](ad-attacks.md).

**Trusts** let users from one domain use resources in another. Domains in one forest trust each
other two-way and transitively. Forest trusts and external trusts are configured explicitly,
with a direction, **SID filtering** and optional **selective authentication**.

**Group Policy.** A GPO is two halves: a container object in AD (`groupPolicyContainer`) and
files in `\\<domain>\SYSVOL\<domain>\Policies\{GUID}\`. GPOs are linked to sites, domains or OUs
and applied in **LSDOU** order (local, site, domain, OU; later ones win unless a link is
*enforced*). Clients refresh every 90 minutes (±30), and DCs every 5. Whoever can edit a GPO can
run code on every computer it applies to ([T1484.001](https://attack.mitre.org/techniques/T1484/001/)).

**ACLs on AD objects.** Every object has a security descriptor ([internals](internals-tokens-services-registry.md)),
and the rights that matter for attacks are:

| Right on an object | What it lets the holder do |
|---|---|
| `GenericAll` | Anything: reset the password, add members, write any attribute |
| `GenericWrite` / `WriteProperty` | Write attributes, e.g. `servicePrincipalName`, `msDS-KeyCredentialLink`, `member` |
| `WriteDacl` / `WriteOwner` | Rewrite the ACL (grant yourself `GenericAll`) / take ownership, then do so |
| `User-Force-Change-Password` | Reset the password without knowing the old one |
| `DS-Replication-Get-Changes(-All)` on the domain | Replicate secrets: **DCSync** |
| `AllowedToAct` (`msDS-AllowedToActOnBehalfOfOtherIdentity`) | Resource-based constrained delegation to this computer |

**AdminSDHolder** is a template ACL. Every 60 minutes the `SDProp` process stamps it onto members
of protected groups (Domain Admins, Administrators, Account Operators…) and sets `adminCount=1`.
A backdoor ACE added to AdminSDHolder therefore reappears on every privileged account.

**Privileged groups** (all Tier 0): Enterprise Admins, Domain Admins, Schema Admins,
Administrators, plus the "operators" groups (Account, Backup, Server, Print) and **DnsAdmins**,
which have historically led to DC compromise. Members of **Key Admins** and **Cert Publishers**,
and the ADCS servers themselves, belong there too ([AD attacks](ad-attacks.md)).

```mermaid
flowchart TB
  subgraph F1["Forest: sevenkingdoms.local"]
    R[sevenkingdoms.local<br/>DC: kingslanding] <-->|parent-child<br/>two-way transitive| N[north.sevenkingdoms.local<br/>DC: winterfell]
  end
  subgraph F2["Forest: essos.local"]
    E[essos.local<br/>DC: meereen]
  end
  R <-->|forest trust<br/>SID filtering| E
```

That is GOAD's layout ([AD lab](../lab/ad-lab.md)): two forests, a child domain and a forest
trust, which is enough to practise every trust scenario.

Ports to know: 53 DNS, **88** Kerberos, 135 + dynamic RPC, **389/636** LDAP/LDAPS,
**445** SMB, 464 kpasswd, 3268/3269 global catalog, 5985/5986 WinRM, 9389 AD Web Services.

## Linux / Windows

=== "Windows"

    ```powershell
    # RSAT ActiveDirectory module (Add-WindowsCapability -Online -Name Rsat.ActiveDirectory*)
    Get-ADForest; Get-ADDomain | Select-Object DNSRoot, DomainMode, PDCEmulator
    Get-ADTrust -Filter * | Select-Object Name, Direction, TrustType, SIDFilteringQuarantined
    nltest /dclist:$env:USERDNSDOMAIN; nltest /domain_trusts /all_trusts

    # Who is privileged? (recursive membership catches nesting)
    Get-ADGroupMember 'Domain Admins' -Recursive | Select-Object SamAccountName, objectClass
    Get-ADObject -LDAPFilter '(adminCount=1)' | Select-Object Name, ObjectClass

    # Accounts with SPNs (Kerberoastable if they are users)
    Get-ADUser -Filter 'ServicePrincipalName -like "*"' -Properties ServicePrincipalName, PasswordLastSet |
      Select-Object SamAccountName, PasswordLastSet, ServicePrincipalName

    # Can any user join machines? (default 10; should be 0)
    (Get-ADDomain | Get-ADObject -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota'

    # GPOs, where they link, and what applies to me
    Get-GPO -All | Select-Object DisplayName, ModificationTime
    Get-GPInheritance -Target (Get-ADDomain).DistinguishedName
    gpresult /h gp.html

    # Who has rights on an object (the domain head here)
    (Get-Acl "AD:$((Get-ADDomain).DistinguishedName)").Access |
      Where-Object { $_.ActiveDirectoryRights -match 'GenericAll|WriteDacl|ExtendedRight' } |
      Select-Object IdentityReference, ActiveDirectoryRights, ObjectType
    ```

=== "Linux"

    ```bash
    # Plain LDAP works from any OS with a valid domain user (most of AD is readable by default)
    ldapsearch -H ldap://dc01.lab.local -x -D 'user@lab.local' -W -b 'DC=lab,DC=local' \
      '(&(objectClass=user)(servicePrincipalName=*))' sAMAccountName servicePrincipalName
    dig +short SRV _ldap._tcp.dc._msdcs.lab.local    # find the DCs
    ```

    [BloodHound.py](https://github.com/dirkjanm/BloodHound.py) collects the same data for
    [BloodHound CE](https://bloodhound.specterops.io/) from Linux.

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first.

- **Any domain user can read most of AD** over LDAP: users, groups, SPNs, ACLs, GPO links, trusts.
  Enumeration ([T1087.002](https://attack.mitre.org/techniques/T1087/002/),
  [T1069.002](https://attack.mitre.org/techniques/T1069/002/), [T1482](https://attack.mitre.org/techniques/T1482/),
  [T1615](https://attack.mitre.org/techniques/T1615/)) is therefore the first step after getting
  any credential, and it looks like normal traffic.
- **BloodHound** turns that data into a graph and finds the shortest path from "user I have" to
  "Domain Admins" across group membership, ACLs, sessions and delegation. The paths it finds are
  the subject of [AD attacks](ad-attacks.md).
- Things attackers look for here: a non-zero `MachineAccountQuota` (the default is 10), old
  passwords on SPN accounts, `adminCount=1` accounts that are no longer admins, GPOs editable
  by non-admins, and trusts without SID filtering.

## Blue view
- **Artifacts:**
    - **4728 / 4732 / 4756**: members added to global/local/universal security groups. **4729/4733/4757**: removed.
    - **5136**: directory object modified (attribute-level, including ACL changes as `nTSecurityDescriptor`
      and GPO changes on `groupPolicyContainer`). **5137 / 5141**: created / deleted.
    - **4662**: an operation on an object, when the object has a SACL (needed for sensitive reads and DCSync).
    - **4739**: domain policy changed. **4706 / 4707**: trust created / removed.
    - Directory Service log **1644**: expensive or inefficient LDAP searches, once field engineering logging is on.
- **Detection:** SigmaHQ has privileged-group-change and AdminSDHolder-modification rules. A sketch:

    ```yaml
    title: Member added to a Tier 0 group (lab sketch)
    logsource: { product: windows, service: security }
    detection:
      selection:
        EventID: [4728, 4732, 4756]
        TargetUserName: ['Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators',
                         'Account Operators', 'Backup Operators', 'Server Operators', 'DnsAdmins']
      condition: selection
    level: high
    ```

- **Prevention / hardening:**
    - Keep Tier 0 groups small and the operators groups **empty**. Review `adminCount=1` objects.
    - Set `ms-DS-MachineAccountQuota` to **0** and delegate computer joins to a specific group.
    - Audit ACLs with [PingCastle](https://www.pingcastle.com/) and BloodHound CE on a schedule, and fix the shortest paths first.
    - Restrict who can create or link GPOs, and watch SYSVOL for changes.
    - Enable SID filtering and selective authentication on external and forest trusts.
    - Turn on the DC audit subcategories from [event logs](event-logs.md) (Directory Service Changes, Access).
- **D3FEND:** Domain Account Monitoring (D3-DAM), User Account Permissions (D3-UAP), Access Modeling (D3-AM).

## Lab it
1. **Lab:** [GOAD](https://orange-cyberdefense.github.io/GOAD/), built as described in the
   [AD lab](../lab/ad-lab.md) page, with Sysmon and Wazuh on the DCs. Snapshot it as `goad-clean`.
2. **Map it:** with one low-privileged GOAD user, run the commands above and draw the forests,
   trusts, Tier 0 groups and SPN accounts. Compare your drawing with GOAD's documentation.
3. **Graph it:** collect with SharpHound or BloodHound.py, import into BloodHound CE, and list the
   shortest paths to Domain Admins in each domain.
4. **Detection side:** run a [PingCastle](https://www.pingcastle.com/) health check on each
   domain. Add a user to a privileged group and remove them again, then find 4728/4729 and 5136 in your SIEM.

## Check yourself
1. Why is the forest, and not the domain, the security boundary?
2. What are the two halves of a GPO, and where does each one live?
3. Which AD right on the domain object allows DCSync?
4. What does AdminSDHolder do, and why does a change to it matter so much?
5. Why should `ms-DS-MachineAccountQuota` be 0?

## Go deeper
- [Microsoft - Best practices for securing Active Directory](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory).
- [Active Directory Security (adsecurity.org)](https://adsecurity.org/): the classic reference for AD security internals.
- [The Hacker Recipes](https://www.thehacker.recipes/): AD section, with every object and right explained.
- [Orange Cyberdefense mindmaps](https://orange-cyberdefense.github.io/ocd-mindmaps/): the AD pentest mindmap.
- [BloodHound CE](https://bloodhound.specterops.io/): the docs explain every edge type.
- Next: [Kerberos & NTLM](kerberos-ntlm.md) · [AD attacks](ad-attacks.md) · [AD hardening](ad-hardening.md)
