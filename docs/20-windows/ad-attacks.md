# AD attacks: Kerberoasting, AS-REP, delegation, ACL abuse, ADCS

**Level:** L3 · **Platforms:** Windows / AD · **ATT&CK:** [T1558.003](https://attack.mitre.org/techniques/T1558/003/), [T1558.004](https://attack.mitre.org/techniques/T1558/004/), [T1649](https://attack.mitre.org/techniques/T1649/), [T1003.006](https://attack.mitre.org/techniques/T1003/006/), [T1484.001](https://attack.mitre.org/techniques/T1484/001/), [T1098](https://attack.mitre.org/techniques/T1098/) · **Lab:** GOAD

## What & why
Most AD compromises don't involve an exploit. They chain together **legitimate features that are
configured badly**: a service account with a weak password, a helpdesk group with rights it
shouldn't have, a certificate template anyone can abuse, a server trusted for delegation. Each
step is small and often looks like normal traffic. This note catalogues the main classes. For
each one it covers what the attacker needs, what they get, the event it leaves and the fix, so
you can run every one in GOAD and then close it. L3 material. It assumes
[AD fundamentals](ad-fundamentals.md) and [Kerberos & NTLM](kerberos-ntlm.md).

## How it works
A typical path, as BloodHound would draw it:

```mermaid
flowchart LR
  A[Phished user<br/>alice] -->|Kerberoast svc_sql<br/>weak password| B[svc_sql]
  B -->|member of| C[IT-Helpdesk]
  C -->|GenericAll on| D[srv-admins group]
  D -->|AdminTo| E[FILE01]
  E -->|DA session on host:<br/>credential theft| F[Domain Admin]
  F -->|DCSync| G[All hashes incl. krbtgt]
```

| Attack | Attacker needs | Gets | Main evidence | Fix |
|---|---|---|---|---|
| **Password spraying** ([T1110.003](https://attack.mitre.org/techniques/T1110/003/)) | Network access, a user list | Accounts with common passwords | Many **4771** (0x18) / **4625** across users from one source | Banned-password list, MFA, smart lockout |
| **Kerberoasting** ([T1558.003](https://attack.mitre.org/techniques/T1558/003/)) | Any domain user | Offline crack of an SPN account's password | **4769** with RC4 (0x17), many SPNs from one client | gMSA or 25+ char random passwords, AES only |
| **AS-REP roasting** ([T1558.004](https://attack.mitre.org/techniques/T1558/004/)) | Network access (+ username) | Offline crack of no-preauth accounts | **4768** with `PreAuthType 0` | Require pre-auth on every account |
| **Unconstrained delegation** | Admin on a host with `TrustedForDelegation` | TGTs of anyone who authenticates to it. Coerce a DC ([T1187](https://attack.mitre.org/techniques/T1187/)) and you get the DC's TGT | 4624 from a **DC machine account** to a non-DC; coercion RPC | No unconstrained delegation except DCs; admins in Protected Users / "sensitive and cannot be delegated" |
| **Constrained delegation** (S4U2Self/S4U2Proxy) | The delegating account's credentials | Impersonate *any* user to the listed SPNs (the service name part can often be swapped) | 4769 with S4U / `TransitedServices` | Same as above; review `msDS-AllowedToDelegateTo` |
| **Resource-based constrained delegation (RBCD)** | Write access to a computer's `msDS-AllowedToActOnBehalfOfOtherIdentity` + any account with an SPN (often a new machine account, thanks to `MachineAccountQuota`) | Admin on that computer | **5136** on that attribute; **4741** computer created | `MachineAccountQuota = 0`; fix the write ACL |
| **ACL abuse** ([T1098](https://attack.mitre.org/techniques/T1098/)) | An edge like `GenericAll`, `GenericWrite`, `WriteDacl`, `ForceChangePassword`, `AddMember` | Password reset, group membership, **targeted Kerberoasting** (write an SPN), **shadow credentials** (write `msDS-KeyCredentialLink`) | **4724** reset, **4728/4732/4756**, **5136** on `servicePrincipalName` / `msDS-KeyCredentialLink` / `nTSecurityDescriptor` | Remove the edge; tiered admin; BloodHound reviews |
| **GPO abuse** ([T1484.001](https://attack.mitre.org/techniques/T1484/001/)) | Edit rights on a GPO | Code execution on every computer it applies to | **5136** on `groupPolicyContainer`, **5145** writes under SYSVOL | Restrict GPO edit/link rights to Tier 0 |
| **ADCS abuse** ([T1649](https://attack.mitre.org/techniques/T1649/)) | Varies by ESC (below); often just a domain user | A certificate that authenticates as someone else, including a DA, **valid until it expires**, even after password resets | **4886/4887** with a subject/SAN that doesn't match the requester; **4768** with `PreAuthType 16` (PKINIT) | Fix the template/CA; Locksmith; strong certificate mapping |
| **DCSync** ([T1003.006](https://attack.mitre.org/techniques/T1003/006/)) | Replication rights (DA, or a delegated ACE) | Every hash, including `krbtgt` | **4662** with the replication GUIDs from a **non-DC** account | Only DCs replicate; alert on any other source |
| **Golden / silver ticket** ([T1558.001](https://attack.mitre.org/techniques/T1558/001/), [T1558.002](https://attack.mitre.org/techniques/T1558/002/)) | The `krbtgt` key / a service key | Forged tickets as anyone, for as long as the key is valid | Service tickets (4769) with no matching TGT (4768); odd lifetimes; unknown accounts in 4624 | Rotate `krbtgt` **twice**; PAC validation; patch |
| **Trust abuse** ([T1134.005](https://attack.mitre.org/techniques/T1134/005/)) | Domain Admin in a *child* domain | Enterprise Admin via extra SIDs in a forged ticket (no SID filtering *inside* a forest) | Tickets carrying Enterprise Admins' SID from a child domain | Treat the whole forest as one boundary; SID filtering on external trusts |

**ADCS in one paragraph.** Active Directory Certificate Services issues certificates, and a
certificate with the *Client Authentication* EKU can be used to log on with Kerberos (PKINIT).
SpecterOps' [Certified Pre-Owned](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)
named the misconfiguration classes **ESC1–ESC8**, and later research extended the list (ESC9 onward).

| ESC | Misconfiguration |
|---|---|
| 1 | Template lets the **enrollee supply the subject/SAN**, has an auth EKU, and low-privileged users can enrol |
| 2 / 3 | "Any purpose" or no EKU / **enrollment agent** templates open to low-privileged users |
| 4 | Low-privileged users can **edit a template's ACL or settings** (then make it ESC1) |
| 5 | Weak ACLs on other PKI objects (the CA computer, containers in the Configuration partition) |
| 6 | The CA has `EDITF_ATTRIBUTESUBJECTALTNAME2`, so *any* request may carry a SAN |
| 7 | Low-privileged users hold **ManageCA / ManageCertificates** on the CA |
| 8 | **NTLM relay** to HTTP web enrollment (no EPA), usually after coercing a DC |

## Linux / Windows

=== "Windows"

    ```powershell
    # Delegation inventory
    Get-ADComputer -Filter 'TrustedForDelegation -eq $true' | Select-Object Name          # unconstrained (DCs expected)
    Get-ADObject -Filter 'msDS-AllowedToDelegateTo -like "*"' -Properties msDS-AllowedToDelegateTo |
      Select-Object Name, msDS-AllowedToDelegateTo                                           # constrained
    Get-ADComputer -Filter * -Properties msDS-AllowedToActOnBehalfOfOtherIdentity |
      Where-Object 'msDS-AllowedToActOnBehalfOfOtherIdentity' | Select-Object Name           # RBCD set

    # Who can DCSync? (anyone listed who isn't a DC/admin group is a finding)
    $dn = (Get-ADDomain).DistinguishedName
    (Get-Acl "AD:$dn").Access | Where-Object { $_.ObjectType -in
      '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2','1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' } |
      Select-Object IdentityReference, ObjectType

    # Accounts that can't be delegated (should include every admin)
    Get-ADUser -Filter 'AccountNotDelegated -eq $true' | Select-Object SamAccountName

    # ADCS audit: Locksmith finds ESC1-class issues and can print fixes
    Import-Module Locksmith; Invoke-Locksmith -Mode 0
    ```

=== "Linux"

    ```bash
    # ADCS audit from Linux with a low-priv user (read-only enumeration)
    certipy find -u alice@lab.local -p '<password>' -dc-ip 192.168.56.10 -vulnerable -stdout
    # Collect for BloodHound CE
    bloodhound-python -u alice -p '<password>' -d lab.local -ns 192.168.56.10 -c All --zip
    ```

    [Certipy](https://github.com/ly4k/Certipy), [BloodHound CE](https://bloodhound.specterops.io/) and
    [Impacket](https://github.com/fortra/impacket) are the standard Linux-side toolset. Read their
    docs for each attack's mechanics.

## Red view
Only in GOAD or a lab you own; read [Ethics & legal](../ethics-and-legal.md) first.

- **Order of operations**: enumerate everything (BloodHound, Certipy `find`), then take the
  *cheapest* edge. Roasting and spraying need nothing but a user. ADCS ESC1/ESC8 and ACL edges
  often lead straight to Domain Admin.
- **Tooling**: Rubeus (Windows) and Impacket (Linux) for Kerberos (roasting, S4U, ticket
  handling), Certipy for ADCS, Impacket's `ntlmrelayx` plus a coercion tool for relays, and
  BloodHound for paths. This cookbook points to their documentation and doesn't reproduce attack
  command lines. GOAD's own write-ups walk through each one in the lab.
- **Persistence at domain level** is what makes AD incidents expensive: golden tickets, ADCS
  certificates (they survive password changes), a backdoor ACE on AdminSDHolder or the domain
  head (DCSync rights), shadow credentials, a rogue GPO. Recovery has to look for all of them.
- Famous examples, covered later as [case studies](../90-case-studies/index.md): Zerologon,
  PetitPotam → ADCS (ESC8), Certifried (CVE-2022-26923), noPac.

## Blue view
- **Artifacts:** the table's "main evidence" column. Prerequisites: Kerberos and Directory Service
  auditing on all DCs, SACLs for 4662 on the domain head, and **CA auditing** turned on
  (`certutil -setreg CA\AuditFilter 127` plus "Audit Certification Services") for 4886/4887.
- **Detection:** SigmaHQ has DCSync, Kerberoasting, AS-REP, RBCD-attribute and ADCS rules. Sketches:

    ```yaml
    title: DCSync from a non-DC account (lab sketch)
    logsource: { product: windows, service: security }
    detection:
      selection:
        EventID: 4662
        Properties|contains: ['1131f6aa-9c07-11d1-f79f-00c04fc2dcd2', '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2']
      filter_dcs:
        SubjectUserName|endswith: '$'        # tune: list your DC machine accounts explicitly
      condition: selection and not filter_dcs
    level: critical
    ---
    title: Delegation or key-credential attribute written (lab sketch)
    logsource: { product: windows, service: security }
    detection:
      selection:
        EventID: 5136
        AttributeLDAPDisplayName: ['msDS-AllowedToActOnBehalfOfOtherIdentity', 'msDS-KeyCredentialLink',
                                   'msDS-AllowedToDelegateTo', 'servicePrincipalName']
      condition: selection
    level: high
    ```

    **Deception works well in AD**: a honeypot user with an SPN and an attractive name, which
    nothing legitimate ever requests. Any 4769 for it is an attack.
- **Prevention / hardening:** each row's fix column, collected in [AD hardening](ad-hardening.md).
  Run [PingCastle](https://www.pingcastle.com/), [Locksmith](https://github.com/jakehildreth/Locksmith)
  and BloodHound CE regularly and work through the shortest paths to Tier 0.
- **D3FEND:** Domain Account Monitoring (D3-DAM), Access Modeling (D3-AM), Credential Rotation
  (D3-CRO), Authentication Event Thresholding (D3-ANET).

## Lab it
1. **Lab:** [GOAD](https://orange-cyberdefense.github.io/GOAD/) ([AD lab](../lab/ad-lab.md)),
   reverted to `goad-clean`, with DC auditing, CA auditing and your SIEM running.
2. **Map:** run BloodHound CE collection, Certipy `find -vulnerable` and Locksmith. List which of
   the table's attacks GOAD makes possible, and in which domain.
3. **Attack side:** work through at least Kerberoasting, AS-REP roasting, one ACL edge, one
   delegation type, ESC1 and DCSync, following the tools' docs and GOAD's write-ups. Record what
   each step needed.
4. **Detection side:** for each step, find the evidence from the table in your SIEM and write down
   the exact event and fields. Then apply each fix, revert, retry, and confirm the path is closed.

## Check yourself
1. Why does an ADCS certificate keep working after the victim's password is reset?
2. What two things does RBCD need, and which domain default makes one of them easy?
3. Which event and which GUIDs reveal DCSync, and why filter out DC accounts?
4. Why does compromising a child domain mean compromising the whole forest?
5. What is a honeypot SPN, and why is it a high-fidelity detection?

## Go deeper
- [Certified Pre-Owned (SpecterOps)](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf): ADCS abuse and defence, the original paper.
- [The Hacker Recipes](https://www.thehacker.recipes/): every attack in the table, with mechanics.
- [Active Directory Security (adsecurity.org)](https://adsecurity.org/): attacks explained alongside their detections.
- [BloodHound CE docs](https://bloodhound.specterops.io/): every edge, with abuse and remediation notes.
- [Orange Cyberdefense mindmaps](https://orange-cyberdefense.github.io/ocd-mindmaps/): the AD mindmap as a checklist.
- [GOAD](https://orange-cyberdefense.github.io/GOAD/): the project's walkthroughs for each misconfiguration.
- Case study: [RDP password spray → RansomHub](../90-case-studies/ransomware-worms/rdp-spray-ransomhub.md) — DCSync run from a sprayed admin account, with a tested 4662 Sigma rule
- Case study: [Bing SEO poisoning → Bumblebee → Akira](../90-case-studies/ransomware-worms/bing-seo-bumblebee-akira.md) — new accounts added to Enterprise Admins within a minute, with a tested DuckDB query
- Next: [lateral movement](lateral-movement.md) · [AD hardening](ad-hardening.md)
