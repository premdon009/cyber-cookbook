# Privileged Access Management (PAM)

**Level:** L4 · **Platforms:** Linux / Windows · **ATT&CK:** [T1078.002 Valid Accounts: Domain](https://attack.mitre.org/techniques/T1078/002/) · **Lab:** [AD home lab](../lab/ad-lab.md)

## What & why
Privileged Access Management is the discipline of making admin rights **temporary, brokered and
audited** instead of standing. The idea is simple: nobody holds Domain Admin all day. You ask for the
role, a broker grants it **just-in-time (JIT)** for a window, the password lives in a **vault** that
rotates it after every use, and your session runs through a **jump host** that records it. Commercial
suites (CyberArk, BeyondTrust, Delinea) package this, but the moving parts — JIT elevation, vaulting,
session brokering, credential rotation — are concepts you can build from Windows and open tooling.
PAM matters because almost every breach escalates through a privileged credential; shrinking how long
those credentials are usable, and from where, removes the attacker's favourite foothold. It sits at
L4 in the roadmap, on top of [AD hardening](ad-hardening.md) and [credential storage](credential-storage.md).

## How it works
A request-broker-vault loop replaces the static password:

```mermaid
sequenceDiagram
  participant U as Admin user
  participant B as PAM broker (JIT)
  participant V as Vault
  participant T as Target server
  U->>B: request role "DBA" for 1h (with MFA + reason)
  B->>V: check out account, set expiry
  V-->>B: one-time credential
  B->>T: open brokered/recorded session
  T-->>U: elevated shell (time-boxed)
  Note over V,T: on checkin, vault rotates the password
```

The security comes from four properties: the credential **did not exist** before the request, it is
**bound to a session** the broker recorded, it **expires**, and it is **rotated** so a captured copy
is dead on checkin. A tiered model (Microsoft's Tier 0/1/2) keeps Tier-0 identities off Tier-1/2 hosts
so a workstation compromise never exposes a domain-admin ticket.

## Linux / Windows

=== "Linux"

    ```bash
    # JIT sudo: time-boxed, logged elevation instead of standing root
    sudo -l                              # what am I allowed, and for how long
    # sudoers with a logged, reason-prompted rule (concept):
    #   %dbas ALL=(postgres) PASSWD: /usr/bin/psql
    # session recording with the audit daemon + tlog (open source)
    sudo ausearch -m USER_CMD -ts recent # who ran privileged commands
    journalctl _COMM=sudo -o short-iso   # elevation timeline
    ```

=== "Windows"

    ```powershell
    # Group-managed service account: password is machine-held and auto-rotated
    Get-ADServiceAccount -Filter * -Properties PrincipalsAllowedToRetrieveManagedPassword
    # Who holds standing privilege right now (the thing PAM shrinks)?
    Get-ADGroupMember 'Domain Admins' | Select name
    # Time-boxed group membership (AD "temporal" / shadow-principal concept)
    Get-ADGroup 'Tier0-JIT' -Properties member -ShowMemberTimeToLive
    # Interactive logons by service accounts (should be none)
    Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624} |
      Where-Object { $_.Message -match 'svc-' -and $_.Message -match 'Logon Type:\s+(2|10)' }
    ```

## Red view
- **What the attacker needs first:** a foothold with some access, then a privileged credential to
  escalate. PAM changes the target: static local-admin passwords and standing group membership
  disappear, so the attacker pivots to **unmanaged service accounts**, cached tickets and live tokens.
- **Abuse paths:** [Kerberoasting](kerberos-ntlm.md) weak service-account SPNs (T1558.003), stealing
  [tokens](internals-tokens-services-registry.md) from an elevated process (T1134.001),
  pass-the-hash / pass-the-ticket (T1550.002 / T1550.003) to reuse material the vault never rotated,
  dumping [credential stores](credential-storage.md) (T1555), and [account manipulation](ad-attacks.md)
  to grant persistent rights (T1098). The common theme: find the privilege PAM **didn't** cover.
- See the [red-team catalog](../resources/index.md) and keep offensive practice lab-scoped; this is a
  defender-first note — see [ethics & legal](../ethics-and-legal.md).
- ATT&CK: T1078.002 / [T1078.003](https://attack.mitre.org/techniques/T1078/003/), T1098, T1134.001,
  T1550.002, T1550.003, T1555, T1558.003.

## Blue view
- **Artifacts:** Security log 4624 (logon type + account), 4672 (special privileges assigned),
  4720/4728/4732 (account + group changes), 4769 (TGS requests), gMSA password-retrieval events, and
  the PAM broker's own request/checkout/checkin audit trail.
- **Detection:** the highest-value tell is a **service or privileged account used where it never
  should be** — interactively, from a workstation, or outside a JIT window. Sigma below.
- **Prevention / hardening:** JIT elevation with expiry; vault + automatic rotation (so a captured
  secret dies on checkin); MFA on every elevation request; gMSA for service accounts; a tiered admin
  model with separate admin workstations (PAWs); remove standing Domain/Enterprise Admin membership.
- **D3FEND:** [CredentialRotation](https://d3fend.mitre.org/technique/d3f:CredentialRotation/),
  [Multi-factorAuthentication](https://d3fend.mitre.org/technique/d3f:Multi-factorAuthentication/),
  [AccountLocking](https://d3fend.mitre.org/technique/d3f:AccountLocking/),
  [UserAccountPermissions](https://d3fend.mitre.org/technique/d3f:UserAccountPermissions/),
  [CredentialTransmissionScoping](https://d3fend.mitre.org/technique/d3f:CredentialTransmissionScoping/).

### Detection in practice
Managed service accounts authenticate as a service or over the network — never interactively. A
`svc-` account with an interactive or RDP logon (type 2 or 10) means the credential left the vault:

```yaml
title: Service account interactive logon - possible PAM bypass
id: 7c1e2a44-9b3d-4f87-a2c1-0d6f8e5b4a19
status: experimental
description: Managed service accounts should authenticate as a service or over the network, never
  interactively. An interactive or RDP logon by a svc-/gMSA account suggests the credential was taken
  outside the vault.
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4624
    LogonType:
      - 2
      - 10
    TargetUserName|startswith: 'svc-'
  condition: selection
level: high
tags:
  - attack.lateral-movement
  - attack.t1078.002
falsepositives:
  - A human operator logging into a jump host under a shared svc- name (fix the naming, not the alert).
```

## Lab it
1. **Lab:** in the [AD home lab](../lab/ad-lab.md), create a `svc-sql` account and a Tier-0
   admin group; export Security logs to [Sentinel](../40-blue-team/microsoft-sentinel-kql.md) or Wazuh.
2. **Simulate the gap:** give `svc-sql` a weak SPN password and request its TGS (Kerberoastable), then
   RDP into a member server **as** `svc-sql` to mimic a stolen service credential.
3. **Detect:** load the Sigma rule above; confirm the interactive `svc-` logon fires as high severity.
4. **Harden:** convert `svc-sql` to a gMSA (machine-rotated password), deny it interactive logon via
   Group Policy, and re-test.
5. **Expected result** (illustrative):

    ```text
    [HIGH] Service account interactive logon  TargetUserName=svc-sql  LogonType=10  Host=SRV-DB01
    after gMSA + "Deny log on locally": 4625 (logon failure) — interactive path closed
    ```

## Check yourself
1. What four properties make a JIT-vaulted credential safer than a static admin password?
2. Why does a tiered admin model stop a workstation compromise from yielding a Domain Admin ticket?
3. If an org deploys PAM, which credentials does an attacker pivot to, and why?
4. Why is a `svc-` account with logon type 2 or 10 worth a high-severity alert?
5. How does credential rotation on checkin defeat pass-the-hash of a vaulted secret?

## Go deeper
- [AD hardening](ad-hardening.md) — tiering, PAWs and the controls PAM sits on.
- [Credential storage & theft](credential-storage.md) — what the attacker goes after when PAM holds.
- [Microsoft — Securing privileged access](https://learn.microsoft.com/en-us/security/privileged-access-workstations/overview) — the tiered model and PAW guidance, free.
