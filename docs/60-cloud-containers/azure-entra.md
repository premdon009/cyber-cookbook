# Azure / Entra ID: identities, roles, sign-in logs

**Level:** L3 · **Platforms:** cloud (Azure) · **ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/) · **Lab:** your own free-tier tenant

## What & why
Microsoft's cloud splits into two planes that beginners often conflate: **Entra ID** (formerly Azure
AD) is the **identity** plane — users, groups, app registrations, roles, conditional access — and
**Azure Resource Manager (ARM)** is the **resource** plane — subscriptions, VMs, storage. Most Azure
intrusions are identity attacks: phishing a token, abusing an over-privileged app registration, or
adding credentials to an existing service principal. Because so many organisations federate Microsoft
365 to Entra, an Entra compromise is often a compromise of email, SharePoint and Teams too. This is the
Microsoft counterpart to the [AWS note](aws-security.md).

## How it works
A principal (user or service principal) authenticates to Entra, receives a **token**, and uses it
against Microsoft Graph or ARM. Attacks cluster around tokens and app credentials; defence centres on
**Conditional Access** (policy on *how* sign-in is allowed) and the **sign-in / audit logs**.

```mermaid
flowchart LR
  U[User / service principal] -->|auth| EID[Entra ID]
  EID -->|token| G[Microsoft Graph / M365]
  EID -->|token| ARM[Azure Resource Manager]
  A[Attacker] -->|phish token / add app secret| EID
  EID -.sign-in + audit logs.-> L[Log Analytics / Sentinel]
```

The identity attacks that matter:

| Technique | What happens | ATT&CK |
|---|---|---|
| Token theft / replay | Steal a session token, bypass the password | [T1528](https://attack.mitre.org/techniques/T1528/) |
| Add secret to app / SP | Persist as an application identity | [T1098.001](https://attack.mitre.org/techniques/T1098/001/) |
| Consent phishing | Trick a user into granting an app Graph permissions | [T1528](https://attack.mitre.org/techniques/T1528/) |
| Federation / auth tampering | Forge or redirect trust | [T1556](https://attack.mitre.org/techniques/T1556/) |
| Mailbox access after takeover | Read mail via Graph | [T1114](https://attack.mitre.org/techniques/T1114/) |

## Linux / Windows

=== "Linux"

    ```bash
    # The az CLI is cross-platform. Confirm identity and enumerate roles:
    az login
    az account show
    az role assignment list --assignee <upn-or-objectId> -o table
    # Entra app registrations and their credentials (a common persistence spot):
    az ad app list --query "[].{name:displayName,appId:appId}" -o table
    ```

=== "Windows"

    ```powershell
    # Microsoft Graph PowerShell for the identity plane:
    Connect-MgGraph -Scopes "Directory.Read.All","AuditLog.Read.All"
    Get-MgUser -Top 5
    # Sign-in logs — the blue-team goldmine (risky sign-ins, legacy auth, impossible travel):
    Get-MgAuditLogSignIn -Top 20 |
      Select-Object CreatedDateTime, UserPrincipalName, AppDisplayName, IpAddress, @{n='Status';e={$_.Status.ErrorCode}}
    ```

## Red view
Entra attack paths are enumeration-first: map users, groups, roles and app registrations, then look for
an over-privileged service principal or a role you can escalate into. Consent phishing and token theft
bypass passwords entirely, which is why MFA alone isn't the whole story. **Your own tenant or a lab
only** — see [ethics & legal](../ethics-and-legal.md).

- Enumerate directory → find over-privileged app/SP → add credential or abuse role
- Tools: [ROADtools](https://github.com/dirkjanm/ROADtools) (Entra enumeration), [ScoutSuite](https://github.com/nccgroup/ScoutSuite)
- ATT&CK: [T1078.004](https://attack.mitre.org/techniques/T1078/004/), [T1098.001](https://attack.mitre.org/techniques/T1098/001/), [T1528](https://attack.mitre.org/techniques/T1528/)

## Blue view
- **Artifacts:** Entra **sign-in logs** (interactive + non-interactive + service principal),
  **audit logs** (directory changes: new app secrets, role grants, consent), Microsoft Graph activity
  logs, and Microsoft Sentinel if deployed
- **Detection:** alert on new app/service-principal credentials, admin-consent grants, risky sign-ins,
  legacy-auth usage, and role elevations. Watch service-principal sign-ins — they're often ignored
- **Prevention / hardening:** Conditional Access (require MFA + compliant device, block legacy auth),
  least-privilege directory roles, limit who can register apps and grant consent, review app credentials
- **D3FEND:** [Multi-factor Authentication](https://d3fend.mitre.org/technique/d3f:Multi-factorAuthentication/),
  [Credential Rotation](https://d3fend.mitre.org/technique/d3f:CredentialRotation/),
  [Account Locking](https://d3fend.mitre.org/technique/d3f:AccountLocking/)

## Lab it
1. Lab: a free Microsoft 365 developer / Azure free-tier tenant that you own
2. Register an app, grant it a Graph permission, then find that grant in the audit log
3. Build a Conditional Access policy that blocks legacy auth, and verify the block appears in sign-in logs

!!! warning "Free tier & cost"
    Use a dedicated test tenant and the free tier. Don't test against a tenant tied to real mailboxes or
    users. Service-principal secrets you create are real credentials — delete them when done.

## Check yourself
1. What's the difference between the Entra identity plane and the ARM resource plane?
2. Why does token theft make "we require a strong password" insufficient on its own?
3. Which log — sign-in or audit — shows an attacker adding a secret to an app registration?

## Go deeper
- [Hacking the Cloud — Azure](https://hackingthe.cloud/) — Entra/Azure technique write-ups
- [ROADtools](https://github.com/dirkjanm/ROADtools) — explore an Entra tenant you own
- [AWS: IAM, S3, CloudTrail](aws-security.md) — the same identity-first thinking on AWS
