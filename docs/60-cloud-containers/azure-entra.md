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
    az ad app credential list --id <appId> -o table      # secrets + their end dates

    # Read the directory audit log straight from Microsoft Graph:
    az rest --method get \
      --url 'https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?$top=20' \
      --query "value[].[activityDateTime,activityDisplayName,initiatedBy.user.userPrincipalName]" -o tsv
    ```

=== "Windows"

    ```powershell
    # Microsoft Graph PowerShell for the identity plane:
    Connect-MgGraph -Scopes "Directory.Read.All","AuditLog.Read.All","Application.Read.All"

    # Which apps hold secrets or certificates? (each one is a credential to watch)
    Get-MgApplication -All | Where-Object { $_.PasswordCredentials -or $_.KeyCredentials } |
      Select-Object DisplayName, AppId,
        @{n='Secrets'; e={$_.PasswordCredentials.Count}}, @{n='Certs'; e={$_.KeyCredentials.Count}}

    # Who added a credential to a service principal recently?
    Get-MgAuditLogDirectoryAudit -Filter "activityDisplayName eq 'Add service principal credentials'" -Top 20 |
      Select-Object ActivityDateTime, @{n='By'; e={$_.InitiatedBy.User.UserPrincipalName}},
        @{n='Target'; e={$_.TargetResources[0].DisplayName}}

    # Sign-ins (risky, legacy auth, unusual IPs):
    Get-MgAuditLogSignIn -Top 20 |
      Select-Object CreatedDateTime, UserPrincipalName, AppDisplayName, IpAddress,
        @{n='Status'; e={$_.Status.ErrorCode}}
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

### Detection in practice
If Entra logs stream into a Log Analytics workspace (or Sentinel), these two KQL queries cover the
two attacks this note cares most about. **First, persistence on an app:** a new secret or
certificate on an app or service principal, or a consent grant
([T1098.001](https://attack.mitre.org/techniques/T1098/001/),
[T1528](https://attack.mitre.org/techniques/T1528/)):

```kql
AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName has_any ("service principal credentials", "Certificates and secrets",
                               "Consent to application", "Add delegated permission grant")
| extend Actor  = coalesce(tostring(InitiatedBy.user.userPrincipalName),
                           tostring(InitiatedBy.app.displayName)),
         Target = tostring(TargetResources[0].displayName)
| project TimeGenerated, OperationName, Actor, Target, Result
| order by TimeGenerated desc
```

**Second, legacy authentication,** which skips MFA entirely. Anything that isn't a browser or a
modern client is legacy:

```kql
SigninLogs
| where TimeGenerated > ago(7d)
| where ClientAppUsed !in ("Browser", "Mobile Apps and Desktop clients")
| summarize attempts = count(), succeeded = countif(ResultType == "0")
    by UserPrincipalName, ClientAppUsed, IPAddress
| order by succeeded desc
```

A success in the second query means legacy auth is still allowed somewhere: fix the policy, not
just the user. Log retention and streaming depend on your licence (free tenants keep only a short
window, and export needs a paid Entra tier), so on a free lab tenant use the Graph commands in the
tabs above.

## Lab it
1. **Lab:** a dedicated test tenant you own: the tenant that comes with an Azure free account,
   or a Microsoft 365 developer sandbox if you qualify for one. No real users or mailboxes.
2. **Persistence, attack side:** register an app, add a client secret to it, and grant it one
   Microsoft Graph permission with admin consent.
3. **Persistence, detect side:** find all three changes with `Get-MgAuditLogDirectoryAudit` (or
   the first KQL query if you stream logs). Note who did it, when, and to which object.
4. **Legacy auth:** turn on **security defaults** (free tenants), or a Conditional Access policy
   that blocks legacy auth if you have Entra ID P1 (included in trial licences). Then try a legacy
   protocol sign-in from a test client.
5. **Confirm:** the audit log shows the app changes, and the sign-in log shows the blocked attempt
   (illustrative values):

    ```text
    2026-12-02T16:20:44Z  Add service principal credentials   By: lab-admin@labtenant.onmicrosoft.com   Target: lab-app
    2026-12-02T16:21:10Z  Consent to application              By: lab-admin@labtenant.onmicrosoft.com   Target: lab-app
    2026-12-02T16:35:02Z  sign-in  alice@labtenant...  ClientAppUsed: Authenticated SMTP  Status: 53003 (blocked by policy)
    ```

!!! warning "Free tier & cost"
    Use a dedicated test tenant and the free tier. Don't test against a tenant tied to real mailboxes or
    users. Service-principal secrets you create are real credentials — delete them when done.

## Check yourself
1. What's the difference between the Entra identity plane and the ARM resource plane?
2. Why does token theft make "we require a strong password" insufficient on its own?
3. Which log — sign-in or audit — shows an attacker adding a secret to an app registration?
4. An attacker adds a secret to an existing app registration. Why is that quieter than creating a new user, and which audit event gives it away?
5. Why does a successful legacy-auth sign-in matter even for a user who has MFA registered?

## Go deeper
- [Hacking the Cloud — Azure](https://hackingthe.cloud/) — Entra/Azure technique write-ups
- [ROADtools](https://github.com/dirkjanm/ROADtools) — explore an Entra tenant you own
- [AWS: IAM, S3, CloudTrail](aws-security.md) — the same identity-first thinking on AWS
