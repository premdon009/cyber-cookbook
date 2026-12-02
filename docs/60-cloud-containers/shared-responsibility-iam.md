# Cloud shared-responsibility & IAM basics

**Level:** L2 · **Platforms:** cloud (any) · **ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/) · **Lab:** [flAWS](http://flaws.cloud/)

## What & why
In the cloud, **identity is the perimeter**. There is no firewall at the edge of "your datacentre" —
every action is an API call authenticated by a credential and authorised by a policy. Two ideas unlock
everything else: the **shared-responsibility model** (who secures what, you vs the provider) and **IAM**
(identity and access management — who can do what to which resource). Get these wrong and the fanciest
network controls are irrelevant, because the attacker just uses a valid key. This note is the L2
foundation the [AWS](aws-security.md), [Azure/Entra](azure-entra.md) and [GCP](gcp-security.md) notes
build on.

## How it works
The provider secures the cloud *itself* (hardware, hypervisor, managed-service internals); you secure
what you put *in* it (data, identities, configuration, code). The line moves depending on the service
model — and most breaches happen on **your** side of it, usually a misconfigured permission or an
exposed credential.

```mermaid
flowchart TB
  subgraph Provider["Provider secures"]
    HW[Physical + hardware] --> HYP[Hypervisor / host OS]
    HYP --> MS[Managed-service internals]
  end
  subgraph You["You secure"]
    ID[Identities + IAM policies] --> CFG[Service configuration]
    CFG --> DATA[Your data + encryption]
    DATA --> CODE[Your code]
  end
```

Who-secures-what moves with the service model:

| Model | Provider secures | You secure |
|---|---|---|
| IaaS (VMs) | Host, hypervisor, network fabric | Guest OS, patching, apps, IAM, data |
| PaaS (managed DB, functions) | OS, runtime | Config, access, data, code |
| SaaS | Almost everything | Your accounts, data sharing, access |

IAM everywhere shares the same vocabulary: a **principal** (user, group, role, service identity) is
granted **permissions** on **resources** by a **policy**, ideally scoped by least privilege. The single
most important habit: prefer **roles assumed short-term** over long-lived access keys, and turn on
**MFA** for every human.

## Linux / Windows

=== "Linux"

    ```bash
    # The cloud CLIs run anywhere. First question on any account: "who am I, really?"
    aws sts get-caller-identity          # AWS: the principal behind this credential
    gcloud auth list                     # GCP: active account
    # Static keys are the crown jewels — never commit them; prefer `aws sso login` / roles.
    ```

=== "Windows"

    ```powershell
    # Azure from PowerShell — confirm the signed-in identity and its roles:
    Connect-AzAccount
    Get-AzContext | Select-Object Account, Tenant, Subscription
    Get-AzRoleAssignment -SignInName (Get-AzContext).Account.Id
    ```

## Red view
Attackers target identity first: leaked keys in git, over-permissive roles, missing MFA, and roles that
can be assumed by too many principals. Enumerating *what a stolen credential can do* is step one of any
cloud intrusion. Practise only on accounts you own or deliberately vulnerable labs — see
[ethics & legal](../ethics-and-legal.md).

- Find the privilege a credential has, then look for a path to escalate it ([T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts)
- Tools: the provider CLIs, [Prowler](https://github.com/prowler-cloud/prowler) / [ScoutSuite](https://github.com/nccgroup/ScoutSuite) to map permissions
- Reference: [Hacking the Cloud](https://hackingthe.cloud/) catalogues cross-provider techniques

## Blue view
- **Artifacts:** every API call is logged — AWS CloudTrail, Azure sign-in & activity logs, GCP Cloud
  Audit Logs. Identity events (new keys, role assumptions, MFA changes) are the high-value ones
- **Detection:** alert on use of a credential from a new region/ASN, new access-key creation, and
  changes to IAM policy or MFA settings — see each provider note
- **Prevention / hardening:** least-privilege policies, MFA for all humans, short-lived role credentials
  instead of static keys, and no root/owner-account day-to-day use
- **D3FEND:** [Multi-factor Authentication](https://d3fend.mitre.org/technique/d3f:Multi-factorAuthentication/),
  [Credential Rotation](https://d3fend.mitre.org/technique/d3f:CredentialRotation/),
  [User Account Permissions](https://d3fend.mitre.org/technique/d3f:UserAccountPermissions/)

## Lab it
1. Lab: [flAWS](http://flaws.cloud/) — a guided tour of AWS IAM/S3 misconfigurations, no account needed to start
2. Work the first levels; for each, note *which permission* made the step possible
3. Map every step to an ATT&CK technique and write the CloudTrail event you'd alert on

## Check yourself
1. In PaaS, who is responsible for patching the database engine — you or the provider?
2. Why are long-lived access keys worse than an assumed role, even with the same permissions?
3. Where does almost every cloud breach land on the shared-responsibility line, and why?

## Go deeper
- [Hacking the Cloud](https://hackingthe.cloud/) — the cross-provider technique encyclopedia
- [Prowler](https://github.com/prowler-cloud/prowler) — scan an account you own against CIS and hundreds of checks
- [AWS: IAM, S3, CloudTrail](aws-security.md) — the same ideas, made concrete on one provider
