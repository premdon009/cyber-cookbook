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
    # Static keys are the crown jewels: never commit them; prefer `aws sso login` / roles.

    # Who holds the most power? AWS: users and their attached managed policies
    aws iam list-users --query 'Users[].UserName' --output text
    aws iam list-attached-user-policies --user-name alice

    # GCP: who is an owner of the project?
    gcloud projects get-iam-policy my-lab-project --format=json |
      jq -r '.bindings[] | select(.role == "roles/owner") | .members[]'
    ```

=== "Windows"

    ```powershell
    # Azure from PowerShell: confirm the signed-in identity and its roles.
    Connect-AzAccount
    Get-AzContext | Select-Object Account, Tenant, Subscription
    Get-AzRoleAssignment -SignInName (Get-AzContext).Account.Id

    # Who holds Owner, and do any custom roles grant every action ("*")?
    Get-AzRoleAssignment | Where-Object RoleDefinitionName -eq 'Owner' |
      Select-Object DisplayName, SignInName, Scope
    Get-AzRoleDefinition -Custom | Where-Object { $_.Actions -contains '*' } |
      Select-Object Name, Actions, AssignableScopes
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

### Detection in practice
**What least privilege looks like.** This AWS policy lets users manage *only their own* access
keys, and only in a session that used MFA. It is scoped by resource (`${aws:username}`) and by
condition, which are the two levers every provider gives you:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ManageOwnAccessKeysWithMFA",
      "Effect": "Allow",
      "Action": [
        "iam:CreateAccessKey",
        "iam:DeleteAccessKey",
        "iam:ListAccessKeys",
        "iam:UpdateAccessKey"
      ],
      "Resource": "arn:aws:iam::*:user/${aws:username}",
      "Condition": { "Bool": { "aws:MultiFactorAuthPresent": "true" } }
    }
  ]
}
```

Check a policy before you attach it; IAM Access Analyzer's validator is free:
`aws accessanalyzer validate-policy --policy-type IDENTITY_POLICY --policy-document file://policy.json`.

**Find the opposite.** Customer-managed policies that allow every action (`"Action": "*"`) are
admin in disguise. This sweep prints each one:

```bash
for arn in $(aws iam list-policies --scope Local --query 'Policies[].Arn' --output text); do
  v=$(aws iam get-policy --policy-arn "$arn" --query 'Policy.DefaultVersionId' --output text)
  aws iam get-policy-version --policy-arn "$arn" --version-id "$v" \
      --query 'PolicyVersion.Document' --output json |
    jq -e '[.Statement] | flatten | any(.Effect == "Allow" and ([.Action] | flatten | any(. == "*")))' \
      > /dev/null && echo "WILDCARD: $arn"
done
```

**Watch identity changes.** New long-lived keys are the event to alert on first
([T1098.001](https://attack.mitre.org/techniques/T1098/001/) Additional Cloud Credentials):

```bash
aws cloudtrail lookup-events --max-results 20 \
  --lookup-attributes AttributeKey=EventName,AttributeValue=CreateAccessKey \
  --query 'Events[].[EventTime,Username,EventName]' --output text
```

## Lab it
1. **Lab:** [flAWS](http://flaws.cloud/), a guided tour of AWS IAM and S3 misconfigurations that
   needs no account to start. For the defender steps, use a free-tier AWS account you own.
2. **Attack side:** work the first levels. For each, write down *which permission or setting*
   made the step possible, and its ATT&CK technique.
3. **Fix side:** in your own account, write the least-privilege policy above, run
   `validate-policy` on it, then deliberately create a test policy with `"Action": "*"`.
4. **Find it:** run the wildcard sweep and confirm it flags only the test policy. Delete it.
5. **Alert side:** create and delete an access key for a test user, then run the
   `lookup-events` query (CloudTrail can take up to ~15 minutes to show events). Expected
   (illustrative values):

    ```text
    WILDCARD: arn:aws:iam::111122223333:policy/test-too-broad
    2026-12-02T14:07:31+00:00  lab-admin  CreateAccessKey
    2026-12-02T14:09:02+00:00  lab-admin  CreateAccessKey
    ```

!!! warning "Cost"
    IAM, CloudTrail's 90-day event history and Access Analyzer's policy validation are free.
    Delete test users, keys and policies when you finish, and set a billing alarm on any
    account you use for labs.

## Check yourself
1. In PaaS, who is responsible for patching the database engine — you or the provider?
2. Why are long-lived access keys worse than an assumed role, even with the same permissions?
3. Where does almost every cloud breach land on the shared-responsibility line, and why?
4. Name the two levers in a policy that make it least-privilege, and point to each in the example above.
5. Why is `CreateAccessKey` one of the first CloudTrail events to alert on?

## Go deeper
- [Hacking the Cloud](https://hackingthe.cloud/) — the cross-provider technique encyclopedia
- [Prowler](https://github.com/prowler-cloud/prowler) — scan an account you own against CIS and hundreds of checks
- [AWS: IAM, S3, CloudTrail](aws-security.md) — the same ideas, made concrete on one provider
- Case study: [Salesloft Drift → Salesforce (UNC6395)](../90-case-studies/identity-cloud/salesloft-drift.md) — what happens when a trusted integration's OAuth tokens are stolen
