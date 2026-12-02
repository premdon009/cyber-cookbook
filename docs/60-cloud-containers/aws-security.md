# AWS: IAM, S3, CloudTrail — attack & detect

**Level:** L3 · **Platforms:** cloud (AWS) · **ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/) · **Lab:** [CloudGoat](https://github.com/RhinoSecurityLabs/cloudgoat), [flAWS](http://flaws.cloud/)

## What & why
AWS is the most common first cloud a defender meets, and three services carry most of the risk and most
of the visibility: **IAM** (who can do what), **S3** (object storage — the classic data-exposure
service), and **CloudTrail** (the audit log of every API call). If you can read an AWS account's IAM
policies, find its exposed S3 data, and query CloudTrail for the attack, you understand cloud security
in miniature. This note makes the [IAM basics](shared-responsibility-iam.md) concrete.

## How it works
Everything is an API call authenticated by a principal and logged by CloudTrail. The common attack
chain: obtain a credential → discover what it can do → read data or escalate privilege → exfiltrate.
The common defence: least-privilege IAM, S3 Block Public Access, and CloudTrail + GuardDuty watching.

```mermaid
flowchart LR
  C[Leaked / assumed credential] --> E[Enumerate IAM: what can I do?]
  E --> S[Read S3 / secrets]
  E --> P[Privilege escalation via IAM misconfig]
  S --> X[Exfiltrate - T1530/T1537]
  P --> X
  E -.logged.-> CT[CloudTrail]
  S -.logged.-> CT
  CT --> GD[GuardDuty / SIEM detections]
```

The misconfigurations that matter most:

| Misconfig | Why it bites | Fix |
|---|---|---|
| S3 bucket public / ACL open | Data exposure, [T1530](https://attack.mitre.org/techniques/T1530/) | S3 Block Public Access (account-wide) |
| Over-broad IAM policy (`*:*`) | Any credential = full control | Least privilege, scope by resource + condition |
| `iam:PassRole` + service create | Privilege escalation to a bigger role | Restrict PassRole, review with an access analyzer |
| Long-lived access keys | Theft = lasting access, [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | SSO / short-lived roles, rotate + alert on new keys |
| Instance metadata (IMDSv1) | SSRF → steal role creds, [T1552.005](https://attack.mitre.org/techniques/T1552/005/) | Enforce IMDSv2 (token-bound) |

## Linux / Windows

=== "Linux"

    ```bash
    # Enumerate your own access (the first thing an attacker and an auditor both do):
    aws sts get-caller-identity
    aws iam get-account-authorization-details   # all policies, roles, who can assume what
    aws s3api get-public-access-block --bucket <b>   # is public access blocked?

    # Query CloudTrail for the blue side — e.g. new access keys created:
    aws cloudtrail lookup-events \
      --lookup-attributes AttributeKey=EventName,AttributeValue=CreateAccessKey
    ```

=== "Windows"

    ```powershell
    # The AWS Tools for PowerShell mirror the CLI:
    Get-STSCallerIdentity
    Get-IAMAccountAuthorizationDetail
    # Scan an account you own against CIS with Prowler (runs cross-platform):
    #   prowler aws   →  findings mapped to checks + remediation
    ```

## Red view
A cloud pentest starts by enumerating the credential's reach, then looking for an IAM escalation path
(`iam:PassRole`, `CreatePolicyVersion`, `AttachUserPolicy`, etc.) or readable data. Instance-metadata
SSRF is a classic pivot from a web bug to cloud creds. **Only against accounts you own or lab targets**
— see [ethics & legal](../ethics-and-legal.md). No live-account exploitation.

- Enumerate → escalate → read/exfiltrate ([T1530](https://attack.mitre.org/techniques/T1530/) Data from Cloud Storage, [T1537](https://attack.mitre.org/techniques/T1537/) Transfer Data to Cloud Account)
- Tools: [Pacu](https://github.com/RhinoSecurityLabs/pacu) (AWS exploitation framework, lab only), [ScoutSuite](https://github.com/nccgroup/ScoutSuite)
- ATT&CK: [T1078.004](https://attack.mitre.org/techniques/T1078/004/), [T1580](https://attack.mitre.org/techniques/T1580/) (Cloud Infra Discovery), [T1552.005](https://attack.mitre.org/techniques/T1552/005/)

## Blue view
- **Artifacts:** CloudTrail (management + data events), S3 server access / data-event logs, GuardDuty
  findings, IAM Access Analyzer. VPC Flow Logs for network
- **Detection:** alert on `CreateAccessKey`, `PutBucketPolicy`/`PutBucketAcl` opening a bucket, root
  account usage, `AssumeRole` from an unusual source, and IMDS credential use from a new IP
- **Prevention / hardening:** S3 Block Public Access account-wide, least-privilege IAM with conditions,
  enforce IMDSv2, SSO instead of static keys, and a CloudTrail trail that's org-wide and immutable
- **D3FEND:** [Multi-factor Authentication](https://d3fend.mitre.org/technique/d3f:Multi-factorAuthentication/),
  [Credential Rotation](https://d3fend.mitre.org/technique/d3f:CredentialRotation/),
  [System Configuration Permissions](https://d3fend.mitre.org/technique/d3f:SystemConfigurationPermissions/)

## Lab it
1. Lab: [CloudGoat](https://github.com/RhinoSecurityLabs/cloudgoat) (deploys vulnerable scenarios into *your own* account — mind the cost warning below) or [flAWS](http://flaws.cloud/) (no account needed)
2. Work one IAM privilege-escalation scenario; capture the CloudTrail events it generated
3. Write the detection: which `EventName` + parameters would have alerted you, and feed it to your SIEM

!!! warning "Free tier & cost"
    CloudGoat and any hands-on AWS work run in a **real account you own**. Use the free tier, set a
    **billing alarm** and a budget, and run `cloudgoat destroy` the moment you're done — some scenarios
    create billable resources. Never deploy vulnerable infrastructure where it can be reached from the
    internet longer than the exercise needs.

## Check yourself
1. What is the difference between CloudTrail *management* events and *data* events, and why does S3 exfiltration need the latter?
2. How does IMDSv2 defeat the SSRF-to-credential-theft pivot?
3. Why is `iam:PassRole` such a prized permission for an attacker?

## Go deeper
- [Hacking the Cloud — AWS](https://hackingthe.cloud/) — concrete technique write-ups with detections
- [Prowler](https://github.com/prowler-cloud/prowler) — audit your own account against CIS AWS benchmarks
- [Cloud shared-responsibility & IAM basics](shared-responsibility-iam.md) — the model underneath all of this
