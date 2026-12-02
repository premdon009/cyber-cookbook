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
    aws s3api get-public-access-block --bucket <b>   # is public access blocked on this bucket?
    aws s3control get-public-access-block --account-id <id>   # ...and account-wide?

    # Is the audit trail itself healthy?
    aws cloudtrail get-trail-status --name lab-trail --query '[IsLogging,LatestDeliveryTime]'
    aws ec2 describe-instances --query 'Reservations[].Instances[].[InstanceId,MetadataOptions.HttpTokens]'
    # HttpTokens "required" = IMDSv2 enforced; "optional" = the SSRF pivot is open

    # Scan the account against CIS (cross-platform):
    prowler aws --list-compliance          # pick a CIS framework from the list, then:
    prowler aws --compliance <framework>
    ```

=== "Windows"

    ```powershell
    # AWS Tools for PowerShell mirror the CLI (Install-Module AWS.Tools.Installer first):
    Get-STSCallerIdentity
    Get-IAMAccountAuthorizationDetail
    Get-S3PublicAccessBlock -BucketName <b>
    Get-CTTrailStatus -Name lab-trail | Select-Object IsLogging, LatestDeliveryTime

    # Search the last 90 days of management events for trail tampering:
    $a = [Amazon.CloudTrail.Model.LookupAttribute]::new()
    $a.AttributeKey = 'EventName'; $a.AttributeValue = 'StopLogging'
    Find-CTEvent -LookupAttribute $a | Select-Object EventTime, Username, EventName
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

### Detection in practice
**An attacker who can turn off CloudTrail goes dark,** so alert on any change to the trail itself
([T1685.002](https://attack.mitre.org/techniques/T1685/002/) Disable or Modify Cloud Log,
formerly T1562.008). Sigma has a CloudTrail log source:

```yaml
title: CloudTrail Trail Stopped, Deleted or Modified
id: 6ebcbc9c-56d6-4031-8b09-3124dfce23a0
status: experimental
description: Someone stopped, deleted or reconfigured a CloudTrail trail, which can blind the account's audit log.
references:
    - https://attack.mitre.org/techniques/T1685/002/
author: cyber-cookbook lab
date: 2026-12-02
tags:
    - attack.defense-impairment
    - attack.t1685.002
logsource:
    product: aws
    service: cloudtrail
detection:
    selection:
        eventSource: cloudtrail.amazonaws.com
        eventName:
            - StopLogging
            - DeleteTrail
            - UpdateTrail
            - PutEventSelectors
    condition: selection
falsepositives:
    - Planned trail changes by the platform team (match against change tickets)
level: high
```

**Buckets opened to the world.** `PutBucketPolicy` is logged with the new policy in
`requestParameters`. This pulls the last 90 days and prints any policy granting `Principal: "*"`:

```bash
aws cloudtrail lookup-events --output json \
  --lookup-attributes AttributeKey=EventName,AttributeValue=PutBucketPolicy \
  --query 'Events[].CloudTrailEvent' |
jq -r '.[] | fromjson
  | select(.requestParameters.bucketPolicy | tostring | test("\"(Principal|AWS)\":\"\\*\""))
  | [.eventTime, .userIdentity.arn, .requestParameters.bucketName] | @tsv'
```

If GuardDuty is on, `StopLogging` also raises a `Stealth:IAMUser/CloudTrailLoggingDisabled`
finding, but the Sigma rule works on the raw logs in any SIEM, with no GuardDuty bill.

## Lab it
1. **Lab:** a free-tier AWS account you own, with a CloudTrail trail delivering to S3 and a
   billing alarm set. [CloudGoat](https://github.com/RhinoSecurityLabs/cloudgoat) for the attack
   scenarios, or [flAWS](http://flaws.cloud/) if you don't want to deploy anything.
2. **Attack side:** work one CloudGoat IAM privilege-escalation scenario. Write down each API call
   that moved you forward.
3. **Find it in CloudTrail:** locate each of those calls with `lookup-events` and note the
   `eventName`, `userIdentity.arn` and `sourceIPAddress`.
4. **Tamper test:** on your lab trail, run `aws cloudtrail stop-logging --name lab-trail`, wait a
   minute, then `start-logging`. Load the Sigma rule above into your SIEM (or search by hand).
5. **Confirm:** both calls are in the event history, and the rule fires on the first
   (illustrative values):

    ```text
    rule: CloudTrail Trail Stopped, Deleted or Modified   level: high
    eventTime: 2026-12-02T15:04:11Z  eventName: StopLogging
    userIdentity.arn: arn:aws:iam::111122223333:user/lab-admin  sourceIPAddress: 198.51.100.23
    ```

!!! warning "Free tier & cost"
    CloudGoat and any hands-on AWS work run in a **real account you own**. Use the free tier, set a
    **billing alarm** and a budget, and run `cloudgoat destroy` the moment you're done — some scenarios
    create billable resources. Never deploy vulnerable infrastructure where it can be reached from the
    internet longer than the exercise needs.

## Check yourself
1. What is the difference between CloudTrail *management* events and *data* events, and why does S3 exfiltration need the latter?
2. How does IMDSv2 defeat the SSRF-to-credential-theft pivot?
3. Why is `iam:PassRole` such a prized permission for an attacker?
4. Why is `StopLogging` worth a high-severity alert even though it is a single, legitimate API call?
5. Where in a `PutBucketPolicy` event do you find out whether the bucket was opened to the world?

## Go deeper
- [Hacking the Cloud — AWS](https://hackingthe.cloud/) — concrete technique write-ups with detections
- [Prowler](https://github.com/prowler-cloud/prowler) — audit your own account against CIS AWS benchmarks
- [Cloud shared-responsibility & IAM basics](shared-responsibility-iam.md) — the model underneath all of this
