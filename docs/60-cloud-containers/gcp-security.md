# GCP security essentials

**Level:** L3 · **Platforms:** cloud (GCP) · **ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/) · **Lab:** your own free-tier project

## What & why
Google Cloud's model is worth learning because its two distinctive ideas — the **resource hierarchy**
(Organisation → Folders → Projects → resources, with IAM policies inheriting down) and
**service accounts** as first-class identities — shape both its attacks and its defences. Permissions
granted high in the hierarchy flow to everything beneath, so a single broad grant at the org or folder
level is a large blast radius. Service-account **impersonation** and key abuse are the GCP equivalent of
AWS role assumption. This rounds out the three-provider tour after [AWS](aws-security.md) and
[Azure/Entra](azure-entra.md).

## How it works
IAM bindings attach **roles** (collections of permissions) to **members** (users, groups, service
accounts) at a point in the hierarchy. The attack paths: a leaked service-account key, the
`iam.serviceAccounts.getAccessToken` permission (impersonate a more powerful SA), or `actAs` when
deploying a resource that runs as a privileged SA. Cloud Audit Logs record it all.

```mermaid
flowchart TB
  ORG[Organisation] --> FOL[Folders]
  FOL --> PRJ[Projects]
  PRJ --> RES[Resources: GCE, GCS, functions]
  SA[Service account] -. impersonate / actAs .-> SA2[Privileged SA]
  RES -.Cloud Audit Logs.-> LOG[Logging / Chronicle]
```

Key risks and fixes:

| Risk | Why | Fix |
|---|---|---|
| Broad grant at org/folder | Inherits to everything below | Grant at the lowest scope; prefer projects |
| Service-account key files | Long-lived creds, leak-prone, [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | Use short-lived impersonation / workload identity; disable key creation |
| SA impersonation (`getAccessToken`) | Escalate to a bigger SA | Restrict the permission; audit who holds it |
| Public GCS bucket / `allUsers` | Data exposure, [T1530](https://attack.mitre.org/techniques/T1530/) | Uniform bucket-level access, Public Access Prevention |
| Default compute SA = Editor | Over-privileged by default | Replace with a least-privilege custom SA |

## Linux / Windows

=== "Linux"

    ```bash
    # Who am I, and what can this project see?
    gcloud auth list
    gcloud projects get-iam-policy <PROJECT_ID>                 # all bindings on the project
    gcloud iam service-accounts list                            # impersonation targets
    gcloud storage buckets get-iam-policy gs://<bucket>         # any allUsers / allAuthenticatedUsers?

    # Who holds primitive roles (owner/editor)? These are far broader than they look.
    gcloud projects get-iam-policy <PROJECT_ID> --format=json |
      jq -r '.bindings[] | select(.role == "roles/owner" or .role == "roles/editor")
             | .role + "  " + (.members | join(", "))'

    # Hardening: no new SA keys, no public buckets (project-level org policy + bucket setting)
    gcloud resource-manager org-policies enable-enforce iam.disableServiceAccountKeyCreation --project=<PROJECT_ID>
    gcloud storage buckets update gs://<bucket> --public-access-prevention
    ```

=== "Windows"

    ```powershell
    # gcloud is the same cross-platform CLI on Windows. Check for SA keys (prefer zero):
    gcloud iam service-accounts keys list --iam-account <sa>@<proj>.iam.gserviceaccount.com `
      --managed-by=user

    # Blue side: admin-activity audit logs, newest first (single quotes keep the filter intact)
    gcloud logging read 'protoPayload.methodName="SetIamPolicy"' --freshness=7d --limit 10 `
      --format="table(timestamp, protoPayload.authenticationInfo.principalEmail, resource.type)"

    # The same data as objects, for filtering in PowerShell:
    gcloud logging read 'protoPayload.methodName="google.iam.admin.v1.CreateServiceAccountKey"' `
      --freshness=30d --format=json | ConvertFrom-Json |
      Select-Object timestamp, @{n='By'; e={$_.protoPayload.authenticationInfo.principalEmail}}
    ```

## Red view
GCP enumeration maps the hierarchy and the service accounts, then hunts for an impersonation or `actAs`
path to a more powerful SA, or an exposed GCS bucket. Leaked SA key files in repos and CI are a common
entry point. **Your own project or a lab only** — see [ethics & legal](../ethics-and-legal.md).

- Enumerate hierarchy + SAs → impersonate / escalate → read data ([T1580](https://attack.mitre.org/techniques/T1580/) Cloud Infrastructure Discovery)
- Tools: [ScoutSuite](https://github.com/nccgroup/ScoutSuite), [Prowler](https://github.com/prowler-cloud/prowler) (both cover GCP)
- ATT&CK: [T1078.004](https://attack.mitre.org/techniques/T1078/004/), [T1530](https://attack.mitre.org/techniques/T1530/), [T1537](https://attack.mitre.org/techniques/T1537/)

## Blue view
- **Artifacts:** Cloud Audit Logs — **Admin Activity** (always on: IAM changes, resource create/delete),
  **Data Access** (must be enabled: object reads), plus VPC Flow Logs and Security Command Center findings
- **Detection:** alert on `SetIamPolicy` adding broad roles, service-account key creation,
  impersonation token grants, and buckets opened to `allUsers`/`allAuthenticatedUsers`
- **Prevention / hardening:** org policies to disable SA key creation and enforce bucket Public Access
  Prevention, least-privilege custom roles, replace default compute SA, enable Data Access logs
- **D3FEND:** [User Account Permissions](https://d3fend.mitre.org/technique/d3f:UserAccountPermissions/),
  [System Configuration Permissions](https://d3fend.mitre.org/technique/d3f:SystemConfigurationPermissions/),
  [Credential Rotation](https://d3fend.mitre.org/technique/d3f:CredentialRotation/)

### Detection in practice
GCP's Admin Activity audit log is always on and free, and the Logs Explorer query language
filters it directly. Three queries cover the core attacks; save each as a log-based alert.

```text
-- 1. A new user-managed service-account key (a long-lived credential), T1098.001
protoPayload.methodName="google.iam.admin.v1.CreateServiceAccountKey"

-- 2. A bucket opened to the internet, T1530
protoPayload.methodName="storage.setIamPermissions"
protoPayload.serviceData.policyDelta.bindingDeltas.action="ADD"
protoPayload.serviceData.policyDelta.bindingDeltas.member=("allUsers" OR "allAuthenticatedUsers")

-- 3. Owner or editor granted on the project
protoPayload.methodName="SetIamPolicy"
protoPayload.serviceData.policyDelta.bindingDeltas.action="ADD"
protoPayload.serviceData.policyDelta.bindingDeltas.role=("roles/owner" OR "roles/editor")
```

(Separate lines in one query are joined with AND; paste one numbered query at a time.) Impersonation (`GenerateAccessToken` on the IAM Credentials API) is a
Data Access event, so it only appears once you enable Data Access logs for that API.

The same key-creation detection as a Sigma rule, for a SIEM that ingests GCP audit logs:

```yaml
title: GCP Service Account Key Created
id: f2121108-05ce-46b8-8272-ba3e76cfd69d
status: experimental
description: A user-managed key was created for a GCP service account, giving someone a long-lived credential.
references:
    - https://attack.mitre.org/techniques/T1098/001/
author: cyber-cookbook lab
date: 2026-12-02
tags:
    - attack.persistence
    - attack.t1098.001
logsource:
    product: gcp
    service: gcp.audit
detection:
    selection:
        gcp.audit.method_name: google.iam.admin.v1.CreateServiceAccountKey
    condition: selection
falsepositives:
    - Legacy workloads that still need key files (list them, then migrate to workload identity)
level: medium
```

## Lab it
1. **Lab:** a GCP free-tier project you own, with a budget alert set.
2. **Least privilege:** create a custom role and a service account that uses it. Try an action
   the role lacks (e.g. list buckets) and find the denied call in the audit log.
3. **Key creation:** create one user-managed key for the service account, find it with query 1,
   then delete the key. Enforce `iam.disableServiceAccountKeyCreation` and confirm a second
   attempt now fails.
4. **Public bucket:** grant `allUsers` the `roles/storage.objectViewer` role on a test bucket
   holding one harmless file. Find it with query 2, then remove the binding and turn on Public
   Access Prevention.
5. **Confirm:** each step left a record (illustrative values):

    ```text
    2026-12-02T17:02:13Z  google.iam.admin.v1.CreateServiceAccountKey  lab-admin@gmail.com  service_account
    2026-12-02T17:09:40Z  storage.setIamPermissions  ADD allUsers roles/storage.objectViewer  gcs_bucket
    2026-12-02T17:11:05Z  CreateServiceAccountKey  FAILED_PRECONDITION (org policy constraint)
    ```

!!! warning "Free tier & cost"
    Stay in the free tier, set a **budget alert**, and delete the project when finished. Service-account
    keys are real long-lived credentials — avoid creating them at all; if you must, delete them after.

## Check yourself
1. Why is a role granted at the folder level riskier than the same role at a single project?
2. How is service-account impersonation the GCP analogue of AWS `AssumeRole`?
3. Which audit-log type must you *enable* to see someone reading an object from a bucket?
4. Why is Admin Activity logging enough to catch a public bucket but not someone reading from it?
5. What does the `iam.disableServiceAccountKeyCreation` constraint prevent, and what should workloads use instead of key files?

## Go deeper
- [Hacking the Cloud — GCP](https://hackingthe.cloud/) — GCP-specific techniques and detections
- [ScoutSuite](https://github.com/nccgroup/ScoutSuite) — audit a GCP project you own
- [Cloud shared-responsibility & IAM basics](shared-responsibility-iam.md) — the model all three providers share
