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
    gcloud projects get-iam-policy <PROJECT_ID>          # all bindings on the project
    gcloud iam service-accounts list                     # service accounts (impersonation targets)
    gsutil iam get gs://<bucket>                          # is the bucket exposed to allUsers?
    ```

=== "Windows"

    ```powershell
    # gcloud is the same cross-platform CLI on Windows. Check for SA keys (prefer zero):
    gcloud iam service-accounts keys list --iam-account <sa>@<proj>.iam.gserviceaccount.com
    # Blue side: query admin-activity audit logs for new bindings:
    gcloud logging read 'protoPayload.methodName="SetIamPolicy"' --limit 10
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

## Lab it
1. Lab: a GCP free-tier project you own
2. Create a least-privilege custom role and a service account; try (and fail) to use it for an action it lacks, then find the denial in audit logs
3. Open a test bucket to `allUsers`, detect it, and lock it with Public Access Prevention

!!! warning "Free tier & cost"
    Stay in the free tier, set a **budget alert**, and delete the project when finished. Service-account
    keys are real long-lived credentials — avoid creating them at all; if you must, delete them after.

## Check yourself
1. Why is a role granted at the folder level riskier than the same role at a single project?
2. How is service-account impersonation the GCP analogue of AWS `AssumeRole`?
3. Which audit-log type must you *enable* to see someone reading an object from a bucket?

## Go deeper
- [Hacking the Cloud — GCP](https://hackingthe.cloud/) — GCP-specific techniques and detections
- [ScoutSuite](https://github.com/nccgroup/ScoutSuite) — audit a GCP project you own
- [Cloud shared-responsibility & IAM basics](shared-responsibility-iam.md) — the model all three providers share
