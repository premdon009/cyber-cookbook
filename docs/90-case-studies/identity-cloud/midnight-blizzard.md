# Midnight Blizzard: Microsoft's corporate email (2023–24)

| | |
|---|---|
| **Date** | activity from late November 2023; detected 2024-01-12; email access removed about 2024-01-13; disclosed 2024-01-19 |
| **CVE / CVSS** | none: Microsoft said the attack "was not the result of a vulnerability in Microsoft products or services" |
| **CISA KEV** | no (no CVE); CISA issued Emergency Directive 24-02 on 2024-04-02 for agencies whose mail with Microsoft was stolen |
| **Affected** | a legacy, non-production Microsoft test tenant, a legacy test OAuth app with elevated rights, and Microsoft corporate Exchange Online mailboxes |
| **Bug class** | identity hygiene: no MFA on a forgotten test account, plus an over-privileged OAuth application |
| **Impact** | "a very small percentage" of corporate mailboxes, including senior leadership, security and legal staff (no count was published); secrets found in the mail were later used to reach "some" source-code repositories and internal systems |

## Timeline
- **2023-11 (late)**: Midnight Blizzard (also called APT29, NOBELIUM and Cozy Bear; the US and UK
  attribute it to Russia's SVR) starts a password spray against a legacy test tenant.
- **2024-01-12**: Microsoft's security team detects the intrusion in corporate systems; the actor's
  mail access is removed on or about 2024-01-13.
- **2024-01-19**: Microsoft discloses it in an MSRC blog and an SEC Form 8-K (Item 1.05). The 8-K
  cover's "2024-01-17" is the date of the earliest event reported, not the filing date.
- **2024-01-25**: Microsoft Threat Intelligence publishes guidance for responders: the OAuth chain,
  `full_access_as_app`, EWS and hunting queries.
- **2024-02-26**: CISA, the UK NCSC and partners publish AA24-057A on SVR's cloud-access tradecraft.
- **2024-03-08**: Microsoft says the actor used secrets from the stolen mail against source-code
  repositories and internal systems, and that password spraying rose as much as tenfold in February.
- **2024-04-02**: CISA Emergency Directive 24-02 orders affected agencies to analyse the stolen
  correspondence and reset any credentials in it by 2024-04-30. The same day, the Cyber Safety Review
  Board's [Storm-0558](storm-0558.md) report cites this intrusion as more evidence that Microsoft's
  security culture needed an overhaul. CISA closed ED 24-02 on 2026-01-08.

## How it works
No bug and no malware were involved. The chain was weak authentication on an account nobody was
watching, an app holding far more permission than it needed, and a mail API with tenant-wide reach.

1. **Password spray.** The actor tried a few common passwords against a limited set of accounts,
   slowly, to stay under lockout thresholds. Traffic came through **residential proxies**, so each
   attempt looked like a home broadband user and IP blocklists were useless.
2. **A forgotten test tenant.** One hit was an account in a legacy, non-production test tenant with
   **no MFA**. The guessed password was enough.
3. **A legacy OAuth app.** That account could manage a legacy test OAuth application that held
   **elevated access to Microsoft's corporate tenant**. In Entra ID, an app can hold *application*
   (app-only) permissions that act without any signed-in user, so user MFA never applies to it.
4. **New apps, new user.** The actor created new malicious OAuth apps and a new user to consent to
   them, then used the legacy app to grant the Exchange Online role **`full_access_as_app`**, which
   lets an app open **every mailbox** in the tenant.
5. **Read mail.** The apps authenticated as themselves and read the target mailboxes through
   **Exchange Web Services (EWS)**. They first went after what Microsoft knew about Midnight Blizzard itself.

```mermaid
flowchart LR
  A[Password spray<br/>via residential proxies] --> B[Test-tenant account<br/>no MFA]
  B --> C[Legacy test OAuth app<br/>elevated rights in corp tenant]
  C --> D[New malicious OAuth apps<br/>+ new consenting user]
  D -->|grant full_access_as_app| E[Exchange Online]
  E -->|EWS, app-only| F[Leadership, security,<br/>legal mailboxes]
  F --> G[Secrets in mail reused<br/>against source repos]
```

The lesson Microsoft drew was about legacy systems: under its Secure Future Initiative it said it
would "apply current security standards to Microsoft-owned legacy systems … even if this causes disruption".

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Spray passwords | Few attempts per account, spread over time, through residential proxies | [T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/), [T1090.002 External Proxy](https://attack.mitre.org/techniques/T1090/002/) |
| Sign in | Valid credentials for a no-MFA test-tenant account | [T1078.004 Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/) |
| Create identities | New OAuth apps and a new user to consent to them | [T1136.003 Cloud Account](https://attack.mitre.org/techniques/T1136/003/) |
| Grant mail access | Assign `full_access_as_app` to the new apps through the legacy app | [T1098.002 Additional Email Delegate Permissions](https://attack.mitre.org/techniques/T1098/002/), [T1098.003 Additional Cloud Roles](https://attack.mitre.org/techniques/T1098/003/) |
| Collect | Read mailboxes over EWS with app-only tokens | [T1114.002 Remote Email Collection](https://attack.mitre.org/techniques/T1114/002/) |

T1110.003, T1078.004 and T1090.002 come from AA24-057A, which describes SVR's cloud tradecraft in
general. The rest are this cookbook's mapping; Splunk files its `full_access_as_app` dataset under T1098.002.

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). Spraying passwords against a tenant you don't own
is illegal; the useful assessor's view is what to look for in a tenant you're engaged to review:

- **Find the forgotten tenants.** Test, demo and acquired-company tenants often miss the MFA and
  conditional access rules of the main tenant. Scoping should ask for them explicitly
  ([methodology and scoping](../../30-red-team/methodology-scoping-roe.md)).
- **Read app permissions, not just user roles.** An app with `full_access_as_app`, `Mail.Read`
  (application) or `EWS.AccessAsUser.All` is a mail-reading account that MFA never touches. Whoever
  owns the app registration owns that power.
- **Check what credentials sit in mailboxes.** A review that finds API keys or passwords sent by
  email has found the next stage of this attack ([reporting](../../30-red-team/reporting.md)).

## Use case: defender side
- **Signals:**
  - Entra ID Protection password-spray and unfamiliar-sign-in alerts; many accounts each failing a
    few times from residential IP ranges;
  - Entra audit log events granting an app an Exchange or Graph mail permission (`Add app role
    assignment to service principal`, `Consent to application`), especially by an app or a user
    created minutes earlier;
  - `MailItemsAccessed` or EWS calls by an app reading many mailboxes; Defender for Cloud Apps has
    alerts for "app with application-only permissions accessing numerous emails" and EWS call spikes.
- **Ready-made content:** Microsoft Sentinel's "OAuth application granted full_access_as_app" rule;
  SigmaHQ's `azure_app_role_added.yml`, `azure_app_privileged_permissions.yml` and
  `azure_identity_protection_password_spray.yml`.
- **Mitigation:**
  - MFA on every account in every tenant, or delete the legacy tenant;
  - review every app with app-only mail permissions and remove those not needed;
  - scope the rest with **RBAC for Applications** in Exchange Online, so an app reaches only named mailboxes;
  - never send secrets by email; rotate any that were.
- **On Windows:** the intrusion was cloud-only, so endpoint logs saw nothing. Hybrid estates still
  see spraying on-premises as bursts of 4625 or 4771 events across many accounts
  ([event logs](../../20-windows/event-logs.md)). In Exchange Online PowerShell,
  `Get-ManagementRoleAssignment -Role ApplicationImpersonation -GetEffectiveUsers` lists who can impersonate mailboxes.

### Detection in practice
Grants that give an app tenant-wide mail access are rare and high-value, so alert on every one.
This script reads an Entra ID audit log export (a Microsoft Graph `directoryAudits` JSON, a JSON
list, or JSON lines) and prints each grant that mentions a mail permission:

```python
"""entra_mail_app_grants.py - find Entra ID audit events that give an app tenant-wide mailbox access.
Input: Entra audit logs as JSON (a Graph directoryAudits export: a list, {"value": [...]}, or JSON lines).
Usage: python3 entra_mail_app_grants.py audit.json"""
import json, sys

ACTIVITIES = {"Add app role assignment to service principal", "Consent to application",
              "Add delegated permission grant", "Add service principal", "Add application"}
RISKY = ("full_access_as_app", "EWS.AccessAsUser.All", "Mail.Read", "Mail.ReadWrite",
         "Mail.Send", "MailboxSettings.ReadWrite", "ApplicationImpersonation")

def load(path):
    text = open(path, encoding="utf-8-sig").read().strip()
    if text.startswith("["):
        return json.loads(text)
    if text.startswith("{") and "\n{" not in text:
        doc = json.loads(text)
        return doc.get("value", [doc])
    return [json.loads(l) for l in text.splitlines() if l.strip()]

hits = 0
for e in sorted(load(sys.argv[1]), key=lambda e: e.get("activityDateTime", "")):
    act = e.get("activityDisplayName", "")
    if act not in ACTIVITIES:
        continue
    blob = json.dumps(e.get("targetResources", []))
    found = [p for p in RISKY if p in blob]
    if not found:
        continue
    who = e.get("initiatedBy") or {}
    actor = (who.get("user") or {}).get("userPrincipalName") or (who.get("app") or {}).get("displayName") or "?"
    target = ", ".join(t.get("displayName") or "?" for t in e.get("targetResources", []))
    print(f"{e.get('activityDateTime', '?')}  {act}  by={actor}  target={target}  perms={','.join(found)}")
    hits += 1
sys.exit(1 if hits else 0)
```

`Mail.Read` also matches delegated grants to ordinary mail apps, so expect some benign hits; keep an
allowlist of approved app IDs. An app as the initiator (`by=` an app name, not a user) granting a
mail role to another app is the pattern seen here, and is worth an immediate look. In a SIEM this is
a single-event rule on the audit log ([detection engineering](../../40-blue-team/detection-engineering-sigma.md)).

## Lab it
Don't spray anything. Practise the permission review and the detection.

1. **Get audit data.** In a Microsoft 365 test tenant you own, export Entra audit logs from the
   portal (Audit logs → Download → JSON) or with Microsoft Graph (`GET /auditLogs/directoryAudits`).
   Otherwise write a synthetic `audit.json` of the form `{"value": [...]}`, each event having
   `activityDateTime`, `activityDisplayName`, `initiatedBy` and `targetResources`.
2. **Plant benign events.** Add an `Add user` event and a `Consent to application` event that
   grants only `User.Read openid` to a calendar app.
3. **Plant the attack.** Add an `Add application` event for `MailSyncTool`, then an `Add app role
   assignment to service principal` event initiated by the app `LegacyTestApp`, targeting
   `Office 365 Exchange Online` with a modified property `AppRole.Value` = `full_access_as_app`.
4. **Detect.** `python3 entra_mail_app_grants.py audit.json`; the exit code is 1 when something is found.
5. **Practise with public data.** Splunk's `attack_data` repository has the same grant recorded from
   a real tenant: `datasets/attack_techniques/T1098.002/o365_full_access_as_app_permission_assigned`
   (Office 365 management activity format, so the field names differ; adapt the script), and
   `T1110.003/o365_distributed_spray` for the spray.
6. **Expected output** (illustrative, from the synthetic file):

    ```text
    2023-12-01T10:07:00Z  Add app role assignment to service principal  by=LegacyTestApp  target=Office 365 Exchange Online  perms=full_access_as_app
    ```

## Lessons
- MFA has to cover every account in every tenant, including test and legacy ones nobody remembers
  ([Azure & Entra ID](../../60-cloud-containers/azure-entra.md)).
- App-only permissions are identities too: review them like admin accounts and scope them to the
  smallest set of mailboxes ([shared responsibility and IAM](../../60-cloud-containers/shared-responsibility-iam.md)).
- Password spraying is slow and quiet; detect it across many accounts, not per account
  ([threat hunting](../../40-blue-team/threat-hunting.md)).
- Email is not a secrets store. Credentials sent by mail became the actor's next foothold
  ([incident response](../../40-blue-team/incident-response-lifecycle.md)).

## Sources
- [Microsoft MSRC: Microsoft actions following attack by nation state actor Midnight Blizzard](https://www.microsoft.com/en-us/msrc/blog/2024/01/microsoft-actions-following-attack-by-nation-state-actor-midnight-blizzard) (2024-01-19): first disclosure, dates, password spray on a legacy test tenant, no vulnerability
- [Microsoft: Midnight Blizzard guidance for responders](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/) (2024-01-25): OAuth chain, `full_access_as_app`, EWS, residential proxies, detections and mitigations
- [Microsoft MSRC: Update on Microsoft actions](https://www.microsoft.com/en-us/msrc/blog/2024/03/update-on-microsoft-actions-following-attack-by-nation-state-actor-midnight-blizzard) (2024-03-08): source repositories, secrets in email, tenfold spraying
- [Microsoft Form 8-K](https://www.sec.gov/Archives/edgar/data/789019/000119312524011295/d708866d8k.htm) (2024-01-19): Item 1.05, start, detection and removal dates
- [CISA ED 24-02](https://www.cisa.gov/news-events/directives/ed-24-02-mitigating-significant-risk-nation-state-compromise-microsoft-corporate-email-system): required agency actions, later closed
- [CISA/NCSC AA24-057A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-057a): SVR cloud-access tradecraft and ATT&CK mapping
