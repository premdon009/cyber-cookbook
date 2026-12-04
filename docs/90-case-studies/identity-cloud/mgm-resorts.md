# MGM Resorts and Caesars: the help-desk call (2023)

| | |
|---|---|
| **Date** | MGM: systems shut down from about 2023-09-10, statement 2023-09-12, guest systems restored by early October. Caesars: data theft determined 2023-09-07, disclosed 2023-09-14 |
| **CVE / CVSS** | none: the way in was a business process, not software |
| **CISA KEV** | no (no CVE); CISA and the FBI issued advisory AA23-320A on the group, Scattered Spider, on 2023-11-16 |
| **Affected** | MGM's US properties (hotel, casino and booking systems); Caesars' loyalty-programme database |
| **Bug class** | identity: an IT help desk that could be talked into resetting a privileged user's credentials and MFA, plus too much power in the identity provider |
| **Impact** | MGM estimated a hit of about **USD 100 million** to September 2023 adjusted property EBITDAR, plus under USD 10 million in one-off costs; customer names, contact details, dates of birth and driving-licence numbers taken, and for a limited number SSNs or passport numbers. Caesars said a copy of its loyalty database was taken, including licence and/or SSNs for "a significant number" of members |

## Timeline
- **2023-08-31**: Okta warns that "multiple US-based Okta customers" reported callers persuading
  their IT service desks to reset all MFA factors for highly privileged users. Its indicators cover
  2023-07-29 to 2023-08-19; it names no victims.
- **2023-09-07**: Caesars determines that a copy of its loyalty-programme database was taken after a
  social-engineering attack on an outsourced IT support vendor.
- **2023-09-10**: MGM starts shutting systems down (press). The ransomware group ALPHV (BlackCat)
  later claimed its access began on 2023-09-08 and that it encrypted ESXi hosts on 2023-09-11.
- **2023-09-12**: MGM says it has identified a "cybersecurity issue", notified law enforcement and
  shut down certain systems; filed with the SEC the next day.
- **2023-09-14**: Caesars files its SEC 8-K; ALPHV posts its version of the MGM attack.
- **2023-10-05**: MGM's 8-K puts the September hit at about USD 100 million, lists the data taken,
  and says virtually all guest-facing systems are restored.
- **2023-10-25**: Microsoft publishes its profile of Octo Tempest (its name for the group), now an
  ALPHV ransomware affiliate, covering help-desk social engineering and ESXi encryption.
- **2023-11-16**: CISA and the FBI publish AA23-320A on Scattered Spider, updated in 2025.
- **2025-09**: a teenager surrenders in Las Vegas and faces juvenile charges, including extortion,
  over the Caesars and MGM attacks (Las Vegas police). The next day the US DOJ charges UK national
  Thalha Jubair over Scattered Spider attacks whose victims paid more than USD 115 million; that
  complaint names neither casino. Both are allegations, not convictions.

## How it works
The attackers didn't break any software. They called the people who reset passwords.

1. **Pick a target.** Find a privileged employee and enough personal detail to impersonate them:
   name, role, employee ID, often from LinkedIn and data breaches. Press reports say this is how
   the MGM call began; MGM has not confirmed it.
2. **Call the help desk.** Pose as that employee, pass the verification questions with the
   harvested details, and ask for a password reset and a new MFA device. Okta saw callers ask for
   *all* factors on **Super Administrator** accounts to be reset.
3. **Take over the identity provider.** With a super-admin session the actor changes the identity
   layer itself: grants admin roles to more accounts, weakens MFA policies, and can add a second
   **identity provider** the attacker controls so they can sign in as any user (Okta calls this
   cross-tenant impersonation; the Entra ID equivalent is adding a federated domain).
4. **Spread.** Single sign-on now opens every connected app. CISA describes the group installing
   legitimate remote-access tools, searching SharePoint and chat for credentials and for the
   defenders' own incident channels, and finding vCenter and backups.
5. **Encrypt the hypervisors.** Encrypting VMware ESXi hosts takes down every virtual machine on
   them at once. ALPHV said it encrypted more than 100 ESXi hosts at MGM; MGM has never confirmed the
   method or the number, saying only that it shut systems down to contain the attack.

```mermaid
flowchart LR
  A[OSINT: privileged employee<br/>name, role, details] --> B[Call IT help desk<br/>posing as employee]
  B --> C[Password + MFA reset<br/>for admin account]
  C --> D[Identity provider<br/>super admin]
  D --> E[More admins, weaker policy,<br/>rogue IdP federation]
  E --> F[SSO into apps, servers,<br/>vCenter, data]
  F --> G[Data theft +<br/>ESXi ransomware]
```

The two casinos made different choices. Caesars reportedly paid about USD 15 million of a USD 30
million demand and stayed open. Its filings never mention a ransom; the figure comes from press
reports and, in 2025, from a Clark County prosecutor in court. MGM did not negotiate, according to
ALPHV, and its systems were down for days.

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Research the target | Names and roles of privileged staff | [T1589 Gather Victim Identity Information](https://attack.mitre.org/techniques/T1589/) |
| Call the help desk | Voice call impersonating an employee | [T1566.004 Spearphishing Voice](https://attack.mitre.org/techniques/T1566/004/), [T1684.001 Impersonation](https://attack.mitre.org/techniques/T1684/001/) (formerly T1656) |
| Reset MFA | New factor enrolled for the hijacked account | [T1556.006 Multi-Factor Authentication](https://attack.mitre.org/techniques/T1556/006/) |
| Hold the IdP | Admin roles granted; a rogue identity provider trusted | [T1098.003 Additional Cloud Roles](https://attack.mitre.org/techniques/T1098/003/), [T1484.002 Trust Modification](https://attack.mitre.org/techniques/T1484/002/) |
| Through a vendor | Caesars: an outsourced IT support vendor was the target | [T1199 Trusted Relationship](https://attack.mitre.org/techniques/T1199/) |
| Keep access | Legitimate remote-management tools | [T1219 Remote Access Tools](https://attack.mitre.org/techniques/T1219/) |
| Impact | Ransomware on ESXi (ALPHV claim for MGM) | [T1486 Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/) |

The techniques come from CISA's AA23-320A, which describes the group in general; it names neither
casino. T1656 Impersonation in the advisory is T1684.001 in the current ATT&CK release.

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). Vishing a real help desk is social engineering of
real people: only with written consent that names the help desk, the scenarios and a safe word. In
an authorised test, the questions are:

- **What does the help desk ask before a reset?** If the answers are things on LinkedIn or in a
  breach dump, the control is a formality ([OSINT recon](../../30-red-team/osint-recon.md)).
- **Can privileged accounts be reset by phone at all?** A help desk that can reset a super admin
  is itself a super admin.
- **Are vendors held to the same rules?** Caesars' entry was an outsourced support vendor.
- Report the process gap, not the person who took the call; scoring individuals makes help desks
  hide mistakes ([reporting](../../30-red-team/reporting.md)).

## Use case: defender side
- **Signals (Okta System Log event types):**
  - `user.mfa.factor.reset_all` or `user.mfa.factor.deactivate` on a privileged account, especially
    when the reset is done by the help desk;
  - soon after, that account doing admin work: `user.account.privilege.grant`,
    `group.privilege.grant`, `policy.lifecycle.update`, and above all `system.idp.lifecycle.create`
    (a new identity provider) in an org that doesn't use inbound federation;
  - `user.authentication.auth_via_IDP` sign-ins through that new identity provider;
  - in Entra ID, audit events for new federated domains or changed federation settings.
- **Ready-made content:** SigmaHQ's `okta_mfa_reset_or_deactivated.yml`,
  `okta_admin_role_assigned_to_user_or_group.yml`, `okta_identity_provider_created.yml`,
  `azure_federation_modified.yml` and the ESXi `esxcli` rules (VM kill, user creation); Okta's
  advisory includes System Log queries for each step.
- **Mitigation:**
  - no phone resets for privileged accounts; verify callers out of band (call back on a number from
    the HR system, video check, manager approval);
  - phishing-resistant MFA, including for enrolment and recovery;
  - Okta: Protected Actions, re-authentication for the admin console, and a minimal role allowed to
    create identity providers; Entra ID: Privileged Identity Management with time-bound roles;
  - ESXi: lockdown mode, SSH off, logs forwarded off the host, management network separated;
  - offline, immutable backups (CISA's list).
- **On Windows:** hybrid estates see the next stage on-premises: new RMM tools installing (Sysmon
  event 1 or 4688 for ScreenConnect, AnyDesk, ngrok and similar; see [Sysmon](../../20-windows/sysmon.md))
  and AD group changes (4728, 4732, 4756 members added to privileged groups; see [event logs](../../20-windows/event-logs.md)).

### Detection in practice
Each event alone is routine: help desks reset MFA every day, and admins grant roles. The order is
the signal: a privileged account's factors are reset, then that account makes identity-admin changes
within hours. This script reads Okta System Log events (the `/api/v1/logs` JSON, a list or JSON lines):

```python
"""okta_reset_then_admin.py - find a help-desk style takeover in the Okta System Log: a user's MFA
factors are reset, then that same user makes identity-admin changes soon after.
Input: Okta System Log events as JSON (a list from /api/v1/logs, or JSON lines).
Usage: python3 okta_reset_then_admin.py events.json [hours]"""
import json, sys
from datetime import datetime, timedelta

HOURS = timedelta(hours=float(sys.argv[2]) if len(sys.argv) > 2 else 12)
RESET = {"user.mfa.factor.reset_all", "user.mfa.factor.deactivate"}
ADMIN = {"user.account.privilege.grant", "group.privilege.grant",      # admin roles handed out
         "system.idp.lifecycle.create", "system.idp.lifecycle.update",  # new or changed identity provider
         "policy.lifecycle.update", "policy.lifecycle.delete",          # sign-on / MFA policy weakened
         "user.mfa.factor.reset_all"}                                   # the new admin resets others

def load(path):
    text = open(path, encoding="utf-8-sig").read().strip()
    return json.loads(text) if text.startswith("[") else [json.loads(l) for l in text.splitlines() if l.strip()]

def when(e):
    return datetime.fromisoformat(e["published"].replace("Z", "+00:00"))

def actor(e):
    return ((e.get("actor") or {}).get("alternateId") or "?").lower()

resets = {}                                  # user whose factors were reset -> (time, by whom)
hits = 0
for e in sorted(load(sys.argv[1]), key=when):
    et = e.get("eventType", "")
    if (e.get("outcome") or {}).get("result", "SUCCESS") != "SUCCESS":
        continue
    a = actor(e)
    if a in resets and et in ADMIN and when(e) - resets[a][0] <= HOURS:
        t0, by = resets[a]
        tgt = ", ".join((t.get("alternateId") or t.get("displayName") or "?") for t in e.get("target") or [])
        print(f"{e['published']}  {a}  {et}  target={tgt}  ip={(e.get('client') or {}).get('ipAddress', '?')}  "
              f"<- factors reset {int((when(e) - t0).total_seconds() // 60)} min earlier by {by}")
        hits += 1
    if et in RESET:
        for t in e.get("target") or []:
            if t.get("type") == "User":
                resets[(t.get("alternateId") or "?").lower()] = (when(e), a)
sys.exit(1 if hits else 0)
```

A hit is worth a phone call to the real account owner on a known number before anything else. The
same pairing works in a SIEM as a two-event sequence rule ([detection engineering](../../40-blue-team/detection-engineering-sigma.md)).

## Lab it
Don't call anyone's help desk. Practise the detection and the process.

1. **Build System Log data.** Write a synthetic `okta.json`: a list of events with `published`,
   `eventType`, `actor.alternateId`, `client.ipAddress`, `outcome.result` and `target` (each target
   with `type` and `alternateId`). A free Okta developer org shows the real shape in its System Log.
2. **Plant benign noise.** The help desk resets an ordinary user's factors and the user just signs
   in; an admin grants a role with no reset beforehand.
3. **Plant the takeover.** The help desk resets all factors for `sa.ops`; 30 minutes later `sa.ops`
   signs in from a new IP, creates an identity provider, then grants an admin role to a service account.
4. **Detect.** Run `python3 okta_reset_then_admin.py okta.json`, then with a 0.5-hour window
   (`… okta.json 0.5`): both hits drop out, which is the cost of a tight window.
5. **Practise with public data.** Splunk's `attack_data` repository has Okta recordings, for example
   `datasets/attack_techniques/T1556.006/okta_mfa_method_disabled` and
   `T1098.005/okta_new_device_enrolled`, plus ESXi ones such as `T1529/esxi_bulk_vm_termination`.
6. **Tabletop the call.** Write your help desk's reset script for a super admin, then have a
   colleague try to pass it using only public information about you.
7. **Expected output** (illustrative, from the synthetic data):

    ```text
    2023-09-08T16:44:00Z  sa.ops@corp.example  system.idp.lifecycle.create  target=Partner SSO  ip=203.0.113.90  <- factors reset 39 min earlier by helpdesk2@corp.example
    2023-09-08T16:52:00Z  sa.ops@corp.example  user.account.privilege.grant  target=svc-sync@corp.example  ip=203.0.113.90  <- factors reset 47 min earlier by helpdesk2@corp.example
    ```

## Lessons
- The help desk is part of the authentication system. Its reset process needs the same strength as
  the MFA it resets ([Azure & Entra ID](../../60-cloud-containers/azure-entra.md)).
- Identity-provider admin is the new domain admin; protect it with just-in-time access and alert on
  every change to trust settings ([AD hardening](../../20-windows/ad-hardening.md)).
- Hypervisors concentrate risk: one compromised ESXi host takes down every VM on it
  ([virtualization and containers](../../00-foundations/virtualization-and-containers.md)).
- Run the response on out-of-band channels: the group read victims' own chat and joined incident
  calls ([incident response](../../40-blue-team/incident-response-lifecycle.md)).
- [Uber 2022](uber-2022.md) is the push-fatigue version of the same idea; [Snowflake](snowflake.md)
  shows stolen passwords without MFA at scale.

## Sources
- [MGM Resorts 8-K](https://www.sec.gov/Archives/edgar/data/789570/000119312523233855/d502352d8k.htm) (filed 2023-09-13): the first statement and shutdown
- [MGM Resorts 8-K](https://www.sec.gov/Archives/edgar/data/789570/000119312523251667/d461062d8k.htm) (2023-10-05): USD 100 million estimate, data taken, restoration
- [Caesars Entertainment 8-K](https://www.sec.gov/Archives/edgar/data/1590895/000119312523235015/d537840d8k.htm) (2023-09-14): outsourced IT support vendor, loyalty database
- [Okta: Cross-tenant impersonation, prevention and detection](https://sec.okta.com/articles/2023/08/cross-tenant-impersonation-prevention-and-detection) (2023-08-31): help-desk resets of super admins, rogue identity providers, System Log queries
- [CISA/FBI AA23-320A: Scattered Spider](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a) (2023-11-16, updated 2025): TTPs, ATT&CK mapping, mitigations
- [Microsoft: Octo Tempest crosses boundaries](https://www.microsoft.com/en-us/security/blog/2023/10/25/octo-tempest-crosses-boundaries-to-facilitate-extortion-encryption-and-destruction/) (2023-10-25): ALPHV affiliation, ESXi focus, federation abuse
- [US DOJ: UK national charged over Scattered Spider attacks](https://www.justice.gov/opa/pr/united-kingdom-national-charged-connection-multiple-cyber-attacks-including-critical) (2025-09-18): Jubair complaint, more than USD 115 million paid
- [KLAS via Yahoo News: teen accused in casino cyberattacks](https://www.yahoo.com/news/articles/15-old-accused-major-casino-194925969.html) (2025-09-24): juvenile charges; prosecutor's statement on the Caesars payment (allegations; MGM disputed the prosecutor's loss figure)
- [BleepingComputer: MGM casino's ESXi servers allegedly encrypted](https://www.bleepingcomputer.com/news/security/mgm-casinos-esxi-servers-allegedly-encrypted-in-ransomware-attack/) (2023-09-14): ALPHV's claims (attacker statements, unverified)
