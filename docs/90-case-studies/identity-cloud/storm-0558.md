# Storm-0558: a stolen Microsoft signing key (2023)

| | |
|---|---|
| **Date** | email access from 2023-05-15 (possibly earlier; logs only went back 30 days); detected 2023-06-15/16; disclosed 2023-07-11 |
| **CVE / CVSS** | none: a flaw in Microsoft's cloud service, fixed on Microsoft's side, with no CVE assigned |
| **CISA KEV** | no (no CVE); CISA and FBI published advisory AA23-193A on 2023-07-12 |
| **Affected** | Exchange Online (Outlook Web Access) and Outlook.com mailboxes |
| **Bug class** | cryptographic key compromise, plus missing issuer validation: Exchange Online accepted a token signed with a *consumer* (MSA) key for *enterprise* mailboxes |
| **Impact** | 22 organisations and 503 related personal accounts (the Cyber Safety Review Board's final count), including the US Commerce Secretary and State Department, where about 60,000 emails were taken |

## Timeline
- **2016**: Microsoft creates the consumer (Microsoft account, MSA) signing key that is later stolen.
- **2018-09**: Microsoft publishes one OpenID metadata endpoint listing the signing keys of *both*
  its consumer and enterprise identity systems; mail systems move to it in 2022.
- **2021**: the 2016 key is due to retire in March but stays active, and manual key rotation stops
  after an outage. Between April and August, Storm-0558 compromises a Microsoft engineer's
  account through a laptop from an acquired company. The Board calls this "likely connected", unproven.
- **2023-05-15**: Storm-0558 starts reading email with forged tokens.
- **2023-06-15/16**: the State Department's security team sees mailbox access by an unusual
  application, through an alert it built on `MailItemsAccessed` audit events, and reports it to Microsoft.
- **2023-06-26 to 06-29**: Microsoft finds the tokens were signed with the 2016 MSA key, blocks such
  tokens and replaces the keys.
- **2023-07-11/12**: Microsoft discloses the intrusion; CISA and FBI publish AA23-193A on how to spot it.
- **2023-07-19**: Microsoft announces that the detailed mailbox-access logs will be included in the
  standard (no extra cost) audit tier from September 2023.
- **2023-09-06**: Microsoft says the key most probably leaked through a 2021 crash dump.
  On **2024-03-12** it adds a note that it never found such a crash dump.
- **2024-04-02**: the Cyber Safety Review Board publishes its report: the intrusion "was
  preventable and should never have occurred". How the key was stolen is still unknown.

## How it works
Cloud identity runs on **signed tokens**. When you sign in, an identity provider issues a token
(a JWT) and signs it with its private key. Services check the signature against the provider's
published public keys and then trust what the token says ("this is alice@contoso").
Microsoft runs two providers: **Microsoft account** for consumers (Outlook.com) and **Azure AD /
Entra ID** for organisations. A consumer key should never open an enterprise mailbox.

Three failures lined up:

1. **A long-lived key leaked.** The 2016 consumer signing key should have been retired in 2021.
   How Storm-0558 got it is unknown.
2. **Validation didn't check the issuer.** Microsoft published both systems' keys in one list,
   and its validation library checked that a token was signed by *a* listed key, not that the key
   belonged to the right system. Exchange Online developers assumed the library did the full check.
   So a token signed with the consumer key opened enterprise mailboxes.
3. **A token could mint more tokens.** An OWA API would issue fresh access tokens when shown an
   earlier token, which made the forged tokens more useful.

The actor forged tokens offline and presented them to OWA. **No password, no MFA prompt and no
conditional access policy was ever involved**, so nothing on the victim's side could block it. The
only trace in the victim's tenant was the mail-access audit log, which most victims weren't paying for.

```mermaid
sequenceDiagram
  participant A as Storm-0558
  participant OWA as Exchange Online (OWA)
  participant Lib as Token validation
  participant MB as Victim mailbox
  Note over A: holds the stolen 2016 consumer (MSA) signing key
  A->>A: forge token "user@victim.gov", sign with MSA key
  A->>OWA: REST call with forged bearer token
  OWA->>Lib: is the signature from a published key?
  Lib-->>OWA: yes (issuer/scope not checked)
  OWA->>MB: read mail as the user
  Note over MB: audit log: MailItemsAccessed with an unusual AppId
```

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Steal the key (unknown route) | Microsoft's first theory, a crash dump copied to a corporate network after a compromised engineer account, was withdrawn | [T1552.004 Private Keys](https://attack.mitre.org/techniques/T1552/004/) (likely, unconfirmed) |
| Forge tokens | Sign tokens for target users with the consumer key | [T1606 Forge Web Credentials](https://attack.mitre.org/techniques/T1606/) |
| Use the tokens | Replay the tokens, and tokens minted from them, against OWA | [T1550.001 Application Access Token](https://attack.mitre.org/techniques/T1550/001/) |
| Hide the source | SoftEther VPN proxies, Tor and dedicated token-replay web panels | [T1090.003 Multi-hop Proxy](https://attack.mitre.org/techniques/T1090/003/) |
| Collect | PowerShell and Python scripts download mail through OWA's REST API | [T1114.002 Remote Email Collection](https://attack.mitre.org/techniques/T1114/002/) |

Microsoft and CISA didn't publish an ATT&CK mapping for this case; the IDs above are this cookbook's.

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md); nothing here can be reproduced against a real
cloud, and you shouldn't try. What it teaches an assessor:

- **Signing keys are the crown jewels.** With one key the actor skipped every account control.
  Golden SAML ([SolarWinds](../supply-chain/solarwinds-sunburst.md)) is the on-premises version of the same idea.
- **Check token validation in your own apps.** Apps that validate Entra ID tokens themselves must
  check issuer, audience and tenant, not only the signature. A test can send a token from the wrong
  tenant or issuer to a lab app and confirm it's rejected.
- **Report missing logs as a finding.** If a tenant can't answer "which apps read the CEO's mail last
  month?", that's a gap worth writing up ([reporting](../../30-red-team/reporting.md)).

## Use case: defender side
- **Signals:**
  - `MailItemsAccessed` events (Microsoft 365 Unified Audit Log) for a mailbox from an **application
    ID never seen before** for that mailbox. CISA said it knew of no other log that would have caught this;
  - access from VPN or Tor exit IPs that don't match the user's normal sources;
  - Microsoft's indicators (key thumbprint, proxy IPs), now mostly historic.
- **Mitigation:**
  - Customers needed no patch; Microsoft fixed the validation, replaced keys and blocked the replay.
  - Make sure mail-access auditing is on and retained (CISA advises 12 months hot, 18 cold).
  - Your own apps: use current Microsoft.Identity.Web / MSAL libraries and validate issuer and tenant.
- **What would have broken the chain earlier:** automatic key rotation, keys kept in HSM-backed
  isolated systems, issuer-scoped validation, and default (free) logging for every customer, all of
  which the Board recommended.
- **On Windows:** the attack never touched an endpoint, so EDR and Windows event logs had nothing.
  Exchange Online PowerShell (`Search-UnifiedAuditLog -Operations MailItemsAccessed`) or Microsoft
  Purview audit search gives the export the script below reads.

### Detection in practice
The State Department's alert was simple: know which apps normally read each mailbox, and alert on a
new one. This script does the same over a Unified Audit Log export: either `Export-Csv` from
`Search-UnifiedAuditLog` (it reads the `AuditData` column) or JSON lines:

```python
"""ual_new_appids.py - flag mailbox access by an application never seen for that mailbox before.
Input: a Search-UnifiedAuditLog export (CSV with an AuditData column) or JSON lines of AuditData.
Usage: python3 ual_new_appids.py EXPORT --since 2023-06-01   (records before --since = baseline)"""
import argparse, csv, json, sys
from collections import defaultdict

def records(path):
    with open(path, encoding="utf-8-sig") as f:
        if path.lower().endswith(".csv"):
            for row in csv.DictReader(f):
                yield json.loads(row["AuditData"])
        else:
            for line in f:
                if line.strip():
                    yield json.loads(line)

ap = argparse.ArgumentParser()
ap.add_argument("export"); ap.add_argument("--since", required=True, help="YYYY-MM-DD")
a = ap.parse_args()
seen, new = defaultdict(set), defaultdict(lambda: {"n": 0, "ips": set(), "first": None})
for r in sorted(records(a.export), key=lambda r: r.get("CreationTime", "")):
    if r.get("Operation") != "MailItemsAccessed":
        continue
    box = r.get("MailboxOwnerUPN") or r.get("UserId", "?")
    app = r.get("AppId") or r.get("ClientAppId") or "none"
    if r.get("CreationTime", "") < a.since:
        seen[box].add(app)
    elif app not in seen[box]:
        k = new[(box, app)]
        k["n"] += 1; k["ips"].add(r.get("ClientIPAddress", "?"))
        k["first"] = k["first"] or r.get("CreationTime")
for (box, app), k in sorted(new.items()):
    print(f"NEW-APP {box}  app={app}  events={k['n']}  first={k['first']}  ips={','.join(sorted(k['ips']))}")
print(f"{len(new)} new mailbox/app pairs; baseline covered {len(seen)} mailboxes", file=sys.stderr)
sys.exit(1 if new else 0)
```

A month of baseline is a reasonable start. Expect noise when users adopt a new mail client; the
State Department had false positives too and still triaged each one. In a SIEM, the same logic is a
"first seen" rule keyed on mailbox and AppId ([SIEM](../../40-blue-team/siem-wazuh-elastic-splunk.md)).

## Lab it
There's no lab for the key theft; it needs Microsoft's own signing keys. Practise the detection.

1. **Get audit data.** If you have a Microsoft 365 test tenant with auditing on, run
   `Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-60) -EndDate (Get-Date) -Operations MailItemsAccessed -ResultSize 5000 | Export-Csv ual.csv -NoTypeInformation`.
   Otherwise write a synthetic `sample.jsonl`: one JSON object per line with `CreationTime`,
   `Operation` (`MailItemsAccessed`), `MailboxOwnerUPN`, `AppId` and `ClientIPAddress`.
2. **Build a baseline.** Give two mailboxes a few weeks of events from one AppId (your normal client).
3. **Plant the intrusion.** Add two June events for one mailbox with a new AppId and an unfamiliar IP
   (use documentation ranges such as `198.51.100.0/24`), plus an unrelated `Send` event.
4. **Detect.** `python3 ual_new_appids.py sample.jsonl --since 2023-06-01`; the exit code is 1
   when something is found. Then check which app the AppId belongs to in Entra ID.
5. **Practise with public data.** Splunk's `attack_data` repository has an O365 dataset with many
   AppIds and user agents per user (`datasets/attack_techniques/T1078/o365_multiple_appids_and_useragents_auth`);
   it isn't Storm-0558 data, but it trains the same baselining habit.
6. **Expected output** (illustrative, from the synthetic file):

    ```text
    NEW-APP alice@contoso.example  app=11111111-2222-3333-4444-555555555555  events=2  first=2023-06-15T03:12:00  ips=198.51.100.7,198.51.100.9
    1 new mailbox/app pairs; baseline covered 2 mailboxes
    ```

## Lessons
- Identity tokens are only as trustworthy as the keys and the validation behind them: check issuer,
  audience and tenant, not only the signature ([Azure & Entra ID](../../60-cloud-containers/azure-entra.md)).
- The provider's failure became the customer's problem, and only the customer's logs showed it
  ([shared responsibility](../../60-cloud-containers/shared-responsibility-iam.md)).
- Logging you don't pay for can't save you. Know which audit events your tier records and how long
  it keeps them ([log sources](../../40-blue-team/log-sources.md)).
- Key management is a security control: rotation, expiry alerts and HSM storage
  ([applied crypto attacks](../../70-specialties/applied-crypto-attacks.md)).
- Baseline-and-diff alerts (a new app, device or source for a user) catch attacks that bypass
  authentication entirely ([threat hunting](../../40-blue-team/threat-hunting.md)).

## Sources
- [Microsoft MSRC: Microsoft mitigates China-based threat actor Storm-0558](https://www.microsoft.com/en-us/msrc/blog/2023/07/microsoft-mitigates-china-based-threat-actor-storm-0558-targeting-of-customer-email/) (2023-07-11): scope, start date, fixes
- [Microsoft: Analysis of Storm-0558 techniques](https://www.microsoft.com/en-us/security/blog/2023/07/14/analysis-of-storm-0558-techniques-for-unauthorized-email-access/) (2023-07-14): token minting, tooling, infrastructure, remediation dates
- [Microsoft MSRC: Results of major technical investigations](https://www.microsoft.com/en-us/msrc/blog/2023/09/results-of-major-technical-investigations-for-storm-0558-key-acquisition/) (2023-09-06, addendum 2024-03-12): the validation flaw and the withdrawn crash-dump theory
- [CISA/FBI AA23-193A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-193a): `MailItemsAccessed` and unusual AppId detection, log retention
- [Cyber Safety Review Board report](https://www.cisa.gov/sites/default/files/2025-03/CSRBReviewOfTheSummer2023MEOIntrusion508.pdf) (2024): final counts, the State Department's alert, key-rotation failures, recommendations
- [Microsoft: Expanding cloud logging](https://www.microsoft.com/en-us/security/blog/2023/07/19/expanding-cloud-logging-to-give-customers-deeper-security-visibility/) (2023-07-19): logs moved into the standard tier
