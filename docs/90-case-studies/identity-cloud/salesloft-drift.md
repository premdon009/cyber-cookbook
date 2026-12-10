# Salesloft Drift → Salesforce: OAuth token theft at scale (UNC6395, 2025)

| | |
|---|---|
| **Date** | data theft observed **2025-08-08 to 2025-08-18**; tokens revoked 2025-08-20; public disclosure 2025-08-26. Root-cause access reached back to **2025-03-22** |
| **CVE / CVSS** | **n/a** — no product vulnerability. Google and Salesforce both state the access came from stolen OAuth tokens of the Drift integration, "not… a vulnerability within the core Salesforce platform" |
| **CISA KEV** | **n/a**. The FBI published **FLASH CU-000234-MW / FLASH-20250912-001** (2025-09-12) with indicators for this activity (tracked as UNC6395) and the separate UNC6040 campaign |
| **Affected** | Salesforce (and some Google Workspace) tenants of organisations that had connected the **Salesloft Drift** chatbot. Named victims include Cloudflare, Palo Alto Networks and Zscaler. Counts differ: victims and researchers describe "hundreds of organizations"; Salesforce described a "small number of customers' org data" affected — no primary source gives an exact figure |
| **Bug class** | abuse of a **trusted third-party SaaS integration** — valid OAuth access *and refresh* tokens stolen from the vendor and replayed against customers' data, bypassing each customer's own login, MFA and SSO |
| **Impact** | mass export of Salesforce objects (Cases, Accounts, Users, Opportunities, Contacts) and automated mining of the stolen records for embedded secrets — AWS keys (AKIA…), Snowflake tokens, passwords — to pivot into further systems |

## Timeline
- **2025-03-22 → June 2025**: the actor accesses Salesloft's **GitHub account**, downloads repositories,
  adds a guest user and sets up workflows, and enumerates secrets with personal access tokens; it then
  reaches Drift's **AWS** environment and steals customers' integration **OAuth tokens** (per Salesloft
  relaying Mandiant's findings; the initial GitHub-compromise method was not disclosed).
- **2025-08-08 → 2025-08-18**: using the stolen Drift tokens, the actor queries and bulk-exports data
  from customers' Salesforce tenants. On **2025-08-09** separate "Drift Email" tokens are used to read
  mail from a very small number of Google Workspace accounts (single-sourced to Google).
- **2025-08-20**: Salesloft and Salesforce **revoke all active Drift access and refresh tokens** and
  pull the app from AppExchange — ending the access path.
- **2025-08-26**: Google Threat Intelligence Group (GTIG) and Salesloft publish advisories and IOCs,
  tracking the actor as **UNC6395**.
- **2025-08-28**: GTIG widens the scope beyond Salesforce; Salesforce disables all Salesloft
  integrations. **2025-09-05**: Drift is taken offline. **2025-09-12**: FBI FLASH published.

## How it works
A SaaS integration like Drift is a **Connected App**: after an admin authorises it once, the vendor
holds an OAuth **access token** (short-lived) and a **refresh token** (long-lived) that mints new
access tokens without anyone logging in again. Those tokens *are* the credential — and they live on the
vendor's side, outside the customer's identity controls.

1. **Compromise the vendor, not the customer.** The actor got into Salesloft's own developer estate
   (GitHub → AWS) and stole the pool of customer OAuth tokens Drift stored there.
2. **Replay the token against each tenant.** Each stolen token already carried the customer's granted
   scopes. API calls made with it never hit the customer's SSO or MFA prompt, because the interactive
   login happened at authorisation time — a refresh token simply re-mints access. (This is standard
   OAuth 2.0 behaviour, not a product flaw.)
3. **Recon, then bulk-export.** The actor ran `SELECT COUNT()` across Account, Case, Opportunity and
   User to size each tenant, then pulled records — including high-`LIMIT` **Bulk API** jobs over Case
   text — and in at least one tenant **deleted the query jobs** afterwards to slow investigators (the
   underlying event logs survived).
4. **Mine the loot for more credentials.** The stolen records were searched for `AKIA` AWS keys,
   Snowflake tokens, and `password`/`secret`/`key` strings — turning one SaaS breach into keys for many
   downstream systems. The actor often arrived over **Tor** and anonymising proxies.

```mermaid
flowchart LR
  A[compromise Salesloft<br/>GitHub -> AWS] --> B[steal pool of customer<br/>Drift OAuth access+refresh tokens]
  B --> C[replay token per tenant<br/>no SSO/MFA prompt]
  C --> D[COUNT recon, then Bulk API<br/>export Cases/Accounts/Users]
  D --> E[mine records for AKIA keys,<br/>Snowflake tokens, passwords]
  E --> F[pivot into downstream<br/>AWS / Snowflake / SaaS]
```

!!! note "Attribution: what is and isn't confirmed"
    GTIG tracks the actor as **UNC6395**; the FBI treats it as distinct from **UNC6040** (the vishing +
    Data Loader cluster whose victims got ShinyHunters extortion emails). No primary source links
    UNC6395 to ShinyHunters — GTIG's Austin Larsen said there was "no compelling evidence to attribute
    the Salesloft activity to ShinyHunters or to other known groups at this time." Treat press and actor
    claims (record counts, group names) as unconfirmed; see the [verification notes](../verification-notes.md).

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Initial access | Trusted Drift↔Salesforce integration abused | [T1199 Trusted Relationship](https://attack.mitre.org/techniques/T1199/) |
| Collection (vendor) | Salesloft code repositories downloaded | [T1213.003 Code Repositories](https://attack.mitre.org/techniques/T1213/003/) |
| Credential access | Customer OAuth tokens stolen from Drift's AWS | [T1528 Steal Application Access Token](https://attack.mitre.org/techniques/T1528/) |
| Lateral / access | Stolen token replayed against each tenant | [T1550.001 Application Access Token](https://attack.mitre.org/techniques/T1550/001/) |
| Collection | Automated SOQL / Bulk API export of CRM objects | [T1119 Automated Collection](https://attack.mitre.org/techniques/T1119/) |
| Credential access | Exported records mined for AWS/Snowflake secrets | [T1552.001 Credentials In Files](https://attack.mitre.org/techniques/T1552/001/) |
| Command & control | Activity routed through Tor / proxies | [T1090.003 Multi-hop Proxy](https://attack.mitre.org/techniques/T1090/003/) |
| Exfiltration | Data pulled out over the Salesforce API | [T1567 Exfiltration Over Web Service](https://attack.mitre.org/techniques/T1567/) |
| Defense evasion | Bulk query jobs deleted after export | [T1070 Indicator Removal](https://attack.mitre.org/techniques/T1070/) |

None of the primary sources cites ATT&CK IDs; this mapping is the cookbook's. T1199 and T1528 are the
spine — a trusted integration's token stolen and replayed.

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). The authorised analogue is auditing *your own*
third-party SaaS integrations and the blast radius of the tokens they hold.

- **The vendor's token pool is the prize.** One developer-estate compromise at an integrator yields
  live credentials for every downstream customer — a supply-chain multiplier
  ([shared-responsibility & cloud IAM](../../60-cloud-containers/shared-responsibility-iam.md)).
- **A bearer token skips the login.** Stolen OAuth access/refresh tokens are honoured by the API without
  SSO or MFA, which is why [Midnight Blizzard](midnight-blizzard.md) and [Storm-0558](storm-0558.md) also
  centred on token and key abuse rather than passwords.
- **CRM free text is a secret store.** Support cases and account notes routinely contain API keys and
  credentials users pasted "to help debug" — exactly what the actor grepped for, the same pivot that
  powered the [Snowflake](snowflake.md) data-theft campaign.

## Use case: defender side
- **Signals:**
  - API activity by the **Drift integration user / Connected App** from Tor exit nodes or cloud hosting
    IPs, especially outside the integration's normal pattern;
  - the published **user-agents** `Salesforce-Multi-Org-Fetcher/1.0`, `Salesforce-CLI/1.0`,
    `python-requests/2.32.4`, `Python/3.11 aiohttp/3.12.15` (the last two are generic — corroborate);
  - near-simultaneous `SELECT COUNT()` across Account/Case/Opportunity/User, then high-`LIMIT` Case
    reads or a **Bulk API** job, sometimes created and deleted within minutes;
  - SOQL predicates searching text fields for `AKIA`, `snowflakecomputing.com`, `password`, `secret`.
- **Ready-made content:** GTIG's and the FBI's IOC lists (20 IPs incl. 18 Tor exit nodes; the UA set);
  Salesforce **Event Monitoring** `UniqueQuery` events log the exact SOQL executed.
- **Mitigation:**
  - inventory Connected Apps and cut scopes to least privilege; set **IP Relaxation → "Enforce IP
    restrictions"** and Login IP Ranges so a token is useless off the vendor's known ranges;
  - shorten session timeouts; rotate integration tokens on a schedule, not just after a breach;
  - after any vendor incident, **scan CRM free-text fields for secrets and rotate whatever is found** —
    the stolen data, not just the tenant, is the exposure
    ([incident response](../../40-blue-team/incident-response-lifecycle.md)).

### Detection in practice
Run this over a Salesforce Event Monitoring + OAuth-usage export (modelled here as a DuckDB table). It
counts each independent signal — IOC user-agent, IOC IP, secret-hunting SOQL, bulk export — so a single
malicious bulk job that trips three of them is visible in all three buckets:

```sql
WITH ioc_ua(ua) AS (
    VALUES ('Salesforce-Multi-Org-Fetcher/1.0'), ('Salesforce-CLI/1.0'), ('python-requests/2.32.4')
),
ioc_ip(ip) AS (
    VALUES ('208.68.36.90'), ('44.215.108.109'),  -- non-Tor (DigitalOcean, AWS)
           ('154.41.95.2'), ('176.65.149.100'), ('179.43.159.198'), ('185.130.47.58'),
           ('185.207.107.130'), ('185.220.101.133'), ('185.220.101.143'), ('185.220.101.164'),
           ('185.220.101.167'), ('185.220.101.169'), ('185.220.101.180'), ('185.220.101.185'),
           ('185.220.101.33'), ('192.42.116.179'), ('192.42.116.20'), ('194.15.36.117'),
           ('195.47.238.178'), ('195.47.238.83')   -- 18 published Tor exit nodes
),
flagged AS (
    SELECT 'bad_user_agent'   AS reason, event_time FROM event_log WHERE user_agent IN (SELECT ua FROM ioc_ua)
    UNION ALL
    SELECT 'ioc_ip',           event_time FROM event_log WHERE source_ip IN (SELECT ip FROM ioc_ip)
    UNION ALL
    SELECT 'secret_hunt_soql', event_time FROM event_log WHERE regexp_matches(soql, 'AKIA|snowflake|password|secret|private_key', 'i')
    UNION ALL
    SELECT 'bulk_export',      event_time FROM event_log WHERE event_type = 'BulkApi' AND rows_returned >= 10000
)
SELECT reason, count(*) AS events, min(event_time) AS first_seen, max(event_time) AS last_seen
FROM flagged
GROUP BY reason
ORDER BY first_seen, reason;
```

Tune the IP list from the live IOC feed and the UA list to your own integrations; a bulk export plus a
secret-hunt predicate from the same app in the same hour is the pattern that matters
([threat hunting](../../40-blue-team/threat-hunting.md)).

## Lab it
Everything is synthetic — never point this at a production org.

1. **Build the event table.** In DuckDB, `CREATE TABLE event_log(...)` with the columns `event_time,
   event_type, app_name, user_agent, source_ip, object_name, rows_returned, soql`.
2. **Seed benign + malicious rows.** Insert a normal Drift sync and an ordinary internal user, then the
   UNC6395 pattern: four `COUNT()` queries from a Tor IP with `Salesforce-Multi-Org-Fetcher/1.0`, a
   200k-row Bulk API Case export from `208.68.36.90`, and two `LIKE '%AKIA%'` / `%snowflakecomputing.com%`
   crawls.
3. **Run the hunt** query above.
4. **Confirm the benign rows stay silent** and each malicious signal is counted. A bulk job from an IOC
   IP with a bad UA should appear under `bad_user_agent`, `ioc_ip` *and* `bulk_export`.
5. **Expected output:**

    ```text
    reason             events  first_seen           last_seen
    bad_user_agent          5  2025-08-12 03:10:01  2025-08-17 11:11:56
    ioc_ip                  7  2025-08-12 03:10:01  2025-08-17 11:13:20
    bulk_export             1  2025-08-17 11:11:56  2025-08-17 11:11:56
    secret_hunt_soql        2  2025-08-17 11:13:02  2025-08-17 11:13:20
    ```

## Lessons
- A third-party integration's OAuth token is a credential that lives outside your identity controls;
  inventory Connected Apps, cut their scopes, and pin them to known IPs
  ([shared-responsibility & cloud IAM](../../60-cloud-containers/shared-responsibility-iam.md)).
- Stolen bearer tokens defeat MFA and SSO because the login already happened — monitor *token use*
  (Event Monitoring, API logs), not just logins, as [Midnight Blizzard](midnight-blizzard.md) also taught.
- Treat the **stolen data** as a second breach: CRM free-text hides AWS and Snowflake secrets, so scan
  and rotate after any vendor incident ([threat intelligence](../../40-blue-team/threat-intelligence.md)).
- A vendor compromise is a supply-chain event — one integrator breach scales to all its customers, the
  same multiplier as the [Shai-Hulud npm worm](../supply-chain/shai-hulud-npm-worm.md).
- Don't wait for an exact victim count to act: when a shared integration's tokens are declared
  compromised, revoke and rotate immediately ([incident response](../../40-blue-team/incident-response-lifecycle.md)).

## Sources
- [Google Threat Intelligence Group: data theft from Salesforce instances via Salesloft Drift](https://cloud.google.com/blog/topics/threat-intelligence/data-theft-salesforce-instances-via-salesloft-drift) (2025-08-26, updated): UNC6395, the 08-08→08-18 window, 08-20 revocation, queries, IOCs, hardening
- [Salesloft Trust Center: Mandiant / Drift investigation updates](https://trust.salesloft.com/) (2025-08-21 → 2025-10-18): GitHub→AWS root cause, the Mandiant final summary, IOC and remediation notices
- [Salesforce Security Response: Drift app (Salesloft)](https://help.salesforce.com/s/articleView?id=005134951&type=1) : "not a vulnerability in the core platform", Connected App review, token rotation
- [Cloudflare: how we responded to the Salesloft Drift incident](https://blog.cloudflare.com/response-to-salesloft-drift-incident/) (2025-09-02): victim-side timeline, Bulk API 2.0 job deletion, 104 API tokens in case text, IOCs
- [Palo Alto Networks: Salesforce third-party application incident response](https://www.paloaltonetworks.com/blog/2025/09/salesforce-third-party-application-incident-response/) (2025-09-02): own-impact statement, "hundreds of organizations"
- [FBI FLASH CU-000234-MW / 20250912-001](https://www.ic3.gov/CSA/2025/250912.pdf) (2025-09-12): UNC6395 vs UNC6040, IOCs, mitigations
