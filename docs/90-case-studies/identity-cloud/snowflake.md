# Snowflake customer breaches: stolen passwords, no MFA (2024)

| | |
|---|---|
| **Date** | threat activity from mid-April 2024 (US prosecutors: February to October 2024); Mandiant told Snowflake 2024-05-22; Snowflake guidance 2024-05-30/31, CISA alert 2024-06-03; Mandiant's report 2024-06-10 |
| **CVE / CVSS** | none: Mandiant and Snowflake found no vulnerability, misconfiguration or breach of Snowflake's own platform |
| **CISA KEV** | no (no CVE); CISA alert of 2024-06-03 relayed Snowflake's guidance |
| **Affected** | Snowflake *customer* accounts that allowed password-only sign-in and had no network allow-list; Mandiant notified about **165** potentially exposed organisations |
| **Bug class** | identity: credentials stolen by infostealer malware, never rotated, used against accounts without MFA |
| **Impact** | bulk theft of customer data from many companies, followed by extortion and sale. AT&T said call and text records of "nearly all" its wireless customers were taken; other victims named in filings and press include Ticketmaster, Santander and Advance Auto Parts |

## Timeline
- **2020-11**: the earliest infostealer infection Mandiant tied to a credential later used in the
  campaign. Some stolen credentials stayed valid for years.
- **2024-04**: Mandiant's first incident response shows stolen credentials used against a customer
  account with no MFA; intrusions at several victims fall in mid-April to May.
- **2024-05-22**: Mandiant identifies a broader campaign by the group it calls **UNC5537**, contacts
  Snowflake and starts notifying victims. Snowflake says it became aware on 2024-05-23.
- **2024-05-30/31**: Snowflake publishes "Detecting and Preventing Unauthorized User Access" with
  hunting queries and a joint statement with CrowdStrike and Mandiant: no vulnerability,
  misconfiguration or breach of its platform. CISA relays it on 2024-06-03.
- **2024-06-10**: Mandiant's report: infostealer-sourced credentials, no MFA, tooling, about 165
  organisations notified. A hunting guide follows on 2024-06-17.
- **2024-07-12**: AT&T's SEC filing says that between 2024-04-14 and 04-25 an actor copied call and
  text records from 2022 out of its workspace on a third-party cloud platform.
- **2024-09-16**: Snowflake announces MFA by default for human users in accounts created from
  October 2024 and longer minimum passwords, after letting admins enforce MFA in July 2024. A later
  plan to phase out password-only sign-in was revised in October 2025, with enforcement for all users
  due by October 2026.
- **2024-10-30**: Connor Moucka is arrested in Canada on a US indictment; John Binns had been arrested
  in Turkey in May 2024 and, per the DOJ case page, is still not in US custody.
- **2026-08-05**: Moucka pleads guilty to four counts in the Western District of Washington; sentencing
  was set for 2026-10-27. No sentence had been reported when this note was written (2026-12-04).

## How it works
Snowflake wasn't hacked. Its customers' users were, months or years earlier, on their own computers.

1. **Infostealers.** Malware such as VIDAR, RedLine, Lumma and RisePro copies saved passwords and
   session data from browsers. Mandiant found the infected machines were *not* Snowflake's and often
   not even the victim company's: some were contractor laptops also used for gaming and pirated software.
2. **Credential markets.** The stolen logs are sold in bulk. About **79.7%** of the accounts UNC5537
   used had appeared in earlier infostealer logs, and many had never been rotated.
3. **Single-factor sign-in.** At the time, MFA in Snowflake was opt-in per user; Snowflake only
   added a setting for admins to require it in July 2024. The accounts used had no MFA and no **network policy** limiting which IPs could sign in.
4. **Recon.** The actor signed in through the web UI and the SnowSQL command line, and used a custom
   tool Mandiant calls **FROSTBITE** plus the DBeaver database client. Many `SHOW GRANTS` and
   `SHOW TABLES` queries confirmed what each account could read.
5. **Bulk theft with built-in features.** Data left through normal Snowflake features: create a
   **temporary stage**, `COPY INTO` the stage as compressed CSV, then `GET` the files. A temporary
   stage disappears when the session ends, so little is left behind but the query history.
6. **Extortion.** Data was offered for sale and victims were pressed to pay. In Moucka's plea, US
   prosecutors said the group used stolen credentials against at least 165 Snowflake customers,
   took data on at least 100 million people and received more than USD 2.5 million in ransoms.

```mermaid
flowchart LR
  A[Infostealer on contractor<br/>or personal PC, 2020 on] --> B[Credentials sold<br/>in stealer logs]
  B --> C[Password-only sign-in<br/>no MFA, no IP allow-list]
  C --> D[Recon: SHOW GRANTS,<br/>SHOW TABLES]
  D --> E[Temporary stage +<br/>COPY INTO + GET]
  E --> F[Data sold,<br/>victims extorted]
```

The fixes Snowflake later made (MFA by default, authentication policies admins can enforce, a
scanner for users without MFA) show where the gap was: in defaults and in shared responsibility, not in code.

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Sign in | Valid customer credentials from infostealer logs | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) |
| Recon | List users, roles and grants | [T1087.004 Cloud Account](https://attack.mitre.org/techniques/T1087/004/), [T1069.003 Cloud Groups](https://attack.mitre.org/techniques/T1069/003/) |
| Stage | `COPY INTO` a temporary stage | [T1074.002 Remote Data Staging](https://attack.mitre.org/techniques/T1074/002/) |
| Collect | Read tables from the cloud warehouse | [T1530 Data from Cloud Storage](https://attack.mitre.org/techniques/T1530/) |
| Exfiltrate | `GET` to actor hosts; data later stored on MEGA | [T1567.002 Exfiltration to Cloud Storage](https://attack.mitre.org/techniques/T1567/002/) |
| Extort | Sale and ransom demands | [T1657 Financial Theft](https://attack.mitre.org/techniques/T1657/) |

The credentials themselves were stolen by [T1555.003 Credentials from Web Browsers](https://attack.mitre.org/techniques/T1555/003/)
on the infected machines. This mapping is the cookbook's own; Mandiant's report gives none.

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). Signing in with leaked credentials to a system you
don't own is unauthorised access, whatever the source of the password. In an authorised review of a
SaaS data platform, check:

- **Which users can sign in with only a password?** List users without MFA and service accounts
  using passwords rather than key pairs or OAuth ([password attacks](../../30-red-team/password-attacks.md)).
- **Is there a network policy?** An account reachable from any IP turns every leaked password into
  a working login.
- **Do leaked credentials exist?** Many organisations subscribe to infostealer-log monitoring; ask
  whether the client does, and whether contractors are covered ([OSINT deep dive](../../70-specialties/osint-deep-dive.md)).
- Report counts and categories; never test a leaked credential unless the rules of engagement say so.

## Use case: defender side
- **Signals (in `SNOWFLAKE.ACCOUNT_USAGE`):**
  - `LOGIN_HISTORY`: successful logins with `FIRST_AUTHENTICATION_FACTOR = 'PASSWORD'` and no second
    factor, from IPs the user hasn't used, especially commercial VPN ranges;
  - `SESSIONS`: client application names Mandiant listed, such as `rapeflake` (FROSTBITE) and
    `DBeaver_DBeaverUltimate`;
  - `QUERY_HISTORY`: bursts of `SHOW GRANTS`, then temporary stages, `COPY INTO @stage` and `GET`
    in the same session; changes to network policies.
- **Ready-made content:** Snowflake's own hunting queries, Mandiant's Snowflake threat-hunting guide,
  and Datadog Security Labs' guide; account-usage views keep **365 days** of history.
- **Mitigation:**
  - MFA for every human user, preferably through SSO with your identity provider; enforce it with an
    authentication policy;
  - key-pair or OAuth authentication for service users, never passwords;
  - network policies limiting sign-in to known IP ranges;
  - rotate credentials, monitor infostealer feeds, and require managed devices for contractors.
- **On Windows:** the theft happened on the endpoints that stored the passwords. Browser credential
  stores read by unknown processes are the infostealer signal: Sysmon event 10 or file-access
  auditing on `Login Data` files under Chrome or Edge profiles, and EDR alerts for known stealer
  families ([credential storage](../../20-windows/credential-storage.md)).

### Detection in practice
Two queries cover the two halves of the attack. First, successful password-only logins from an IP
the user hasn't logged in from in the previous 90 days:

```sql
-- Successful password-only logins from an IP that user has not logged in from in the previous 90 days.
-- Run as a role that can read SNOWFLAKE.ACCOUNT_USAGE (data can lag by up to a few hours).
WITH recent AS (
  SELECT event_timestamp, user_name, client_ip, reported_client_type,
         first_authentication_factor, second_authentication_factor
  FROM snowflake.account_usage.login_history
  WHERE is_success = 'YES'
    AND event_timestamp >= DATEADD(day, -7, CURRENT_TIMESTAMP())
),
known AS (
  SELECT DISTINCT user_name, client_ip
  FROM snowflake.account_usage.login_history
  WHERE is_success = 'YES'
    AND event_timestamp >= DATEADD(day, -97, CURRENT_TIMESTAMP())
    AND event_timestamp <  DATEADD(day, -7, CURRENT_TIMESTAMP())
)
SELECT r.*
FROM recent r
LEFT JOIN known k ON k.user_name = r.user_name AND k.client_ip = r.client_ip
WHERE k.client_ip IS NULL
  AND r.first_authentication_factor = 'PASSWORD'
  AND r.second_authentication_factor IS NULL
ORDER BY r.event_timestamp;
```

Second, sessions that both unload data into a stage and download it, the UNC5537 exfiltration pattern:

```sql
-- Sessions that enumerate grants, unload tables into a stage and download the files: the UNC5537 pattern.
WITH steps AS (
  SELECT session_id, user_name, start_time,
         CASE WHEN query_text ILIKE 'show grants%'               THEN 'grants'
              WHEN query_text ILIKE 'create%temporary%stage%'    THEN 'temp_stage'
              WHEN query_text ILIKE 'copy into @%'               THEN 'unload'
              WHEN query_text ILIKE 'get @%'                     THEN 'download' END AS step
  FROM snowflake.account_usage.query_history
  WHERE start_time >= DATEADD(day, -7, CURRENT_TIMESTAMP())
)
SELECT session_id, user_name, MIN(start_time) AS first_seen,
       COUNT_IF(step = 'grants') AS show_grants, COUNT_IF(step = 'temp_stage') AS temp_stages,
       COUNT_IF(step = 'unload') AS unloads, COUNT_IF(step = 'download') AS downloads
FROM steps
WHERE step IS NOT NULL
GROUP BY session_id, user_name
HAVING COUNT_IF(step = 'unload') > 0 AND COUNT_IF(step = 'download') > 0
ORDER BY first_seen;
```

Scheduled unloads by ETL jobs `COPY INTO` a named stage but rarely `GET` the files in the same
session, so the pairing filters most of them out. Run both as scheduled tasks or ship the views to
your SIEM ([SIEM](../../40-blue-team/siem-wazuh-elastic-splunk.md), [threat hunting](../../40-blue-team/threat-hunting.md)).

## Lab it
No public attack dataset exists for this case. Build mock tables and run the queries' logic locally.

1. **Set up DuckDB.** `uvx --with duckdb python` gives you an in-process SQL engine; create
   `login_history` and `query_history` tables with the columns the queries use.
2. **Fill a baseline.** 60 days of logins: a service user with `RSA_KEYPAIR` from one IP, an analyst
   with password-only from the office IP, another analyst with password plus `DUO_PUSH`.
3. **Plant the attack.** One password-only login for the first analyst from a new IP via a Python
   driver; in `query_history`, one session with two `SHOW GRANTS`, a `CREATE TEMPORARY STAGE`, a
   `COPY INTO @tmp_x` and a `GET @tmp_x`. Add an ETL session that only unloads.
4. **Adapt and run.** DuckDB has no `DATEADD`; replace `DATEADD(day, -7, CURRENT_TIMESTAMP())` with
   `CURRENT_TIMESTAMP - INTERVAL 7 DAY` (or a fixed timestamp), drop the `snowflake.account_usage.`
   prefix, and run both queries. `ILIKE` and `COUNT_IF` work in both engines.
5. **On a real account, optional.** Snowflake offers a free trial; run the queries unchanged as
   `ACCOUNTADMIN` (or a role granted the `SNOWFLAKE` database), and check which of your users still
   sign in with a password only.
6. **Expected output** (illustrative, from the mock tables):

    ```text
    (datetime(2024, 5, 19, 0, 0), 'ANALYST1', '203.0.113.200', 'PYTHON_DRIVER', 'PASSWORD', None)
    (13, 'ANALYST1', datetime(2024, 5, 18, 3, 10), 2, 1, 1, 1)
    ```

## Lessons
- MFA that is optional is MFA that's missing somewhere. Enforce it centrally and check for gaps
  ([shared responsibility and IAM](../../60-cloud-containers/shared-responsibility-iam.md)).
- Shared responsibility cuts both ways: the platform wasn't breached, but its defaults made the
  customers' mistakes easy ([AWS security](../../60-cloud-containers/aws-security.md)).
- Infostealer logs are a credential source attackers buy in bulk; contractor and personal devices
  are in your attack surface ([threat intelligence](../../40-blue-team/threat-intelligence.md)).
- Native features can be the exfiltration tool; watch the query history, not just the network
  ([log sources](../../40-blue-team/log-sources.md)).
- Compare [Uber 2022](uber-2022.md), where MFA existed but could be worn down.

## Sources
- [Mandiant: UNC5537 targets Snowflake customer instances](https://cloud.google.com/blog/topics/threat-intelligence/unc5537-snowflake-data-theft-extortion) (2024-06-10): campaign, infostealers, tooling, about 165 organisations, no Snowflake breach
- [Mandiant: Snowflake threat-hunting guide](https://services.google.com/fh/files/misc/snowflake-threat-hunting-guide.pdf) (2024-06-17, PDF): hunting queries and retention
- [CISA: Snowflake recommends customers take steps to prevent unauthorized access](https://www.cisa.gov/news-events/alerts/2024/06/03/snowflake-recommends-customers-take-steps-prevent-unauthorized-access) (2024-06-03)
- [Datadog Security Labs: threat hunting and monitoring in Snowflake](https://securitylabs.datadoghq.com/articles/a-guide-to-threat-hunting-and-monitoring-in-snowflake/) (2024-06-07): queries based on Snowflake's guidance
- [Snowflake: Detecting and preventing unauthorized user access](https://web.archive.org/web/20241225072011/https://medium.com/snowflake/detecting-and-preventing-unauthorized-user-access-d67be8bd66f6) (2024-05-31 with updates, archived): Snowflake's advisory, joint statement, hunting queries
- [AT&T 8-K](https://www.sec.gov/Archives/edgar/data/732717/000073271724000046/t-20240506.htm) (filed 2024-07-12): records taken, dates, scope
- [Snowflake docs: MFA rollout](https://docs.snowflake.com/en/user-guide/security-mfa-rollout): the revised timeline for retiring password-only sign-in
- [US DOJ: Canadian pleads guilty](https://web.archive.org/web/20260926005743/https://www.justice.gov/usao-wdwa/pr/canadian-pleads-guilty-hacking-us-cloud-storage-provider-and-extorting-its-customers) (2026-08-05, archived): 165 customers, 100 million people, USD 2.5 million, sentencing date
- [US DOJ: United States v. Connor Riley Moucka and John Erin Binns](https://www.justice.gov/usao-wdwa/united-states-vs-connor-riley-moucka-and-john-erin-binns): charges and case status
