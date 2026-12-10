# Microsoft Sentinel & KQL

**Level:** L2 · **Platforms:** cloud (Azure) / Windows / Linux sources · **ATT&CK:** detection across the [matrix](https://attack.mitre.org/) · **Lab:** [Microsoft Learn SC-200 path](https://learn.microsoft.com/en-us/training/paths/security-ops-sentinel/), [KQL tutorial](https://learn.microsoft.com/en-us/azure/data-explorer/kusto/query/tutorials/learn-common-operators)

## What & why
Microsoft Sentinel is a cloud-native SIEM + SOAR built on a **Log Analytics workspace**: logs land in
tables, you hunt them with **KQL** (Kusto Query Language), and **analytics rules** turn saved queries
into alerts and incidents. It matters because so many estates are already in Microsoft 365 / Entra ID,
so Sentinel is often the fastest way to get Windows, sign-in and cloud telemetry under detection — the
same job the self-hosted [Wazuh/Elastic/Splunk stack](siem-wazuh-elastic-splunk.md) does, with KQL in
place of SPL or Lucene. You can learn all of it **free**: the Microsoft Learn path, and a public
**KQL demo workspace** with real sample tables you can query without an Azure subscription. L2, and a
core skill for L4 [detection engineering](detection-engineering-sigma.md).

## How it works
Data **connectors** stream sources into tables (`SecurityEvent`, `SigninLogs`, `DeviceProcessEvents`,
`Syslog`). **Analytics rules** run KQL on a schedule; a hit raises an **incident**. **Playbooks**
(Logic Apps) then automate response — the SOAR half.

```mermaid
flowchart LR
  WIN[Windows / Sysmon] --> C[Data connectors]
  ENTRA[Entra ID sign-ins] --> C
  LINUX[Linux Syslog/CEF] --> C
  C --> LAW[(Log Analytics workspace<br/>KQL tables)]
  LAW --> AR[Analytics rule: KQL on a schedule]
  AR --> INC[Incident]
  INC --> PB[Playbook / Logic App: SOAR]
```

**KQL shape.** A query starts at a table and pipes (`|`) through operators: `where` filters, `summarize`
aggregates, `project` selects columns, `join` combines tables, `bin()` buckets time. Reading it
left-to-right is reading the pipeline.

| Operator | Does |
|---|---|
| `where` | filter rows (put the cheapest, most selective filter first) |
| `summarize … by` | group and aggregate (`count()`, `dcount()`, `make_set()`) |
| `bin(TimeGenerated, 1h)` | bucket a timestamp for rate/anomaly logic |
| `join kind=inner/leftanti` | correlate tables; `leftanti` = "in A but not B" |
| `project` / `extend` | choose / compute columns |

## Linux / Windows

=== "Linux"

    ```kql
    // Syslog (via the AMA connector) - repeated SSH auth failures per source IP
    Syslog
    | where Facility == "auth" and SyslogMessage has "Failed password"
    | extend SrcIP = extract(@"from (\d+\.\d+\.\d+\.\d+)", 1, SyslogMessage)
    | summarize Failures = count() by SrcIP, Computer, bin(TimeGenerated, 10m)
    | where Failures > 20
    ```

=== "Windows"

    ```kql
    // SecurityEvent - failed logons (4625) bursting against one host
    SecurityEvent
    | where EventID == 4625
    | summarize Failures = count(), Accounts = dcount(TargetUserName)
        by Computer, IpAddress, bin(TimeGenerated, 10m)
    | where Failures > 20
    | order by Failures desc
    ```

## Red view
Only in your own tenant / lab; read [Ethics & legal](../ethics-and-legal.md) first.

- Attackers try to **blind the SIEM**: disable a data connector, stop the agent, or turn off audit
  policy so nothing reaches the workspace ([T1562.001 → T1685](https://attack.mitre.org/techniques/T1685/),
  formerly T1562.001). The *gap* in ingestion is itself a detection.
- Cloud credentials for the workspace (or the Logic App's managed identity) are a target — a playbook
  that can isolate hosts or reset accounts is powerful if abused ([T1078](https://attack.mitre.org/techniques/T1078/)).
- Noisy, slow or badly-scoped rules train analysts to click "false positive"; attackers rely on alert
  fatigue, so tuning is a security control, not just hygiene.

## Blue view
- **Artifacts:** the workspace tables themselves (`SecurityEvent`, `SigninLogs`, `DeviceEvents`,
  `AuditLogs`), incident records, and `LAQueryLogs` (who ran what query).
- **Detection:** scheduled **analytics rules** wrapping KQL; map each to an ATT&CK technique in the rule
  metadata so coverage is visible in the MITRE ATT&CK blade.
- **Prevention / hardening:** RBAC on the workspace (least privilege for analysts vs responders),
  alert on connector health (silence = alert), and keep rules in version control as
  [detection-as-code](../50-purple-team/detection-as-code.md).
- **D3FEND:** [User Behavior Analysis](https://d3fend.mitre.org/technique/d3f:UserBehaviorAnalysis/) and
  [Platform Monitoring](https://d3fend.mitre.org/technique/d3f:PlatformMonitoring/).

### Detection in practice
Kerberoasting shows up as a single account requesting many service tickets with the weak **RC4**
encryption type (`0x17`). This KQL flags accounts pulling TGS tickets ([4769](https://attack.mitre.org/techniques/T1558/003/))
for an unusual number of distinct services in an hour — tune the threshold to your estate:

```kql
// Kerberoasting - many RC4 service-ticket requests from one account (T1558.003)
SecurityEvent
| where EventID == 4769                      // Kerberos service ticket requested
| where TicketEncryptionType == "0x17"        // RC4-HMAC - weak, roastable
| where ServiceName !endswith "$"             // ignore machine-account services
| summarize Services = dcount(ServiceName),
            ServiceList = make_set(ServiceName, 20)
        by TargetUserName, IpAddress, bin(TimeGenerated, 1h)
| where Services >= 10
| order by Services desc
```

Save it as a **scheduled analytics rule** (run every hour, lookback 1 hour), set the entity mappings
(`Account` = `TargetUserName`, `IP` = `IpAddress`), and attach a Logic App playbook that posts the
incident to your chat channel and, on confirmation, disables the account.

## Lab it
1. **Lab:** open the free [KQL demo workspace](https://learn.microsoft.com/en-us/azure/data-explorer/kusto/query/tutorials/learn-common-operators)
   (no subscription needed) or a Microsoft Learn sandbox from the
   [SC-200 path](https://learn.microsoft.com/en-us/training/paths/security-ops-sentinel/).
2. **Explore:** run `SecurityEvent | take 10` and `SecurityEvent | summarize count() by EventID` to see
   what the data looks like.
3. **Detect:** adapt the 4625 brute-force query above; tune the window and threshold until a known burst
   stands out without drowning in normal failures.
4. **Correlate:** `join` the failures to a later **4624** success from the same IP to find a brute force
   that *worked* (a `leftanti` join finds IPs that only ever failed).
5. **Expected result** (illustrative):

    ```text
    Computer     IpAddress       Failures  Accounts
    DC01         10.10.3.44      63        11
    ```

## Check yourself
1. What is the relationship between a Log Analytics workspace, a table, and an analytics rule?
2. In KQL, why does the order of `where` clauses matter for performance?
3. Which encryption type in a 4769 event suggests Kerberoasting, and why?
4. What does a `leftanti` join let you express that an inner join cannot?
5. Why is connector/agent health itself a detection, and how would you alert on it?

## Go deeper
- [Microsoft Learn — SC-200 Sentinel path](https://learn.microsoft.com/en-us/training/paths/security-ops-sentinel/) — free, hands-on, with sandboxes.
- [KQL from scratch tutorial](https://learn.microsoft.com/en-us/azure/data-explorer/kusto/query/) — the language reference.
- [Azure/Azure-Sentinel on GitHub](https://github.com/Azure/Azure-Sentinel) — the community rule, hunting-query and workbook library.
