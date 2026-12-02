# SIEM: Wazuh, Elastic, Splunk Free

**Level:** L2 · **Platforms:** Linux / Windows · **ATT&CK:** the correlation layer for [Detection](https://attack.mitre.org/) across the matrix · **Lab:** [Wazuh](https://wazuh.com/), [Elastic Stack](https://www.elastic.co/docs), [Splunk Free](https://www.splunk.com/en_us/download/splunk-enterprise.html), [Splunk BOTS v3](https://github.com/splunk/botsv3)

## What & why
A SIEM (Security Information and Event Management platform) is where the [log sources](log-sources.md)
come together so you can **search, correlate and alert** across them. Its value is not storage — it
is the ability to ask "show me every authentication, process and network event for this host in this
hour" in one query, and to run detection logic continuously. For a free home lab you have three
realistic choices: Wazuh (batteries-included XDR/SIEM), the Elastic Stack (flexible, powerful query
language), and Splunk Free (the industry-standard SPL language, capped at 500 MB/day). This is an
L2 note; it assumes you know [what each log source sees](log-sources.md).

## How it works
Every SIEM follows the same pipeline; only the names change.

```mermaid
flowchart LR
  A[Agents / forwarders] --> P[Parse + normalize]
  P --> E[Enrich: asset, geo, intel]
  E --> I[(Index / store)]
  I --> Q[Search + dashboards]
  I --> R[Correlation rules] --> AL[Alerts]
```

**Normalisation** is the quiet, critical step: a Windows 4624, an SSH login and a VPN event all
become fields like `user`, `src_ip`, `outcome`, so one rule covers all three. Elastic standardises
this as **ECS** (Elastic Common Schema); Splunk uses the **CIM** data models; Wazuh decoders map
fields and tag events with rule IDs and ATT&CK technique references.

| | Wazuh | Elastic Stack | Splunk Free |
|---|---|---|---|
| Query language | rule XML + Kibana (OpenSearch) | ES\|QL / KQL / Lucene | SPL |
| Agent | Wazuh agent (FIM, SCA, log collect) | Elastic Agent / Beats | Universal Forwarder |
| Out of the box | built-in rules, ATT&CK mapping, FIM, compliance | detection-rules repo, Fleet | apps on Splunkbase |
| Free limit | fully open source | basic tier free, self-managed | 500 MB/day, no alerting/auth |
| Best for | an all-in-one blue lab | custom pipelines + scale | learning SPL, CTF datasets (BOTS) |

**Choosing for a lab:** start with **Wazuh** if you want detections working on day one; use
**Elastic** when you want to build your own pipelines and learn ECS; use **Splunk Free** to learn
SPL and to work the [BOTS v3](https://github.com/splunk/botsv3) dataset, remembering its free tier
has no alerting or multi-user auth.

## Linux / Windows

=== "Linux"

    ```bash
    # Wazuh: deploy the agent and point it at the manager
    sudo WAZUH_MANAGER="10.0.0.10" apt-get install wazuh-agent    # repo add omitted
    sudo systemctl enable --now wazuh-agent
    # Watch what the agent decoded and which rule fired (rule.id, ATT&CK id)
    sudo tail -f /var/ossec/logs/alerts/alerts.json | jq '{rule:.rule.id, desc:.rule.description, mitre:.rule.mitre.id}'

    # Elastic: ship with Filebeat / Elastic Agent; query with ES|QL
    # FROM logs-* | WHERE event.category=="authentication" and event.outcome=="failure"
    #   | STATS fails=COUNT(*) BY source.ip | WHERE fails > 20
    ```

=== "Windows"

    ```powershell
    # Splunk Universal Forwarder: send Security + Sysmon to the indexer
    # inputs.conf:  [WinEventLog://Security]  index = win   /  [WinEventLog://Microsoft-Windows-Sysmon/Operational]
    # Example SPL: brute force then success from the same source
    # index=win EventCode=4625 | stats count by src_ip | where count>20
    # index=win (EventCode=4625 OR EventCode=4624) | transaction src_ip maxspan=5m
    #   | search EventCode=4625 EventCode=4624
    ```

    Enable the right channels first — see [log sources](log-sources.md) and
    [Windows event logs](../20-windows/event-logs.md).

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first.

- Attackers try to **avoid generating correlatable events**, or to **break the pipeline** by
  stopping the agent/forwarder ([T1562.001 → T1685](https://attack.mitre.org/techniques/T1685/),
  formerly T1562.001) so events never reach the index. Because the SIEM sits off-host, deleting the
  local copy is too late once it has shipped — which is the whole point of centralising.
- They also exploit **gaps in normalisation**: an event type the SIEM does not parse is effectively
  invisible to field-based rules. Coverage testing (below) finds these before an attacker does.

## Blue view
- **Artifacts:** the index itself, agent status, and the audit of who ran which search.
- **Detection:** correlation rules that span sources — e.g. failed logins then a success from one
  IP, or a process-creation event joined to the outbound connection it then made. Import community
  content: [Elastic detection rules](https://github.com/elastic/detection-rules),
  [SigmaHQ rules](https://sigmahq.io/) converted with [sigma-cli](https://github.com/SigmaHQ/sigma-cli),
  and Wazuh's built-in ruleset. Writing your own is the [detection engineering](detection-engineering-sigma.md) note.
- **Prevention / hardening:** monitor pipeline health (agent heartbeats, ingest lag, parse
  failures), restrict and log access to the SIEM, and back up detection content as code. Tune to
  keep volume within budget (especially Splunk Free's 500 MB/day) without dropping high-value
  sources.
- **D3FEND:** the SIEM is the substrate for the *Analyze* countermeasures in
  [D3FEND](https://d3fend.mitre.org/); specific analytics live in the technique notes.

### Detection in practice
The same detection written for each SIEM: **five or more failed logins from one source, then a
success from that source within five minutes**. It is a brute force or password spray that worked
([T1110](https://attack.mitre.org/techniques/T1110/)).

=== "Wazuh (local_rules.xml)"

    ```xml
    <!-- /var/ossec/etc/rules/local_rules.xml. Custom rule IDs start at 100000.
         Built-in 5716 = sshd auth failure, 5715 = sshd auth success. -->
    <group name="local,sshd,authentication,">
      <rule id="100100" level="10" frequency="5" timeframe="300">
        <if_matched_sid>5716</if_matched_sid>
        <same_srcip />
        <description>sshd: 5 failed logins from $(srcip) in 5 minutes</description>
        <mitre><id>T1110</id></mitre>
      </rule>
      <rule id="100101" level="13" timeframe="300">
        <if_sid>5715</if_sid>
        <if_matched_sid>100100</if_matched_sid>
        <same_srcip />
        <description>sshd: successful login from $(srcip) right after a brute force</description>
        <mitre><id>T1110</id></mitre>
      </rule>
    </group>
    ```

    Test it without waiting for real traffic: `/var/ossec/bin/wazuh-logtest`, then paste
    `sshd` log lines. Wazuh also ships a generic version of this pattern, "multiple authentication
    failures followed by a success". Find it in the ruleset and compare.

=== "Elastic (EQL)"

    ```text
    sequence by source.ip with maxspan=5m
      [authentication where event.outcome == "failure"] with runs=5
      [authentication where event.outcome == "success"]
    ```

    This works for every source mapped to ECS `event.category: authentication`: SSH, Windows
    4624/4625 and VPN. That is the pay-off of normalisation.

=== "Splunk (SPL)"

    ```text
    index=linux sourcetype=linux_secure ("Failed password" OR "Accepted password")
    | rex "(?<action>Failed|Accepted) password for (invalid user )?(?<user>\S+) from (?<src_ip>\S+)"
    | bin _time span=5m
    | stats count(eval(action="Failed")) as failures,
            count(eval(action="Accepted")) as successes,
            values(user) as users by _time, src_ip
    | where failures >= 5 AND successes >= 1
    ```

    Splunk Free has no scheduled alerts. Run it ad hoc or save it as a report.

## Lab it
1. **Lab:** deploy [Wazuh](https://wazuh.com/) with agents on both VMs ([SIEM stack](../lab/siem-stack.md)),
   **or** load the [Splunk BOTS v3](https://github.com/splunk/botsv3) dataset into
   [Splunk Free](https://www.splunk.com/en_us/download/splunk-enterprise.html).
2. **Attack side:** from a second lab VM, make six wrong SSH logins and then a correct one to a
   lab user, for example with a loop of `ssh wronguser@target` followed by a real login. RDP works
   too, against the Windows VM. BOTS already contains attacks.
3. **Detection side:** add the Wazuh rules above, restart the manager, and check them first with
   `wazuh-logtest`. Then repeat the attack.
4. **Port it:** write the same logic in the second SIEM you have access to (EQL or SPL above) and
   check that both agree on the same `src_ip`.
5. **Expected result:**

    ```text
    Rule: 100101 (level 13) -> 'sshd: successful login from 10.10.10.66 right after a brute force'
    Dec  2 10:41:07 lin01 sshd[2231]: Accepted password for labuser from 10.10.10.66 port 50122 ssh2
    ```

## Check yourself
1. What does normalisation (ECS / CIM / Wazuh decoders) buy you when writing a rule?
2. Why does shipping to a SIEM defeat local log clearing, and what new thing must you now monitor?
3. On Splunk Free, which capability is missing that changes how you'd use it in production?
4. Why does the EQL version catch Windows and VPN brute force too, while the Wazuh rule above only
   catches SSH?
5. What does `same_srcip` (or `sequence by source.ip`) protect you from, and what attack would
   still slip past it? Hint: think about distributed sources.

## Go deeper
- [Splunk BOTS v3 dataset](https://github.com/splunk/botsv3) — a full attack dataset with guided
  questions; the best free way to learn SPL.
- [Elastic detection rules](https://github.com/elastic/detection-rules) — hundreds of production
  rules to read and adapt.
- [Wazuh documentation](https://wazuh.com/) — ruleset, decoders and the ATT&CK mapping it ships with.
