# Elastic Stack

**What:** open search/analytics engine (Elasticsearch + Kibana) used as a SIEM · **Team:** blue · **Platforms:** Linux / Windows / cloud · **Docs:** <https://www.elastic.co/guide/index.html> · **Licence:** free Basic tier (self-hosted), open detection rules

## When to reach for it
- You want a free, self-hosted SIEM with a strong query UI and a big open detection-rule set.
- You already ship logs with Beats/Elastic Agent and want to hunt in Kibana.

## Core commands
```text
# KQL-in-Kibana (discover/alerts)
event.code:4625 and winlog.event_data.IpAddress:*
process.name:"powershell.exe" and process.command_line:*-enc*

# ES|QL (newer pipe query language)
FROM winlogbeat-* | WHERE event.code == "4688" | STATS c = COUNT(*) BY host.name
```

## Output: how to read it
Discover shows raw docs; Lens/Alerts aggregate. Elastic's prebuilt rules map to ATT&CK — read the
rule's `threat` block to see the technique it claims.

## Detection / footprint
Defender tool. Watch index lifecycle — a full disk silently stops ingestion.

## Gotchas
- ECS field names differ from raw Windows names (`event.code`, not `EventID`).
- The free Basic tier is self-hosted; detection-rule auto-updates need a subscription, but the rules are open on GitHub.

See the recipe: [SIEM: Wazuh, Elastic, Splunk Free](../40-blue-team/siem-wazuh-elastic-splunk.md).
