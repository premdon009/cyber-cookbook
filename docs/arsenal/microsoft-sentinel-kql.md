# Microsoft Sentinel (KQL)

**What:** cloud-native SIEM + SOAR built on Log Analytics and KQL · **Team:** blue · **Platforms:** Azure / cloud · **Docs:** <https://learn.microsoft.com/en-us/azure/data-explorer/kusto/query/> · **Licence:** free KQL learning via [Microsoft Learn](https://learn.microsoft.com/en-us/training/paths/security-ops-sentinel/) + the free KQL demo environment

## When to reach for it
- You run Microsoft 365 / Azure and want detections over sign-ins, Defender and activity logs.
- You want analytics rules that auto-trigger a Logic App playbook (SOAR).

## Core commands
```kql
SecurityEvent
| where EventID == 4625
| summarize failures = count() by Account, IpAddress, bin(TimeGenerated, 10m)
| where failures > 10                   // brute-force

SecurityEvent
| where EventID == 4769 and TicketEncryptionType == "0x17"
| summarize by Account, ServiceName     // RC4 TGS -> Kerberoasting
```

## Output: how to read it
A results grid; `summarize ... by bin()` buckets over time. `TicketEncryptionType 0x17` is RC4 —
a weak-cipher ticket request, the Kerberoasting tell.

## Detection / footprint
Defender tool; the operational risk is cost (ingestion is billed) and connectors that silently stop.

## Gotchas
- KQL `has` is tokenised and fast; `contains` is substring and slow — prefer `has`.
- Pin an explicit time range; the portal default can hide older data.

See the recipe: [Microsoft Sentinel & KQL](../40-blue-team/microsoft-sentinel-kql.md).
