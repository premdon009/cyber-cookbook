# Splunk (SPL)

**What:** search, correlate and alert on machine data at scale · **Team:** blue · **Platforms:** Linux / Windows / cloud · **Docs:** <https://docs.splunk.com/Documentation/SplunkCloud/latest/SearchReference/> · **Licence:** Splunk Free (500 MB/day, no auth/alerting) + free [BOTS](https://github.com/splunk/botsv3) datasets

## When to reach for it
- You have logs from many sources and need to pivot, join and chart them quickly.
- You want a repeatable detection expressed as a saved search.

## Core commands
```spl
index=wineventlog EventCode=4625
| stats count by Account_Name, src_ip
| where count > 10                      # brute-force bursts

index=sysmon EventCode=1 Image="*\\powershell.exe"
| stats values(CommandLine) by host    # suspicious PowerShell

| tstats count where index=* by index   # what data do I actually have?
```

## Output: how to read it
Results are a table; `stats`/`tstats` collapse events into counts you can threshold. Watch the
job inspector's scan count — a slow search usually means no index/time bound.

## Detection / footprint
As a defender tool it leaves little footprint; the risk is **analyst blind spots** — events never
onboarded, or a search time-window that silently drops data.

## Gotchas
- Splunk Free has no alerting or auth; use it to learn SPL, not as production monitoring.
- Always bound searches by `index=` and time, or you scan everything.
- Learn `tstats` early — it is orders of magnitude faster than raw `stats` on accelerated data.

See the recipe: [SIEM: Wazuh, Elastic, Splunk Free](../40-blue-team/siem-wazuh-elastic-splunk.md).
