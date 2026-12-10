# Wazuh

**What:** open-source XDR/SIEM — agent-based HIDS, FIM, rules and MITRE mapping · **Team:** blue · **Platforms:** Linux / Windows / macOS · **Docs:** <https://documentation.wazuh.com/current/index.html> · **Licence:** free, open source (GPLv2)

## When to reach for it
- You want endpoint telemetry, file-integrity monitoring and log analysis in one free stack.
- You want decoder/rule-based detections that map to ATT&CK out of the box.

## Core commands
```bash
# Agent & manager
/var/ossec/bin/agent_control -lc              # list connected agents
/var/ossec/bin/wazuh-logtest                  # test a decoder/rule against a sample log
# Rules live in /var/ossec/etc/rules/local_rules.xml ; tail alerts:
tail -f /var/ossec/logs/alerts/alerts.json | jq '{rule:.rule.id, desc:.rule.description}'
```

## Output: how to read it
`alerts.json` carries `rule.level` (0–15) and `rule.mitre`. Level ≥ 10 is usually worth a look;
`rule.firedtimes` tells you how noisy a rule is.

## Detection / footprint
Defender tool; the agent itself is a telemetry source — tampering with `/var/ossec` is a tell.

## Gotchas
- `wazuh-logtest` before you deploy a rule — a bad regex can silently match nothing.
- FIM (`syscheck`) is near-real-time only on Linux with the audit backend; elsewhere it polls.

See the recipe: [SIEM: Wazuh, Elastic, Splunk Free](../40-blue-team/siem-wazuh-elastic-splunk.md).
