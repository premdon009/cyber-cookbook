# Blue team

Detect, respond and recover.

!!! success "Status"
    Written in phase **P4**. Each note uses the [recipe format](../note-templates/recipe.md), so
    every detection is paired with the technique it catches and the artifacts it reads. The malware
    notes stay at triage, detection and safe handling — this cookbook ships **no samples and no
    acquisition or detonation steps**, and every sample source carries an isolated-lab warning.

## Notes

| Note | Level | Status |
|---|---|---|
| [SOC workflow & alert triage](soc-workflow-triage.md) | L2 | ✅ |
| [Log sources & what each one sees](log-sources.md) | L2 | ✅ |
| [SIEM: Wazuh, Elastic, Splunk Free](siem-wazuh-elastic-splunk.md) | L2 | ✅ |
| [Microsoft Sentinel & KQL](microsoft-sentinel-kql.md) | L2 | ✅ |
| [Detection engineering with Sigma](detection-engineering-sigma.md) | L3 | ✅ |
| [Threat hunting with hypotheses](threat-hunting.md) | L3 | ✅ |
| [Data governance & DLP](data-governance-dlp.md) | L3 | ✅ |
| [Incident response lifecycle & playbooks](incident-response-lifecycle.md) | L2 | ✅ |
| [Disk forensics & timelines](disk-forensics-timelines.md) | L3 | ✅ |
| [Memory forensics with Volatility 3](memory-forensics-volatility.md) | L3 | ✅ |
| [Endpoint visibility with Velociraptor](endpoint-visibility-velociraptor.md) | L3 | ✅ |
| [Endpoint visibility with osquery](endpoint-visibility-osquery.md) | L2 | ✅ |
| [Network security monitoring: Zeek & Suricata](nsm-zeek-suricata.md) | L3 | ✅ |
| [Egress controls: DNS & web filtering](egress-controls-dns-web-filtering.md) | L3 | ✅ |
| [Malware analysis: static](malware-analysis-static.md) | L3 | ✅ |
| [Malware analysis: dynamic & sandboxing](malware-analysis-dynamic.md) | L4 | ✅ |
| [Threat intelligence: CTI, IOCs vs TTPs](threat-intelligence.md) | L3 | ✅ |
| [Email & phishing analysis](email-phishing-analysis.md) | L2 | ✅ |
| [Email security gateways](email-security-gateways.md) | L3 | ✅ |
| [Compliance & product security: CSF, CRA, SSDLC](compliance-standards.md) | L3 | ✅ |

## Main labs for this section

Wazuh, Splunk BOTS, Malware-Traffic-Analysis, CyberDefenders, Blue Team Labs Online, OTRF datasets. See the [resource catalog](../resources/index.md).
