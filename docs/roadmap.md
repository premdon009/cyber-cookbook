# Roadmap: L0 → L5

Work through the levels in order. Each level has **notes to study**, **labs to finish**, and
a **capstone** that proves the level. Red and blue run side by side: at every level you
attack something *and* detect it.

!!! tip "Pace"
    Roughly 1–3 months per level at 8–10 hours a week. Don't skip the capstones; they
    are where the notes turn into skill.

Want a time-boxed version? Follow the [45-day study sprint](45-day-sprint.md) — a day-by-day run
through these levels at ~3–4 hours a day.

```mermaid
flowchart LR
  L0[L0 Foundations] --> L1[L1 Admin + networking]
  L1 --> L2[L2 Junior SOC / junior pentester]
  L2 --> L3[L3 AD, web & DFIR practitioner]
  L3 --> L4[L4 Detection engineer / red-team operator]
  L4 --> L5[L5 Expert]
  AI[AI track] -.-> L2
  AI -.-> L3
  AI -.-> L4
```

## L0: Foundations

- **Study:** [Foundations](00-foundations/index.md):
  [networking](00-foundations/networking-osi-tcpip.md) (OSI/TCP/IP, subnetting,
  [DNS/DHCP/ARP](00-foundations/dns-dhcp-arp-icmp.md), [HTTP/TLS](00-foundations/http-tls-sessions.md)),
  [how an OS works](00-foundations/how-an-os-works.md), the [Linux shell](00-foundations/linux-shell-essentials.md),
  [Windows basics](00-foundations/windows-essentials.md),
  [finding files, text, IPs and services](00-foundations/searching-and-locating.md),
  [Bash](00-foundations/bash-scripting.md) / [Python](00-foundations/python-for-security.md) /
  [PowerShell](00-foundations/powershell-for-security.md), [crypto basics](00-foundations/crypto-basics.md),
  [virtualization](00-foundations/virtualization-and-containers.md).
- **Labs:** OverTheWire *Bandit* 0–20, picoCTF general skills, Linux Journey, TryHackMe free
  "pre-security" rooms 🟡.
- **Capstone:** build the [home lab](lab/index.md) base: hypervisor, isolated network, Kali VM,
  one Linux and one Windows VM that can ping each other but not the internet.

## L1: Linux & Windows admin + networking

- **Study:** [Linux](10-linux/index.md) admin: [permissions](10-linux/users-permissions-acls.md),
  [systemd and cron](10-linux/processes-systemd-cron.md), [logging](10-linux/logging-journald-auditd.md),
  [SSH](10-linux/ssh-hardening.md), [firewalling](10-linux/firewalling-nftables-ufw.md);
  [Windows](20-windows/index.md) [internals, registry, services](20-windows/internals-tokens-services-registry.md),
  PowerShell, [event logs](20-windows/event-logs.md);
  [Wireshark basics](00-foundations/packet-analysis.md).
- **Labs:** Bandit to the end, OverTheWire *Natas* 0–10, PortSwigger Academy apprentice labs,
  Malware-Traffic-Analysis beginner PCAPs.
- **Capstone:** write a Bash script and a PowerShell script that each collect a host's users,
  services, listening ports and scheduled tasks into a report. These become your first IR triage
  tools.

## L2: Junior SOC analyst / junior pentester

- **Red:** [methodology & scoping](30-red-team/methodology-scoping-roe.md),
  [recon/OSINT](30-red-team/osint-recon.md), [scanning](30-red-team/scanning-enumeration.md),
  the [OWASP Top 10](30-red-team/web-owasp-top10.md), [password attacks](30-red-team/password-attacks.md),
  [reporting that people act on](30-red-team/reporting.md),
  [Linux enumeration](10-linux/enumeration-after-foothold.md) and
  [privesc](10-linux/privilege-escalation.md), [Windows privesc](20-windows/privilege-escalation.md) and
  [persistence](20-windows/persistence.md), [credential storage](20-windows/credential-storage.md),
  [AD fundamentals](20-windows/ad-fundamentals.md).
- **Blue:** the [SOC workflow & alert triage](40-blue-team/soc-workflow-triage.md),
  [log sources](40-blue-team/log-sources.md), a [SIEM](40-blue-team/siem-wazuh-elastic-splunk.md)
  (Wazuh/Elastic/Splunk) with [Sysmon](20-windows/sysmon.md), the
  [incident response lifecycle](40-blue-team/incident-response-lifecycle.md),
  [email & phishing analysis](40-blue-team/email-phishing-analysis.md), and
  [Linux hardening with CIS & Lynis](10-linux/hardening-cis-lynis.md), and
  [cloud shared responsibility & IAM](60-cloud-containers/shared-responsibility-iam.md).
- **Labs:** DVWA, Juice Shop, Metasploitable 3, VulnHub easy boxes, HTB Starting Point 🟡,
  Blue Team Labs Online free challenges 🟡, LetsDefend free 🟡.
- **Capstone:** compromise Metasploitable 3 Windows in your lab **with Wazuh + Sysmon watching**,
  then write both a pentest report and an incident timeline of the same attack.

## L3: AD, web and DFIR practitioner

- **Red:** [Kerberos/NTLM](20-windows/kerberos-ntlm.md),
  [AD attack paths & graph thinking](30-red-team/ad-attack-paths.md) (on top of the
  [AD attacks](20-windows/ad-attacks.md) techniques), [lateral movement](20-windows/lateral-movement.md),
  [web deep dives](30-red-team/web-deep-dives.md), [network attacks](30-red-team/network-attacks.md),
  [pivoting](30-red-team/pivoting-tunnelling.md), [Linux persistence](10-linux/persistence.md),
  [OSINT deep dive](70-specialties/osint-deep-dive.md),
  [Android app security](70-specialties/android-app-security.md). Defend the same paths with
  [AD hardening](20-windows/ad-hardening.md).
- **Blue:** [detection engineering with Sigma](40-blue-team/detection-engineering-sigma.md),
  [threat hunting](40-blue-team/threat-hunting.md), [disk](40-blue-team/disk-forensics-timelines.md)
  & [memory forensics](40-blue-team/memory-forensics-volatility.md),
  [Velociraptor](40-blue-team/endpoint-visibility-velociraptor.md),
  [Zeek/Suricata NSM](40-blue-team/nsm-zeek-suricata.md),
  [threat intelligence](40-blue-team/threat-intelligence.md),
  [Windows forensics artifacts](20-windows/forensics-artifacts.md),
  [Linux forensics & live response](10-linux/forensics-live-response.md), and
  [containers from the host's view](10-linux/containers-namespaces-cgroups.md).
- **Cloud:** [AWS](60-cloud-containers/aws-security.md), [Azure / Entra ID](60-cloud-containers/azure-entra.md),
  [GCP](60-cloud-containers/gcp-security.md) and [Docker](60-cloud-containers/docker-security.md):
  attack and detect in free-tier accounts and local containers you own.
- **Labs:** [GOAD](lab/ad-lab.md), PortSwigger practitioner labs, Vulhub CVE environments, OTRF
  Security-Datasets, EVTX-ATTACK-SAMPLES, CyberDefenders free labs 🟡, flAWS 1 & 2.
- **Capstone:** take GOAD from a low-privilege user to Domain Admin, then write a Sigma rule for
  each step and prove that it fires on the replay.

## L4: Detection engineer / red-team operator

- **Red:** [C2 concepts](30-red-team/c2-concepts.md), [OPSEC & detection awareness](30-red-team/opsec-detection-awareness.md),
  [binary exploitation](30-red-team/binary-exploitation-intro.md) and [ROP](70-specialties/stack-exploitation-rop.md),
  [cloud](60-cloud-containers/index.md) and [Kubernetes](60-cloud-containers/kubernetes-security.md) attacks.
- **Blue:** [detection-as-code](50-purple-team/detection-as-code.md) and
  [ATT&CK coverage tracking](50-purple-team/attack-navigator-coverage.md) (building on
  [detection engineering](40-blue-team/detection-engineering-sigma.md)), malware analysis —
  [static](40-blue-team/malware-analysis-static.md) and
  [dynamic & sandboxing](40-blue-team/malware-analysis-dynamic.md).
- **Purple:** [emulate → detect → tune](50-purple-team/exercise-design.md) with
  [Atomic Red Team](50-purple-team/atomic-red-team.md) and [Caldera](50-purple-team/caldera.md).
- **Labs:** Splunk Attack Range, BOTS v3, ROP Emporium, Exploit Education Phoenix, CloudGoat,
  Kubernetes Goat.
- **Capstone:** a purple-team exercise covering 20 ATT&CK techniques with an ATT&CK Navigator
  coverage layer from before and after.

## L5: Expert

- **Study:** [Specialties](70-specialties/index.md) ([RE with Ghidra](70-specialties/assembly-re-ghidra.md),
  [heap exploitation](70-specialties/heap-exploitation.md), [crypto attacks](70-specialties/applied-crypto-attacks.md)),
  [case studies](90-case-studies/index.md) written in your own words, the AI security track,
  and the [Forward Deployed Engineering](70-specialties/forward-deployed-engineering.md) track.
- **Labs:** how2heap, pwn.college advanced dojos, OST2 deep courses, reproducing CVEs in Vulhub
  and writing the detection for each.
- **Capstone:** publish a technical write-up: a root-cause analysis of a real CVE, or a new
  detection with its test data.

## AI track (parallel)

Start at L2 and grow with it: [how models work → using them → tools and MCP → restricting access →
AI security](80-ai/index.md). Build the [AI lab](lab/ai-lab.md) first; everything runs locally.

- **Foundations:** [how models work](80-ai/how-models-work.md),
  [training & model types](80-ai/training-and-model-types.md),
  [using models & prompting](80-ai/using-models-prompting.md),
  [running local models](80-ai/running-local-models.md).
- **Building with AI:** [RAG](80-ai/rag-retrieval.md), [tool calling & agents](80-ai/tool-calling-agents.md),
  [MCP](80-ai/mcp-model-context-protocol.md), [sandboxing & human-in-the-loop](80-ai/sandboxing-hitl.md).
- **Restricting and governing:** [AI gateways](80-ai/ai-gateways-access-control.md),
  [RBAC, secrets & audit](80-ai/rbac-secrets-audit.md), [governance](80-ai/ai-governance.md).
- **Attack and defend:** [OWASP LLM & ATLAS](80-ai/owasp-llm-atlas.md),
  [prompt injection](80-ai/prompt-injection.md),
  [agent & tool abuse](80-ai/agent-tool-abuse-output-handling.md),
  [model supply chain](80-ai/model-supply-chain.md), [guardrails](80-ai/ai-defences-guardrails.md),
  [red-teaming AI](80-ai/red-teaming-ai-tools.md),
  [AI for security work](80-ai/ai-for-security-work.md).
- **Capstone:** a self-hosted AI gateway with per-user keys and model allow-lists, attacked with
  garak and defended with guardrails.

## Cert syllabi as checklists (optional)

Free syllabi are useful for spotting gaps even if you never sit the exam: CompTIA Security+ / CySA+
exam objectives (free PDFs), and the published topic lists of well-known practical pentest and DFIR
certifications. Professor Messer's free Security+ videos are in the
[catalog](resources/courses.md).
