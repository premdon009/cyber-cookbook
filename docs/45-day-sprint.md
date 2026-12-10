# 45-day time-boxed study sprint

A concrete, day-by-day run through this cookbook for someone who can give it **~3–4 hours a day for
45 days**. It layers straight onto the [roadmap](roadmap.md) (L0 → L5) and the
[home lab](lab/index.md): six phases, each ending with something you built or detected.

!!! tip "How to use it"
    - **Split each day ~40% theory / 60% hands-on.** Read the linked notes, then do the lab.
    - **Red and blue every day** where the topic allows — attack something *and* detect it.
    - **Keep a log.** One line per day: what you did, the command that worked, the alert that fired.
    - Falling behind is fine — the order matters more than the dates. Skip nothing in a phase before
      moving on. The [arsenal](arsenal/index.md) cards are your quick reference throughout.

## Before you start (Day 0)
Build the lab so every "Lab" link below has somewhere to run:
[hypervisor & network](lab/hypervisor-and-network.md), a Linux VM, a
[Windows/AD lab](lab/ad-lab.md), the [SIEM stack](lab/siem-stack.md),
[web & CVE targets](lab/web-and-cve-targets.md). Read [how to use this cookbook](how-to-use.md) and
[ethics & legal](ethics-and-legal.md) first — everything here is lab-scoped and for authorised testing.

## Phase 1 — Foundations (Days 1–7, L0)
Get fluent in the shell, networking and the web before anything security-specific.

| Day | Focus | Study | Lab |
|---|---|---|---|
| 1 | Shell & files | [linux-shell-essentials](00-foundations/linux-shell-essentials.md), [searching & locating](00-foundations/searching-and-locating.md) | OverTheWire Bandit 0–15 |
| 2 | Scripting | [bash-scripting](00-foundations/bash-scripting.md), [python-for-security](00-foundations/python-for-security.md) | Bandit 16–24; write a log-parser |
| 3 | How systems run | [how-an-os-works](00-foundations/how-an-os-works.md), [virtualization & containers](00-foundations/virtualization-and-containers.md) | Bandit 25–34 |
| 4 | Networking | [networking OSI/TCPIP](00-foundations/networking-osi-tcpip.md), [dns-dhcp-arp-icmp](00-foundations/dns-dhcp-arp-icmp.md) | Lab: map your lab network |
| 5 | Packets | [packet-analysis](00-foundations/packet-analysis.md) + [Wireshark card](arsenal/wireshark.md) | Capture & dissect lab traffic |
| 6 | Web & TLS | [http-tls-sessions](00-foundations/http-tls-sessions.md) | Inspect a TLS handshake in Wireshark |
| 7 | Crypto + Windows/PS basics | [crypto-basics](00-foundations/crypto-basics.md), [windows-essentials](00-foundations/windows-essentials.md), [powershell-for-security](00-foundations/powershell-for-security.md) | CryptoHack intro; a PowerShell one-liner |

## Phase 2 — Admin & internals (Days 8–15, L1)
Learn to run and harden the two platforms you'll attack and defend.

| Day | Focus | Study | Lab |
|---|---|---|---|
| 8 | Linux users & services | [users-permissions-acls](10-linux/users-permissions-acls.md), [processes-systemd-cron](10-linux/processes-systemd-cron.md) | Create a hardened service unit |
| 9 | Linux logging & firewalling | [logging journald/auditd](10-linux/logging-journald-auditd.md), [nftables/ufw](10-linux/firewalling-nftables-ufw.md) | auditd rule + test it |
| 10 | Linux hardening & SSH | [hardening CIS/Lynis](10-linux/hardening-cis-lynis.md), [ssh-hardening](10-linux/ssh-hardening.md) | Run Lynis, fix three findings |
| 11 | Linux privesc | [privilege-escalation](10-linux/privilege-escalation.md), [enumeration-after-foothold](10-linux/enumeration-after-foothold.md) | Lab: a SUID/sudo privesc |
| 12 | Windows internals | [internals: tokens/services/registry](20-windows/internals-tokens-services-registry.md), [event logs](20-windows/event-logs.md) | Read Security log IDs |
| 13 | Sysmon & persistence | [sysmon](20-windows/sysmon.md), [persistence](20-windows/persistence.md) | Install Sysmon, log a Run-key |
| 14 | AD fundamentals | [ad-fundamentals](20-windows/ad-fundamentals.md), [kerberos-ntlm](20-windows/kerberos-ntlm.md) | Build the [AD lab](lab/ad-lab.md) |
| 15 | Containers | [containers: namespaces/cgroups](10-linux/containers-namespaces-cgroups.md), [docker-security](60-cloud-containers/docker-security.md) | Break out of a mis-run container (lab) |

## Phase 3 — Blue team core (Days 16–25, L2–L3)
Build the defender's loop: see it, detect it, respond to it.

| Day | Focus | Study | Lab |
|---|---|---|---|
| 16 | SOC & log sources | [soc-workflow-triage](40-blue-team/soc-workflow-triage.md), [log-sources](40-blue-team/log-sources.md) | Triage a sample alert |
| 17 | SIEM | [SIEM: Wazuh/Elastic/Splunk](40-blue-team/siem-wazuh-elastic-splunk.md) + [Splunk](arsenal/splunk-spl.md) / [Elastic](arsenal/elastic-stack.md) / [Wazuh](arsenal/wazuh.md) cards | Ingest logs into the [SIEM stack](lab/siem-stack.md) |
| 18 | Sentinel & KQL | [microsoft-sentinel-kql](40-blue-team/microsoft-sentinel-kql.md) + [card](arsenal/microsoft-sentinel-kql.md) | KQL demo env: brute-force & Kerberoast hunts |
| 19 | Endpoint visibility | [osquery](40-blue-team/endpoint-visibility-osquery.md) + [card](arsenal/osquery.md), [velociraptor](40-blue-team/endpoint-visibility-velociraptor.md) + [card](arsenal/velociraptor.md) | Hunt an unbacked process |
| 20 | Detection engineering | [detection-engineering-sigma](40-blue-team/detection-engineering-sigma.md) | Write + test a Sigma rule |
| 21 | Threat hunting | [threat-hunting](40-blue-team/threat-hunting.md), [threat-intelligence](40-blue-team/threat-intelligence.md) | Run a hypothesis-driven hunt |
| 22 | NSM & egress | [nsm-zeek-suricata](40-blue-team/nsm-zeek-suricata.md), [egress controls](40-blue-team/egress-controls-dns-web-filtering.md) | Detect DNS tunnelling in Zeek |
| 23 | IR lifecycle | [incident-response-lifecycle](40-blue-team/incident-response-lifecycle.md), [email-phishing-analysis](40-blue-team/email-phishing-analysis.md) | Triage a phishing email |
| 24 | Forensics | [disk-forensics-timelines](40-blue-team/disk-forensics-timelines.md), [forensics live-response](10-linux/forensics-live-response.md) | Build a super-timeline |
| 25 | Memory forensics | [memory-forensics-volatility](40-blue-team/memory-forensics-volatility.md) | Find an injected process in a dump |

## Phase 4 — Red team core (Days 26–34, L2–L4)
Learn offence framed defender-first: every technique with its detection.

| Day | Focus | Study | Lab |
|---|---|---|---|
| 26 | Methodology & recon | [methodology-scoping-roe](30-red-team/methodology-scoping-roe.md), [osint-recon](30-red-team/osint-recon.md) | Scope a lab engagement |
| 27 | Scanning | [scanning-enumeration](30-red-team/scanning-enumeration.md) + [Nmap card](arsenal/nmap.md) | Nmap sweep + NSE on the lab |
| 28 | Web attacks I | [web-owasp-top10](30-red-team/web-owasp-top10.md) + [Burp card](arsenal/burp-suite.md) | Web Security Academy labs |
| 29 | Web attacks II | [web-deep-dives](30-red-team/web-deep-dives.md) + [SQLmap card](arsenal/sqlmap.md) | SQLi on juice-shop/DVWA |
| 30 | Passwords | [password-attacks](30-red-team/password-attacks.md) + [Hashcat card](arsenal/hashcat.md) | Crack lab-captured hashes |
| 31 | AD attacks | [ad-attacks](20-windows/ad-attacks.md), [ad-attack-paths](30-red-team/ad-attack-paths.md) + [BloodHound card](arsenal/bloodhound-sharphound.md) | Kerberoast + map paths; detect 4769 |
| 32 | Lateral movement & creds | [lateral-movement](20-windows/lateral-movement.md), [credential-storage](20-windows/credential-storage.md) + [Mimikatz detection card](arsenal/mimikatz.md) | Detect LSASS access (Sysmon EID 10) |
| 33 | Pivoting & network attacks | [pivoting-tunnelling](30-red-team/pivoting-tunnelling.md), [network-attacks](30-red-team/network-attacks.md) + [Netcat card](arsenal/netcat.md) | Pivot through a lab host |
| 34 | C2 & OPSEC | [c2-concepts](30-red-team/c2-concepts.md) + [Sliver](arsenal/sliver.md) / [Havoc](arsenal/havoc.md) cards, [opsec-detection-awareness](30-red-team/opsec-detection-awareness.md) | Beacon in the lab; detect the rhythm |

## Phase 5 — Specialties, cloud & AI (Days 35–41, L4–L5)
The enterprise and AI depth that separates L4 from L2.

| Day | Focus | Study | Lab |
|---|---|---|---|
| 35 | EDR/XDR internals | [edr-xdr-internals-and-detection](20-windows/edr-xdr-internals-and-detection.md) | Detect an unhooking tell (Sigma) |
| 36 | Identity, DLP, email | [PAM](20-windows/privileged-access-management.md), [data-governance-dlp](40-blue-team/data-governance-dlp.md), [email-security-gateways](40-blue-team/email-security-gateways.md) | Alert on a forwarding rule |
| 37 | Cloud | [shared-responsibility-iam](60-cloud-containers/shared-responsibility-iam.md), [aws-security](60-cloud-containers/aws-security.md) / [azure-entra](60-cloud-containers/azure-entra.md) | Free-tier: find a misconfig |
| 38 | Kubernetes | [kubernetes-security](60-cloud-containers/kubernetes-security.md) | kube-bench on a lab cluster |
| 39 | Purple team | [atomic-red-team](50-purple-team/atomic-red-team.md), [caldera](50-purple-team/caldera.md) + [card](arsenal/caldera.md), [detection-as-code](50-purple-team/detection-as-code.md) | Emulate a chain; measure coverage |
| 40 | AI security I | [AI lab](lab/ai-lab.md), [rag-retrieval](80-ai/rag-retrieval.md), [tool-calling-agents](80-ai/tool-calling-agents.md), [mcp](80-ai/mcp-model-context-protocol.md) | Build a local RAG + tool |
| 41 | AI security II | [owasp-llm-atlas](80-ai/owasp-llm-atlas.md), [prompt-injection](80-ai/prompt-injection.md), [guardrails](80-ai/ai-defences-guardrails.md), [red-teaming-ai](80-ai/red-teaming-ai-tools.md) | garak a local model; add a guardrail |

## Phase 6 — Capstone & career (Days 42–45, L5)
Prove it and point it somewhere.

| Day | Focus | Study | Lab / deliverable |
|---|---|---|---|
| 42 | Case studies | [case studies](90-case-studies/index.md) — pick two | Re-write each in your own words |
| 43 | Governance | [compliance-standards](40-blue-team/compliance-standards.md), [ai-governance](80-ai/ai-governance.md) | Map your capstone to CSF/SSDF |
| 44 | FDE / specialty | [Forward Deployed Engineering](70-specialties/forward-deployed-engineering.md) or a [specialty](70-specialties/index.md) | Do one FDE capstone end to end |
| 45 | Write-up | — | Publish a root-cause analysis **or** a new detection with test data |

## After Day 45
You've touched every level of the [roadmap](roadmap.md). Now go **deep**, not wide: pick detection
engineering, red-team operations, DFIR, cloud, or FDE, and build a portfolio piece a month. Keep the
day-log habit — it's the fastest way to see what you actually know.
