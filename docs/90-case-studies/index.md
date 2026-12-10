# Case studies: famous CVEs and hacks

Real incidents are where the topics connect. Each case explains **how it worked**, the
**attack chain mapped to ATT&CK**, the **attacker's and defender's use case**, and how
to **reproduce it safely** in the lab where a purpose-built vulnerable environment exists.
Every case follows the [case-study template](../note-templates/case-study.md), and its facts are
checked against two or more primary sources. Where a fact or a test couldn't be confirmed, it's
listed in [what couldn't be verified](verification-notes.md).

!!! info "Status"
    The 36 planned cases (phase P7a) plus the first researched 2025–2026 incidents (phase P7b) are
    written. Further incidents are picked from the [watchlist](watchlist.md) and added as they're
    researched: the first was [RDP password spray → RansomHub](ransomware-worms/rdp-spray-ransomhub.md),
    then [Bing SEO poisoning → Bumblebee → Akira](ransomware-worms/bing-seo-bumblebee-akira.md),
    and [FortiJump](web-edge/fortijump-fortimanager.md).

## Cases

| Year | Case | Category | Lab repro |
|---|---|---|---|
| 1988 | [Morris Worm](ransomware-worms/morris-worm.md) | Worm | n/a (history) |
| 2010 | [Stuxnet](nation-state/stuxnet.md) | Nation-state / ICS | n/a |
| 2013 | [Target breach (HVAC vendor access)](identity-cloud/target-2013.md) | Identity / third party | n/a |
| 2014 | [Heartbleed (CVE-2014-0160)](linux/heartbleed.md) | Linux / open source | Vulhub |
| 2014 | [Shellshock (CVE-2014-6271)](linux/shellshock.md) | Linux / open source | Vulhub |
| 2016 | [Dirty COW (CVE-2016-5195)](linux/dirty-cow.md) | Linux kernel | VM with an old kernel |
| 2017 | [Equifax / Apache Struts2 (CVE-2017-5638)](web-edge/equifax-struts2.md) | Web | Vulhub |
| 2017 | [EternalBlue (MS17-010) → WannaCry, NotPetya](windows/eternalblue-wannacry-notpetya.md) | Windows / worms | Windows eval VM (exposure + detection only) |
| 2018 | [Spectre / Meltdown](hardware/spectre-meltdown.md) | Hardware | n/a (concept) |
| 2020 | [Zerologon (CVE-2020-1472)](windows/zerologon.md) | Windows / AD | Splunk attack_data (4742 sample) |
| 2020 | [SolarWinds SUNBURST](supply-chain/solarwinds-sunburst.md) | Supply chain | n/a (Golden SAML: OTRF dataset) |
| 2021 | [ProxyLogon / ProxyShell](windows/proxylogon-proxyshell.md) | Windows / Exchange | Splunk attack_data (IIS + Exchange logs) |
| 2021 | [PrintNightmare (CVE-2021-34527)](windows/printnightmare.md) | Windows | Splunk attack_data (Sysmon + PrintService) |
| 2021 | [Colonial Pipeline](ransomware-worms/colonial-pipeline.md) | Ransomware | synthetic VPN logs |
| 2021 | [Kaseya VSA](supply-chain/kaseya-vsa.md) | Supply chain / ransomware | synthetic process events + Sigma→SQLite |
| 2021 | [Log4Shell (CVE-2021-44228)](web-edge/log4shell.md) | Web / Java | stand-in jars + synthetic log; Vulhub |
| 2022 | [PwnKit (CVE-2021-4034)](linux/pwnkit.md) | Linux | stand-in tree; Vulhub (QEMU) |
| 2022 | [Dirty Pipe (CVE-2022-0847)](linux/dirty-pipe.md) | Linux kernel | synthetic passwd + auditd log |
| 2022 | [Follina (CVE-2022-30190)](windows/follina.md) | Windows / Office | Splunk attack_data (Sysmon + 4688) |
| 2022 | [Uber (MFA fatigue)](identity-cloud/uber-2022.md) | Identity / social engineering | Synthetic sign-in logs + fake share |
| 2022 | [LastPass](identity-cloud/lastpass-2022.md) | Identity / cloud | Synthetic CloudTrail + PBKDF2 timing |
| 2023 | [3CX](supply-chain/3cx.md) | Supply chain | Sigma rule + PowerShell inventory (no samples) |
| 2023 | [MOVEit Transfer (CVE-2023-34362)](web-edge/moveit.md) | Web / edge | Synthetic IIS log + PowerShell file sweep |
| 2023 | [Citrix Bleed (CVE-2023-4966)](web-edge/citrix-bleed.md) | Edge device | ns.log session hunt + Sigma + VDA registry (no exploit) |
| 2023 | [MGM Resorts (help-desk social engineering)](identity-cloud/mgm-resorts.md) | Identity / social engineering | Synthetic Okta System Log + Splunk attack_data |
| 2023 | [Storm-0558 signing key](identity-cloud/storm-0558.md) | Cloud identity | n/a |
| 2024 | [Ivanti Connect Secure chain (CVE-2023-46805 / CVE-2024-21887)](web-edge/ivanti-connect-secure.md) | Edge device | n/a |
| 2024 | [xz-utils backdoor (CVE-2024-3094)](supply-chain/xz-utils.md) | Supply chain / Linux | n/a (concept) |
| 2024 | [Midnight Blizzard vs Microsoft](identity-cloud/midnight-blizzard.md) | Cloud identity | Splunk attack_data (OAuth grant logs) |
| 2024 | [Change Healthcare](ransomware-worms/change-healthcare.md) | Ransomware | Synthetic sign-in log (DuckDB) + Sigma + PowerShell sweep |
| 2024 | [Snowflake customer breaches](identity-cloud/snowflake.md) | Cloud identity | Mock account-usage tables in DuckDB |
| 2024 | [regreSSHion (CVE-2024-6387)](linux/regresshion.md) | Linux / OpenSSH | Log hunt (Python) + host check (bash), no exploit |
| 2024 | [Salt Typhoon telecom intrusions](nation-state/salt-typhoon.md) | Nation-state / telecom | Config drift (Python) + Sigma + flow hunt (DuckDB) |
| 2024 | [CrowdStrike outage (not a hack)](resilience/crowdstrike-outage.md) | Resilience | Crash-storm query (DuckDB) + PowerShell readiness + Sigma |
| 2024 | [RDP password spray → RansomHub (DFIR Report)](ransomware-worms/rdp-spray-ransomhub.md) | Ransomware | Spray hunt (Python) + DCSync Sigma + PowerShell RDP exposure check |
| 2024 | [FortiJump: FortiManager (CVE-2024-47575)](web-edge/fortijump-fortimanager.md) | Edge device / management plane | FortiManager log Sigma + FGFM probe-then-upload hunt (DuckDB) + offline config check (Python) |
| 2025 | [EchoLeak in M365 Copilot (CVE-2025-32711)](ai/echoleak.md) | AI | Copilot audit hunt (Python) + Markdown output guard (Python) |
| 2025 | [SharePoint "ToolShell" (CVE-2025-53770)](windows/toolshell.md) | Windows / web | IIS log hunt (Python) + Sigma + PowerShell check |
| 2025 | [Citrix Bleed 2 (CVE-2025-5777)](web-edge/citrix-bleed-2.md) | Edge device | ns.log session hunt (Python), no exploit |
| 2025 | [Cisco ASA/FTD zero-days / ArcaneDoor (CVE-2025-20333, CVE-2025-20362)](web-edge/cisco-asa-arcanedoor.md) | Edge device / firmware | Offline firmware-dump signature scan (Python) |
| 2025 | [Salesloft Drift → Salesforce (UNC6395)](identity-cloud/salesloft-drift.md) | Cloud identity / SaaS supply chain | Mock Event Monitoring table in DuckDB |
| 2025 | [Bing SEO poisoning → Bumblebee → Akira (DFIR Report)](ransomware-worms/bing-seo-bumblebee-akira.md) | Ransomware | MSI-origin hunt (PowerShell) + new-admin query (DuckDB) + wbadmin/Veeam Sigma |
| 2025–26 | [Shai-Hulud npm worm](supply-chain/shai-hulud-npm-worm.md) | Supply chain | npm dependency-tree IOC scan (Python) |

"n/a" for lab repro means no safe, purpose-built environment exists. Those cases are studied from
public write-ups and the detection side, using public log datasets where possible.
