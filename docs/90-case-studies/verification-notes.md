# What couldn't be verified

Each case study confirms its facts from two or more primary sources. Where that wasn't possible, or where a detection could only be tested on synthetic data, the gap is listed here. Cases with nothing to report are not listed. Read each item as "use with care", not as an error: the notes already hedge or omit these points, and this page records why.

## [Spectre / Meltdown](hardware/spectre-meltdown.md)

- **Microsoft's SpeculationControl module:** it wasn't run. Its `-Quiet` flag and property names were checked from the module source in the PowerShell Gallery package instead.
- **Lab steps 3 and 4:** the `mitigations=off` reboot and the `dd` timing comparison weren't run, because no lab VM was available.

## [Zerologon (CVE-2020-1472)](windows/zerologon.md)

- **No exploitation lab:** there is no verified source of a deliberately unpatched domain controller image. Evaluation ISOs are patched, and GOAD's vulnerability to Zerologon is unconfirmed. The lab uses the Splunk attack_data 4742 sample and a patch-state check instead.
- **Lab not fully run:** step 4 (the patch-state check on a live lab DC) wasn't run, as no DC was available. The PowerShell hunt was tested on Windows PowerShell 5.1 against the Splunk sample and a negative copy.
- **CVSS:** the note quotes NVD's 10.0. Microsoft, as CNA, scores it 5.5. The reason for the difference is unconfirmed.
- **Detection signal:** the 4742 `ANONYMOUS LOGON` signal comes from CERT-EU, the NCSC and Splunk, not from Microsoft.
- **Left out:** per-OS KB numbers for the August 2020 fix, the MERCURY/MuddyWater attribution (secondary press only), and the Samba "server schannel" configuration detail. The note says only "upgrade to a 2020-09-23 or later release".
- **Source access:** the Secura blog returned 403 to automated fetches, so an archive copy was used.

## [SolarWinds SUNBURST](supply-chain/solarwinds-sunburst.md)

- **Timeline dates:** SolarWinds' own timeline pages returned 403 to automated fetches, so the September 2019 start and June 2020 removal dates aren't cited. Microsoft's October 2019 date is used instead.
- **Initial entry vector:** how the attackers first got into SolarWinds was never published.
- **Victim counts:** the White House figure of "9 agencies / ~100 companies" wasn't verified, so it is omitted.
- **Detection:** the DNS-egress script was tested only on synthetic Zeek `dns.log` data. The DGA label in the example is made up.
- **Not opened:** the OTRF GoldenSAMLADFSMailAccess dataset wasn't downloaded or opened, and Mandiant's countermeasures repository wasn't checked.

## [ProxyLogon / ProxyShell](windows/proxylogon-proxyshell.md)

- **No Exchange lab:** no free, exploitable Exchange image was found. Vulhub and GOAD are not known to offer one, but their full listings weren't checked. The lab replays Splunk attack_data IIS and MSExchange Management logs. Whether GOAD's Exchange build is exploitable wasn't verified.
- **ProxyLogon indicators:** the HttpProxy and ECP log indicators are described from Microsoft's blog but weren't tested, as no public log sample was found. `Test-ProxyLogon.ps1` wasn't run because it needs an Exchange server, and the OTRF `proxylogon_ssrf_rce_poc.zip` wasn't downloaded or inspected.
- **Patch date:** sources differ, with 03-02 (US) and 03-03 (Taiwan).
- **Left out:** the "tens of thousands" victim count (press only), the KB numbers for the March, April and May 2021 updates (not verified), and ransomware-affiliate use of ProxyShell (seen only in secondary reports).
- **ATT&CK:** only T1190 and T1505.003 are mapped by a source (SigmaHQ). T1098, T1114.002, T1003.001 and T1560.001 are the cookbook's own mapping.

## [PrintNightmare (CVE-2021-34527)](windows/printnightmare.md)

- **No exploitation lab:** GOAD has no PrintNightmare role. The lab replays Splunk attack_data Sysmon and PrintService logs and runs a read-only posture check.
- **Posture check:** the commands were tested only on a non-DC Windows 10/11 desktop (spooler running, no PointAndPrint policy), not on a domain controller.
- **Event sources:** event IDs 808 and 316 come from Sigma and Splunk content, not a Microsoft page. The claim that `PrintService/Operational` is disabled by default wasn't verified, so the note says it "may need enabling". Security 5145 and Zeek DCE-RPC signals are described but weren't tested.
- **CVSS:** the NVD vector for CVE-2021-1675 is still local.
- **Left out:** who leaked the June 2021 proof of concept (unconfirmed, so nobody is named), ransomware use by Magniber and Conti (not verified from primary sources), and MS-RPRN opnums (taken from Sigma comments only).

## [Colonial Pipeline](ransomware-worms/colonial-pipeline.md)

- **No real logs:** the incident was a credential and MFA gap, and no DarkSide dataset was found. The lab uses synthetic VPN CSVs with invented 2026 dates.
- **Credential origin:** the primary record doesn't say how the VPN credentials were obtained, and the note doesn't guess.
- **Press-only, left out:** the first-intrusion date of 2021-04-29 and the ~100 GB exfiltration (Bloomberg, Mandiant), the USD ransom of about $4.4M (the note gives 75 BTC), and "normal operations by 2021-05-15" (the note says only that the restart began on 2021-05-12).
- **Hearing quote:** the "single-factor ... complicated password" quote comes from the hearing Q&A. The archived transcript URL wasn't re-verified (hsgac.senate.gov returns 403 to automated fetches), so Sources cite only the written testimony, which states the legacy-VPN-profile fact.
- **ATT&CK:** T1133, T1090.003 and T1486 come from AA21-131A, which covers DarkSide generally, not this intrusion. T1078, T1021.001 and T1490 are the cookbook's mapping.

## [Kaseya VSA](supply-chain/kaseya-vsa.md)

- **Vulnerabilities:** only CVE-2021-30116 is confirmed as exploited. Neither Kaseya nor DIVD named the second vulnerability, and Kaseya didn't publish the exact exploit chain (auth bypass, then `KUpload.dll`).
- **Impact counts:** sources differ. Kaseya says fewer than 60 direct customers and fewer than 1,500 downstream businesses. Huntress says about 30 MSPs and more than 1,000 businesses. Both are given, not merged.
- **Left out:** the USD 70M universal-decryptor demand (press only) and the January 2022 FSB arrests (secondary sources, not tied to Kaseya).
- **Sentencing:** Vasinskyi's sentencing on 2024-05-01 is known only from an archived N.D. Tex. release. The note says "sentenced in May 2024" without figures.
- **No lab recording:** the Splunk attack_data REvil path wasn't verified. The lab uses synthetic process events and a Sigma-to-SQLite conversion.
- **ATT&CK:** every ID is the cookbook's own mapping, as CISA and Kaseya publish none.

## [Log4Shell (CVE-2021-44228)](web-edge/log4shell.md)

- **Vulhub lab not run:** the `log4j/CVE-2021-44228` environment (Solr 8.11.0) wasn't run because Docker was unavailable. The note's lab uses stand-in jars and a synthetic access log, which were tested. Vulhub is offered as an optional, isolated, DNS-callback-only extension.
- **CVE-2021-44832 fixed versions:** Apache says 2.17.0, 2.12.3 and 2.3.1, while NVD says 2.17.1, 2.12.4 and 2.3.2. The note recommends the NVD versions, as the safer choice.
- **CVE-2021-45046 date:** CISA says 2021-12-13 and NVD published on 2021-12-14, so the note gives the range 12-14 to 12-28.
- **Not cited:** LunaSec's 2021-12-09 disclosure post couldn't be fetched.
- **Detection limits:** the log hunter handles common nested and encoded lookups only. It isn't a complete de-obfuscator.
- **ATT&CK:** T1595.002, T1059.004 and T1496.001 are the cookbook's mapping. The others come from AA22-320A, which describes one intrusion, not the whole campaign.

## [PwnKit (CVE-2021-4034)](linux/pwnkit.md)

- **No exploit run:** this is by design. The Vulhub QEMU lab wasn't run either (no Docker, and no nested virtualisation). The lab uses a stand-in tree with an empty SUID file and empty `GCONV_PATH` artefacts.
- **Fixed version:** "polkit 121 is the first upstream release with the fix" is inferred from tag dates, so the note says "the first upstream release after the fix".
- **Distribution details:** Red Hat RPM version numbers weren't captured, so the note cites RHSA IDs only. Same-day release dates for Debian and Red Hat weren't confirmed. Only Ubuntu's same-day USN is stated.
- **auditd advice:** the suggestion to watch `execve` of `/usr/bin/pkexec` wasn't tested, as no auditd was available. It is worded as advice, with no rule text.
- **Left out:** "public exploits within hours" (secondary source only).
- **ATT&CK:** T1548.001 comes from a SigmaHQ tag, and T1068 and T1574 from Elastic tags. T1078 and T1059.004 are the cookbook's mapping.

## [Dirty Pipe (CVE-2022-0847)](linux/dirty-pipe.md)

- **No lab environment:** there is no Vulhub lab, and no vulnerable kernel was available (the test machine runs kernel 6.18). The exact distribution and kernel pairing for a lab VM wasn't verified. The lab uses synthetic `passwd` and `audit.log` inputs.
- **auditd rule:** the splice rule wasn't loaded or tested. Its syntax is standard `auditctl`. The `audit.log` lines are synthetic.
- **No SigmaHQ rule:** there was none for this CVE as of 2026-12-03, and the note says so.
- **Removed or not cited:** the claim that the Galaxy S22 is affected (no primary source) and the Ubuntu CVE page (it returned 504). Ubuntu 21.10 and kernel 5.13 status is taken from the fact sheet. Sysdig's container-persistence claim and its CVSS 8.8 aren't official, so they are omitted.
- **File-integrity reasoning:** the point about file-integrity tools and the page cache is reasoning, worded as "debsums/rpm read through the page cache".
- **Attribution and ATT&CK:** there is no threat-actor attribution, and "exploited" rests on the KEV listing and the Android bulletin's "limited, targeted" note. T1068 is standard. T1078, T1059.004, T1136.001 and T1548.001 are the cookbook's mapping.

## [Follina (CVE-2022-30190)](windows/follina.md)

- **Hedged or left out:** the origin of the "Follina" name, the exact April 2022 report date (press disagrees on 04-12 and 04-21, and MSRC gives none), and the first-sighting date in late May 2022 (a tweet ID and Rapid7 differ). Also the Proofpoint TA413 post (404 on fetch), named commodity-malware or ransomware campaigns (KEV says ransomware use is "Known" without naming a group), and DogWalk (CVE-2022-34713), which isn't covered.
- **MSRC closure:** that MSRC closed the report as "not a security issue" is the researcher's account only.
- **Rapid7:** its analysis now returns 404, so it isn't cited.
- **KB mapping:** the exact KB-to-build mapping isn't reproduced. The note points readers to the MSRC table.
- **No vulnerable VM:** there is no vulnerable Windows VM or exploit document. The lab replays Splunk attack_data (5 real events) plus 3 synthetic benign rows. The flattening script in lab step 2 is described, not shipped.
- **ATT&CK:** T1221 is cited in How it works and Attack chain. All 7 IDs were checked and are the cookbook's mapping.

## [Uber (MFA fatigue)](identity-cloud/uber-2022.md)

- **Attacker and press claims:** the WhatsApp "Uber IT" contact, device enrolment, AWS, GSuite, OneLogin and Duo access, and the attacker's age are attacker or press claims. The note says so or omits them.
- **Later access:** Uber never said how the other employee accounts were reached. The PowerShell-on-a-share and PAM step rests on CyberArk ("reportedly") as cited by the CSRB, which names no company in its body text.
- **Kurtaj:** the link to the attacker is press-only. His 2026 plea and sentence and the USD 2.8M loss figure also come from press only (Help Net Security). The sentencing day is given only as "late November 2026", and no CPS or court document was fetched.
- **Detection:** it was tested on synthetic Entra sign-in JSON only, with no tenant. The `additionalDetails` string comes from SigmaHQ and Sentinel usage, not a live log. Okta and Duo equivalents are described, not tested.
- **Secret scan:** the PowerShell scan was tested on Windows PowerShell 5.1 against a fake share. Gitleaks and TruffleHog weren't run.
- **Legal status:** the status of Sullivan's certiorari petition wasn't checked.

## [LastPass](identity-cloud/lastpass-2022.md)

- **Plex identification:** it comes from the ICO penalty notice (para 46, fn 74) and Krebs. LastPass's own pages never name Plex. Plex's "not contacted" statement (Vice) and its forum post weren't fetched. The T1190 mapping for this step assumes internet exposure, which no primary source states.
- **Differing accounts:** the ICO's account (MFA bypass through a trusted-device cookie, linked personal and business vaults, slightly different dates) is presented beside LastPass's, not merged.
- **Crypto link:** it rests on Krebs' 2023 researchers, a 2025 US seizure filing and TRM's 2025 work. The filing's probable-cause wording was read via Krebs, and the filing and case number weren't opened. LastPass disputes that the link is conclusive, and the original intrusion is unattributed.
- **Detection:** it was tested on synthetic CloudTrail only, as no AWS account was used (S3 data events cost money). GuardDuty finding type names aren't itemised.
- **PBKDF2 history:** the iteration counts (1, 500, 5,000, 100,100 and 600,000) come from Krebs quoting Palant, plus ICO fn 37. Palant's post wasn't opened.

## [3CX](supply-chain/3cx.md)

- **3CX statements:** 3cx.com (blog and forum) blocks automated fetches. 3CX's statements (PWA advice, 18.12.425 with a new certificate) come from a reseller mirror (one2call.net) and search snippets. "Mandiant all clear" is 3CX's own claim.
- **X_TRADER download:** TechCrunch says April 2022, but Mandiant's report doesn't give a month, so the note says only "2022". The exact download day is unconfirmed.
- **Government advisory:** the UK NCSC and South Korea NIS joint advisory (2023-11-23) couldn't be read directly (404, 403 and an unreadable PDF). It is cited via The Register only for "DPRK state-linked, covers 3CX". No primary government advisory naming Lazarus for 3CX was found.
- **Later developments:** no lawsuits or later developments were found for 2024 to 2026.
- **Detection:** the Sigma rule passed `sigma check` only. The PowerShell inventory was tested on Windows PowerShell 5.1 with renamed system binaries, with no 3CX install.

## [MOVEit Transfer (CVE-2023-34362)](web-edge/moveit.md)

- **Victim counts:** the figures (2,773 organisations, about 95.8M people) are Emsisoft's third-party tally as of 2024-06-28. It mixes breach notices with Cl0p claims, and no newer tally was found.
- **Attribution:** Microsoft's attribution exists only as posts on X (2023-06-05). No Microsoft blog post was found.
- **Root cause:** the Horizon3 chain was read through a fetch summary, as the site returns 403 to scripts. The note keeps it at mechanism level.
- **Left out:** MDL settlement amounts (NSC, Nuance, Cadence and others) and a 2026-06 Bloomberg headline, which came only from search summaries. The SEC notice date is given as the press-release date (2024-08-07).
- **Enforcement:** no Cl0p arrest, indictment or sanction specific to MOVEit was found. The 2021 Ukraine arrests are older and hit the cash-out side.
- **Detection:** `moveit_iis_hunt.py` and `find_moveit_webshell.ps1` were tested on synthetic logs and folders only. The default MOVEit web-root path is a typical install path, not confirmed from Progress documentation.

## [Citrix Bleed (CVE-2023-4966)](web-edge/citrix-bleed.md)

- **No lab for the bug:** NetScaler is commercial and there is no Vulhub image. The public proof of concept is mentioned, not run.
- **ICBC and Boeing:** the link between ICBC and Citrix Bleed is a researcher's inference (Kevin Beaumont, via press), and ICBC never confirmed it. Boeing's own statements don't name the entry point. Only CISA's advisory, with Boeing's contribution, does.
- **Figures, dates and versions:** the Xfinity figure (about 35.9M) comes from the Maine AG filing as reported by SecurityWeek and TechCrunch, as the Maine page wouldn't load. A search snippet gives a 12/6/2023 discovery date that conflicts with the press's Oct 25. The KEV date and Rapid7's date also differ. CISA's version table says 13.1-FIPS 13.1-37.163, while the note uses Citrix's 13.1-37.164.
- **CVE-2025-5777:** exploitation before disclosure rests on AWS's report. ReliaQuest's June 2025 claim is secondary only, and its blog URL returns 404.
- **No Splunk content:** none could be confirmed for this CVE, as GitHub code search needed authentication.
- **Detection:** it was tested on synthetic `ns.log` lines (in Mandiant's and Citrix's published formats) and fake HKCU registry keys on Windows PowerShell 5.1, not on a real appliance or VDA.

## [MGM Resorts (help-desk social engineering)](identity-cloud/mgm-resorts.md)

- **Attack details:** the help-desk vishing call, the Okta and Azure super-admin access and the "100+ ESXi hosts" count come from ALPHV's own post and press reports. MGM never confirmed the vector, method or numbers.
- **Caesars:** the payment of about USD 15M against a USD 30M demand comes from press (WSJ, CNBC) and a 2025 Clark County prosecutor's statement. It never appears in Caesars' filings. Caesars' vendor is reported as Okta by press only.
- **2025 juvenile case:** the prosecutor's "USD 200M loss / 65,000 SSNs" claims are allegations that MGM disputed. They are not used beyond the timeline mention.
- **Okta advisory:** it gives no customer count. Its range of 2023-07-29 to 2023-08-19 is the IOC window, not the campaign span.
- **Detection:** it was tested only on synthetic Okta System Log JSON.
- **ATT&CK:** T1656 is now T1684.001.

## [Storm-0558 signing key](identity-cloud/storm-0558.md)

- **Detection:** the script was tested only on synthetic UAL data, as no M365 tenant was available. The M365 developer-tenant lab step and the Splunk dataset's field layout weren't verified.
- **AppId GUIDs:** the exact AppId GUIDs from the CISA advisory aren't reproduced.
- **ATT&CK:** the mapping is the cookbook's own, as there is no official one.

## [Ivanti Connect Secure chain (CVE-2023-46805 / CVE-2024-21887)](web-edge/ivanti-connect-secure.md)

- **Detection:** the Sigma rule was validated with `sigma check` only, as there were no appliance logs to replay.
- **LIGHTWIRE parameters:** Mandiant gives the filename and the `comp` and `compid` parameters, but not the full path or whether they are in the query or the body. The rule therefore matches the query string only.
- **Fixed builds:** Ivanti's KB (hub.ivanti.com) did not render. Later fixed builds come from Tenable, a secondary source.
- **Dates and CVEs:** the CSAT notice date (June 2024) comes from search results. CISA doesn't name the CVEs.
- **Attribution:** UTA0178 and UNC5221 are not equated.
- **KEV:** CVE-2024-22024 and CVE-2024-21888 are not in KEV.

## [xz-utils backdoor (CVE-2024-3094)](supply-chain/xz-utils.md)

- **Concept only:** by design, no backdoored package was installed. The tarball-versus-git diff lab step is generic and wasn't run against a specific project.
- **Exposure script:** it was tested on a host with xz 5.8.3 and no sshd, and with a fake 5.6.1 `xz` on `PATH`. It wasn't tested on a host with sshd linked to liblzma.
- **Ed448 gate:** the details come from third-party xzbot analysis.
- **Attribution:** the identity behind "Jia Tan" is unknown.
- **Distributions:** the per-distribution list covers Fedora, Debian and Kali only. Arch, openSUSE and Alpine are secondary-only and omitted.

## [Midnight Blizzard vs Microsoft](identity-cloud/midnight-blizzard.md)

- **Mailbox count:** none was published.
- **Detection:** it was tested on synthetic Entra audit JSON only. Exact audit property names such as `AppRole.Value` weren't checked in a live tenant.
- **Splunk dataset:** the T1098.002 dataset uses o365 management-activity fields. It wasn't adapted or tested.
- **SigmaHQ:** the rule logic is named but wasn't opened.
- **ATT&CK:** T1136.003, T1098.002, T1098.003 and T1114.002 are the cookbook's mapping.

## [Change Healthcare](ransomware-worms/change-healthcare.md)

- **Ransom amount:** the ~USD 22M comes from Krebs' blockchain tracing and the affiliate's claims. UnitedHealth confirmed paying but never stated the amount.
- **Initial access:** how the Citrix portal credentials were stolen hasn't been disclosed. The credential-leak story (a Telegram post on 2024-02-11) is an allegation in Nebraska's complaint, and Hudson Rock's infostealer find is unlinked. UnitedHealth has confirmed neither. No incident-response report or IOCs for this intrusion are public, so the lateral-movement and exfiltration rows are ALPHV's typical TTPs (AA23-353A), marked as such.
- **RansomHub:** the second extortion (April 2024) rests on press and vendor reports (for example Barracuda), not a primary source, so the note says "reportedly".
- **Counts and unread sources:** 192.7M is Change's notification count and isn't deduplicated against people counted twice. The HHS OCR breach portal (connection reset) and the Senate Finance written testimony (403) couldn't be read.
- **Dwell time and cost:** Witty's testimony says access began on 2024-02-12 and ransomware followed nine days later, while HIPAA Journal cites a forensic window of 2024-02-17 to 02-20. The note follows the testimony. UnitedHealth never published a cumulative cost, so the note lists the FY2024 USD 2.2B plus 0.867B and the Q4-2025 USD 799M charge separately instead of summing them.
- **Detection:** all three detections were tested on synthetic data only (sign-in JSON, a process-events CSV, and a lab folder on Windows PowerShell 5.1). `find_sync_tools.ps1` matches renamed rclone via `VersionInfo.OriginalFilename`. Whether rclone's Windows release binary sets that field wasn't verified.

## [Snowflake customer breaches](identity-cloud/snowflake.md)

- **Snowflake's own posts:** its blog posts (July 2024 admin-enforced MFA, MFA default, "block single-factor") return 403 to automated fetches. Facts come from The Register, the archived Medium advisory and `docs.snowflake.com`.
- **Victim record counts:** these are forum claims. AT&T's reported payment of about USD 370k (Wired) and Ticketmaster's 560M and 1.3TB figures are press-only and left out.
- **Court outcomes:** no outcome was found for Moucka's sentencing (set for 2026-10-27) as of 2026-12-04. For Binns, Krebs (anonymous sources) says he was released in Turkey and holds Turkish citizenship, while the DOJ lists him as not in US custody.
- **Advance Auto Parts:** there is no 8-K. The Maine AG notice (2,316,591 people) was seen only in search snippets.
- **SQL:** it was tested only in DuckDB on mock tables (with `DATEADD` rewritten), not on a real Snowflake account.

## [regreSSHion (CVE-2024-6387)](linux/regresshion.md)

- **In-the-wild exploitation:** no CISA, vendor PSIRT or government confirmation was found, and a few vendor blogs claim it without evidence. The note says "none confirmed". KEV status after July 2024 is unconfirmed.
- **Exploit reliability:** no reliable public 64-bit exploit is confirmed. Qualys' timings are for 32-bit Debian 12 with 100 connections per grace period.
- **Hunt threshold:** 60 timeouts per source per hour is a judgement call, not a published number.
- **No lab:** no safe verified lab exists, and no VM with sshd was available. The host check was tested with a fake `sshd` and `dpkg-query` on `PATH` and a renamed process for the "(deleted)" restart test. The log hunt used synthetic `auth.log` and journal text built from the log format strings in OpenSSH's source.
- **Package versions:** Amazon Linux and SUSE fixed versions weren't checked. The host check carries only Debian 12, Ubuntu 22.04 and 24.04, and says CHECK elsewhere.

## [Salt Typhoon telecom intrusions](nation-state/salt-typhoon.md)

- **Wiretap (CALEA) access is press-only:** the WSJ reported it. The FBI and CISA statement says only "information subject to U.S. law enforcement requests pursuant to court orders", and the FCC wrote "reportedly". No carrier has said so on the record, and no SEC filing was found.
- **Carrier names and statements:** AT&T, Verizon and Lumen (December 2024) come from press quotes, as the companies' own pages weren't retrieved. Comcast, Digital Realty, Charter, Consolidated, Windstream, Norway (PST 2026) and the Army National Guard memo are press-only and left out. Viasat and Ribbon confirmed intrusions but never named Salt Typhoon. The 2026 FBI wiretap-network breach has no official attribution.
- **Victim counts:** "200+ companies" is a press quote of an FBI spokesperson. The FBI video page (hundreds of US victims, at least 80 countries) returned 403 and was read from a search snippet. The White House's "at least eight telecoms" is from AP and PBS, and the transcript wasn't fetched.
- **CVE use conflicts:** Talos found no evidence of CVE-2023-20198 or CVE-2023-20273 in its cases, while the Canadian Cyber Centre and FBI bulletin reports CVE-2023-20198 against a Canadian telecom. Both are cited.
- **Other gaps:** the CSRB disbandment comes from press and senators' letters, and no DHS notice was read. No indictment or further sanctions were found for the operators or the three AA25-239A companies (as of 2026-12-04).
- **All tests synthetic:** no virtual router (IOS XE, IOS XR or NX-OS) was available. The config-drift script ran on hand-written configs, the Sigma rule passed `sigma check` only, and the DuckDB hunt ran on a made-up `flows.csv`. The IOS XR and NX-OS command strings in the Sigma rule come from the advisory and weren't tested. The keyword rule would also fire on a read-only `show monitor capture`.

## [CrowdStrike outage (not a hack)](resilience/crowdstrike-outage.md)

- **20 vs 21 fields:** the RCA says the template type defined 21 and the sensor supplied 20. CrowdStrike's own remediation hub says the reverse. The note follows the RCA and says so.
- **Device and cost figures:** 8.5 million devices is Microsoft's estimate from sampled crash reports, and CrowdStrike never published a host count. About US$500M for Delta is the CEO's estimate on CNBC (2024-07-31). The "7,000 flights" figure is press-only (NPR said 5,000+) and was dropped. Insured-loss estimates (Parametrix US$5.4B Fortune 500 direct loss, CyberCube US$0.4 to 1.5B insured) are press-only and left out.
- **Delta litigation:** which claims survived the 2025-05-16 ruling comes from press (The Register). CrowdStrike's 10-Q says only "granted in part and denied in part". The case number, judge and CrowdStrike's "single-digit millions" cap argument are press-only and left out.
- **Recovery and regulation:** no EU, Bank of England or Australian regulator report was found. The UK FCA's 2024-10-31 lessons page exists but isn't cited. The Quick Machine Recovery defaults for unmanaged Pro devices, and the exact start of the endpoint-security-platform private preview (July 2025), weren't confirmed. Whether Rapid Response Content ignored N/N-1 sensor update policies isn't stated in a primary source, so the note doesn't claim it.
- **Event IDs:** event 1001 (source BugCheck) in the System log is in Microsoft Learn. The provider name `Microsoft-Windows-WER-SystemErrorReporting` used in the PowerShell filter isn't in an official document, and Kernel-Power event 41 wasn't checked against Microsoft documentation.
- **Attack-side details:** the ATT&CK mapping of the phishing lures is the cookbook's, as CrowdStrike's posts give no technique IDs. The Remcos C2 port is inconsistent in CrowdStrike's own post (433 in the text, 443 in the IOC table) and isn't quoted. Daolpu is confirmed for Chrome and Firefox only.
- **All tests synthetic:** the DuckDB crash-storm query ran on generated `crashes.csv` and `inventory.csv`. `recovery_readiness.ps1` ran on Windows PowerShell 5.1 unelevated only, so its WinRE and BitLocker checks fall back to [CHECK]. The Sigma rule passed `sigma check` only.

## [RDP password spray → RansomHub (DFIR Report)](ransomware-worms/rdp-spray-ransomhub.md)

- **One primary source for the intrusion:** the timeline, counts (six accounts, about 2.03 GB, about 118 hours) and tools come from The DFIR Report alone. The victim isn't named, so no second account of this specific intrusion exists. CISA AA24-242A corroborates the RansomHub playbook (password spraying as initial access, Mimikatz, Rclone, RDP for lateral movement, shadow-copy deletion), not this case.
- **Dates:** the report gives "late November 2024" and day numbers only, so the timeline uses days. Which day the Rclone clean-up fell on (about 20 hours after the exfiltration) isn't stated.
- **Spray size:** the report gives the six successful accounts but not how many accounts were tried or how many 4625 events were logged. The lab's 27 accounts are synthetic.
- **Tool differences:** CISA lists AnyDesk, Cobalt Strike, PsExec, WinSCP and Sliver for RansomHub affiliates; the DFIR case saw Atera, Splashtop, Advanced IP Scanner, NetScan and CredentialsFileView instead. The note treats this as affiliate variation.
- **Detection rules:** several of the report's Sigma rules are private, so the note cites only the public SigmaHQ titles. The facts were read through summarised page fetches, with key strings confirmed on two passes.
- **Detection testing:** `rdp_spray_hunt.py` and the DCSync rule (converted to SQLite) were tested on synthetic events only. `rdp_exposure_check.ps1` ran on Windows PowerShell 5.1 on a host with RDP off; the RDP-on and firewall branches were exercised by forcing those values in a test copy, and the audit-policy line was only seen in its non-elevated `[CHECK]` form.

## [EchoLeak in M365 Copilot (CVE-2025-32711)](ai/echoleak.md)

- **Report and fix dates:** the January 2025 report and the April to May 2025 fix come only from an academic case study. MSRC says only that the issue was "already fully mitigated" when it published on 2025-06-11.
- **Exploitation:** "no customers affected" is the researchers' account of what Microsoft told them. MSRC lists "Exploited: No", and the CVE was not in CISA KEV as of 2026-12-04.
- **Mechanism:** the classifier and redaction bypasses and the Teams and SharePoint fetch endpoints come from Aim Labs' write-up alone (read from an archive copy). Microsoft hasn't described the chain. The "first zero-click" and "no admin setting could have prevented it" wording comes from Cato's later repost, not Aim's original.
- **Later chains:** the ReLeak details (CVE-2026-78501) come from press reports, as Cato's post couldn't be read. Two further CVE numbers seen on an aggregator site are not in NVD or MSRC and are left out.
- **Mappings and controls:** the ATT&CK and OWASP mappings are the cookbook's; the ATLAS IDs are MITRE's. The Purview DLP external-email condition was in preview in November 2026, so its name and availability may change.
- **All tests synthetic:** there was no Microsoft 365 tenant. The audit hunt ran on a hand-made export laid out from Microsoft Learn's field list, so real exports may differ. The output guard ran on a hand-written answer, and the reference-style gap was shown with python-markdown rather than a browser.

## [SharePoint "ToolShell" (CVE-2025-53770)](windows/toolshell.md)

- **Which CVEs were exploited:** this is contested. MSRC and KEV framed CVE-2025-53770 as a zero-day, while Eye Security's 07-29 correction says n-day use of CVE-2025-49704 and CVE-2025-49706. The note gives both. The Pwn2Own-to-CVE mapping is unclear (ZDI maps the bugs to 53771 and 53770, Unit 42 to 49704 and 49706), so the note avoids a precise mapping. For CVE-2025-53771, CISA's alert says exploitation is "not known", its MAR says "likely", and MSRC says not exploited. The note doesn't state either way.
- **Other source gaps:** ViewState forging comes from Eye and Unit 42, while Microsoft's post describes only the key theft. The 2026 SharePoint KEV additions (eight CVEs) are verified in the KEV feed (2026.12.03), but no official source ties any of them to ToolShell's actors. The Subscription Edition remediation for CVE-2025-49704 isn't clearly listed in the CVRF, so the note gives only the 53770 and 53771 fixed builds.
- **Victims:** DOE's "minimally impacted" is a spokesperson statement to BleepingComputer. Reports naming NNSA, DHS, Education and NIH rely on anonymous sources and are left out. Canada's House of Commons breach isn't confirmed as ToolShell.
- **Attribution:** Storm-2603 is "moderate confidence" China-based. MITRE's C0058 also lists TG-3390 and ZIRCONIUM, and the note doesn't equate them with Microsoft's names. Unit 42's "4L4MD4R" ransomware and October 2026 reports of Warlock still hitting SharePoint (secondary only) are not used.
- **Paths and build numbers:** whether SharePoint 2016 and later serve `/_layouts/15/` from the `16\TEMPLATE\LAYOUTS` folder in every configuration isn't fully verified, so the scripts accept both 15 and 16. Product detection by build number in `toolshell_check.ps1` (third field 14000 or above is Subscription Edition, 10000 or above is 2019) is an inference from the fixed builds, not from Microsoft documentation. `info.js` (named in MITRE C0058) was left out of the hunt's file list because the name is generic, while `debug_dev.js` is kept.
- **All tests synthetic:** the IIS log is hand-written and the Sigma rule passed `sigma check` only. `toolshell_check.ps1` was tested on Windows PowerShell 5.1 with `-BuildVersion` overrides and a fake folder, not on a SharePoint farm.

## [Citrix Bleed 2 (CVE-2025-5777)](web-edge/citrix-bleed-2.md)

- **CVSS and CWE differ by source:** Citrix (CNA) scores it CVSS 4.0 9.3 with CWE-125 (out-of-bounds read); NVD scores CVSS 3.1 7.5 with CWE-908 (use of uninitialized resource). The note gives both and attributes each.
- **Exploitation-before-disclosure:** reports that the bug was exploited as early as mid-June 2025 come from researchers (ReliaQuest, GreyNoise) and were initially disputed by Citrix. The note presents the dispute rather than settling it.
- **Scope:** no reliable count of compromised organisations exists. The note gives none.
- **All tests synthetic:** `cb2_nslog_hunt.py` was tested only on a hand-written `ns.log`; a real NetScaler log layout may differ.

## [Cisco ASA/FTD zero-days — ArcaneDoor (CVE-2025-20333, CVE-2025-20362)](web-edge/cisco-asa-arcanedoor.md)

- **CVSS differs by source for CVE-2025-20362:** Cisco (CNA) scores it 6.5; NVD scores it 8.6. The note gives both. CVE-2025-20333 is 9.9 at both.
- **Implant details:** RayInitiator (GRUB bootkit) and LINE VIPER behaviours, and the specific syslog IDs suppressed (302013/302014/609002/710005), come from the UK NCSC and CISA malware analysis; Cisco's advisory confirms the campaign and the CVEs but not every implant detail.
- **2026 FIRESTARTER follow-on:** the claim that a later implant persists in the `lina` process and survives patch-and-reboot is single-sourced to one vendor write-up; treat as developing. The note flags it as a follow-on, not settled fact.
- **Attribution:** "ArcaneDoor" / UAT4356 (Storm-1849) state-nexus attribution is Cisco Talos's; no government attribution is quoted.
- **All tests synthetic:** `asa_text_scan.py` was tested on hand-made binary blobs carrying CISA's published 16-byte signature, not on a real `system:/text` dump.

## [Shai-Hulud npm worm](supply-chain/shai-hulud-npm-worm.md)

- **Package and repo counts:** figures vary by vendor and date (wave 1 ">500 packages"; wave 2 "25,000+ repos / ~350 accounts"). The note gives ranges and attributes them; exact per-wave counts are not pinned.
- **Wave-1 initial access:** how the first maintainer token was stolen is not established by any primary source; the note does not state a vector.
- **CVE assignment:** one tracker assigned CVE-2026-45321 to the campaign; this is single-sourced and not in NVD as a product bug. The note says "n/a" and mentions the single tracker only.
- **Build-provenance / trusted-publishing abuse:** this belongs specifically to the 2026 TanStack ("Mini"/copycat) wave, not the 2025 waves; the note scopes it to 2026. The cited Aikido post describes trusted-publishing, provenance and GitHub Actions OIDC abuse but does not use the term "SLSA"; the note avoids the specific "SLSA Build Level 3" label that only an unverified slsa.dev post used.
- **bun_environment.js size (≥ 9,437,184 bytes):** a reported wave-2 indicator; it is a heuristic, not a fixed signature, and later builds may differ.
- **All tests synthetic:** `shai_hulud_scan.py` was tested on a hand-built benign + trojanized `node_modules` tree, never on a live malicious package.

## [Salesloft Drift → Salesforce (UNC6395)](identity-cloud/salesloft-drift.md)

- **Victim count:** no primary source gives an exact number. Victims and researchers say "hundreds of organizations"; Salesforce described a "small number of customers' org data". The note reports both framings and no figure. Press/actor claims (record counts, "760 companies", "1.5 billion records") are excluded.
- **UNC6395 ↔ ShinyHunters:** not confirmed. GTIG (via Krebs) said there was "no compelling evidence" to attribute the activity to ShinyHunters or other known groups; the FBI links ShinyHunters only to the separate UNC6040 cluster. The note presents this as unresolved.
- **Google Workspace email access (2025-08-09):** single-sourced to Google/GTIG (the victim-investigator). Presented as such.
- **Root cause:** the GitHub→AWS→OAuth-token-theft chain and the overall 2025-03-22→09-05 intrusion window come from Salesloft relaying Mandiant; no standalone Mandiant/GTIG root-cause report was found (two Salesloft documents, one org). The initial GitHub-compromise method is undisclosed.
- **Date nits:** GTIG publication is dated 08-26 vs 08-27 across fields; Salesloft's notice is dated 08-21 while other sources date the token revocation 08-20; the Mandiant engagement date is 08-26 vs 08-28. The note uses the revocation date (08-20) and hedges the rest.
- **MFA/SSO-bypass explanation:** conceptual OAuth 2.0 reasoning, not stated by any primary source; the note frames it as standard OAuth behaviour.
- **Bulk API 2.0 specifics:** the "Bulk API 2.0 job created and deleted within minutes" detail is from Cloudflare's own tenant (single victim); GTIG confirms only that query jobs were deleted while logs survived. ATT&CK mapping is the cookbook's.
- **All tests synthetic:** the DuckDB hunt ran on a hand-built `event_log` table modelled on Salesforce Event Monitoring field names; real exports differ. IOC IP/UA lists are the published sets and must be refreshed from the live feed before blocking.

## [Bing SEO poisoning → Bumblebee → Akira (DFIR Report)](ransomware-worms/bing-seo-bumblebee-akira.md)

- **One publisher for the intrusion:** the timeline, accounts, tools and volumes come from The DFIR Report's flash alert (2025-08-05) and full report (2026-06-29), which share authors and data. The victim isn't named, so no independent account of this intrusion exists. Cyjax (2025-05-19) corroborates the Bumblebee-via-Bing-SEO-poisoning campaign but not OpManager or Akira; CISA AA24-109A (revised 2025-11-13) corroborates the Akira affiliates' playbook (RustDesk, FileZilla, comsvcs MiniDump, Veeam credential theft), not this case.
- **Dates:** the report says July 2025 and gives day numbers and hours since initial access, not calendar dates. It places the RustDesk install on the first day in one passage and on the second day in another; the note says "day 1" for the first install, as the case summary does.
- **Exfiltration volume:** the summary says "over 75 GB", the body "roughly 77 GB", and the two Zeek sessions list 39.28 GB and 41.77 GB, although the second session's byte count (41,177,980,833) is 41.18 GB. The note says "about 75–80 GB". The roughly 2.5 GB sent over the SSH tunnel from a DC is a separate transfer.
- **Second intrusion:** the Swisscom B2B CSIRT case (fake Advanced IP Scanner site) is mentioned only as context; its details weren't checked against a Swisscom publication.
- **Detection rules:** several of the report's rules are private, so the note cites only public SigmaHQ titles and the Emerging Threats signature names. No hashes, IPs or live domains are copied; the lookalike domain is defanged.
- **Detection testing:** both Sigma rules passed `sigma check` and, converted to SQLite, matched only the malicious rows of a four-row synthetic table. `new_admin_fast_use.sql` was tested in DuckDB on synthetic events only. `msi_from_user_folders.ps1` ran on Windows PowerShell 5.1 against a real Application log (benign installers from Downloads and Temp); the expected output in the note is illustrative, with names changed.

## [FortiJump: FortiManager (CVE-2024-47575)](web-edge/fortijump-fortimanager.md)

- **Sources:** the card and timeline rest on Fortinet's advisory FG-IR-24-423, the NVD record and the CISA KEV entry (all 2024-10-23), with Mandiant's 2024-10-24 report for the exploitation detail. Mandiant is the only primary source for the intrusion itself (first exploitation 2024-06-27, 50+ potentially compromised devices, UNC5820, the `/tmp/.tm` archive and its size); Fortinet's IOCs and log strings corroborate it.
- **Date nit:** Mandiant's prose dates the second wave to 2024-09-23 while its table puts the inbound FGFM connection at 2024-09-22 10:01:47 UTC and the upload at 2024-09-23 11:31. The note follows the table.
- **Daemon name:** the advisory's title says `fgfmsd` and its body `fgfmd`. The note uses `fgfmd`, the body's name, and quotes the title unchanged in Sources.
- **Certificate claim:** that a certificate taken from any Fortinet device (or a FortiGate VM) is enough to register comes from third-party researchers (Kevin Beaumont, runZero), not from Fortinet. The note marks it as their account.
- **Private notice:** Fortinet's 2024-10-13 advance email is reported by BleepingComputer, which saw the emails; some customers told Tenable and others they never got it. Not confirmed by Fortinet. Beaumont's exposure counts from Shodan are not used.
- **Exploit details:** the exact FGFM request is not public, and the note doesn't describe one. Attribution is open: Mandiant had "insufficient data" on the actor's motivation or location. "FortiJump Higher" (watchTowr, 2024-11-15) is left out because no CVE for it could be confirmed.
- **Detection testing:** the Sigma rule passed `sigma check` and, converted to SQLite, matched only the three attack lines of a five-line synthetic event log. `fgfm_probe_then_upload.sql` was tested in DuckDB on seven synthetic Zeek rows, and `fmg_fgfm_check.py` on hand-written exposed, hardened and empty config files. No FortiManager was available, so the field names and CLI output are taken from Fortinet's advisory, not from a live device.

## How to help

If you can confirm or correct any item above from a primary source, please open an issue or a pull request on the repository and cite the source. Vendor advisories, NVD or CISA entries, court or regulator filings, and the researcher's own write-up are the most useful.
