# Kaseya VSA: REvil ransomware pushed through an MSP's own management tool (2021)

| | |
|---|---|
| **Date** | Kaseya told of the flaws 2021-04-06; attack on Friday 2021-07-02 at about 16:30 UTC; on-premises fix 9.5.7a released 2021-07-11; universal decryptor key obtained 2021-07-21 |
| **CVE / CVSS** | CVE-2021-30116 (credential leak and business-logic flaw, CWE-522), NVD CVSS 3.1 9.8. DIVD confirms it was one of the two vulnerabilities used; the second has not been named publicly |
| **CISA KEV** | CVE-2021-30116 added 2021-11-03 |
| **Affected** | Kaseya VSA on-premises servers before 9.5.7a, run by managed service providers (MSPs). Kaseya shut its SaaS VSA as a precaution and says every compromised customer was on-premises |
| **Bug class** | web-application authentication bypass leading to file upload and command execution on the VSA server; the damage came from the server's legitimate power over every managed endpoint |
| **Impact** | Kaseya counted fewer than 60 directly compromised customers (MSPs) and fewer than 1,500 downstream businesses; Huntress, counting differently, tracked about 30 MSPs and more than 1,000 businesses. Endpoints were encrypted with REvil (Sodinokibi) ransomware |

## Timeline
- **2021-04-01 / 04-06**: Wietse Boonstra of the Dutch Institute for Vulnerability Disclosure
  (DIVD) starts researching VSA and reports seven vulnerabilities to Kaseya.
- **2021-04-10 to 05-08**: Kaseya patches four of them (RCE, SQL injection, file inclusion, XXE)
  in VSA 9.5.5 and 9.5.6. The rest, including CVE-2021-30116, wait for 9.5.7.
- **2021-07-02, about 16:30 UTC**: on the Friday before a US holiday weekend, attackers hit
  internet-facing on-premises VSA servers and push a fake "Kaseya VSA Agent Hot-fix" procedure to
  their agents. Kaseya tells customers to shut VSA down and takes its SaaS offline.
- **2021-07-03 / 07-04**: Kaseya releases a Compromise Detection Tool; CISA and FBI publish
  guidance for MSPs and their customers. DIVD writes that it "was beaten by REvil in the final
  sprint" and that reachable VSA servers fell from over 2,200 to under 140.
- **2021-07-11 / 07-12**: patch 9.5.7a ships for on-premises servers; SaaS is restored.
- **2021-07-21 / 07-22**: Kaseya obtains a universal decryptor key from a third party; Emsisoft
  confirms it works.
- **2021-11-08**: the US Department of Justice announces charges against a Ukrainian national for
  the attack; he is sentenced in May 2024.

## How it works
VSA is a remote monitoring and management (RMM) platform. An MSP runs one VSA server and installs
its agent on every machine it manages, across all its customers. From the server, technicians push
"agent procedures" (scripts) that the agent runs with full local privileges. That design is the
whole point of an RMM, and it makes the server a one-to-many control channel.

1. **Break into the server.** Kaseya says the attackers used "zero-day vulnerabilities in the VSA
   product to bypass authentication and run arbitrary command execution". Huntress saw an
   authentication bypass chained with a file upload through the `KUpload.dll` handler. Kaseya's
   IOC page lists the IIS log sequence; the 9.5.7a patch removed `/dl.asp`, `/done.asp` and
   `/userFilterTableRpt.asp` and changed `KUpload.dll`. Kaseya has not published the full chain.
2. **Use the server as designed.** With control of VSA, the attackers queued a procedure named
   "Kaseya VSA Agent Hot-fix". Every agent fetched it and ran it, as it would any real job.
3. **Weaken the endpoint.** The procedure ran PowerShell `Set-MpPreference` to switch off Microsoft
   Defender features, copied `certutil.exe` to `C:\Windows\cert.exe`, and used it to decode
   `c:\kworking\agent.crt` into `agent.exe`.
4. **Side-load the encryptor.** `agent.exe` (signed with a code-signing certificate issued to an
   unrelated company) dropped an old, genuine `MsMpEng.exe` and a malicious `mpsvc.dll` into
   `C:\Windows`. Starting `MsMpEng.exe` loaded the DLL from its own folder, so the encryptor ran
   inside a Microsoft-signed process.

The MSP's customers could not see any of this at their perimeter: the job came from their trusted
provider through software they had approved.

```mermaid
flowchart LR
  A[Internet] -->|auth bypass +<br/>KUpload.dll upload| V[On-prem VSA server]
  V -->|fake 'Agent Hot-fix'<br/>procedure| G[VSA agents on<br/>every customer PC]
  G -->|Set-MpPreference,<br/>certutil decode| E[agent.exe]
  E -->|old MsMpEng.exe +<br/>evil mpsvc.dll| R[REvil encrypts]
  V -.->|same push to all<br/>MSP customers| G
```

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Initial access | Exploit the internet-facing VSA web application | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |
| Pivot to customers | The MSP's trusted access reaches every client | [T1199 Trusted Relationship](https://attack.mitre.org/techniques/T1199/) |
| Delivery | Malicious agent procedure pushed through the RMM | [T1072 Software Deployment Tools](https://attack.mitre.org/techniques/T1072/) |
| Disable protection | `Set-MpPreference` turns off Defender features | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) (formerly T1562.001) |
| Unpack payload | Renamed certutil decodes `agent.crt` | [T1140 Deobfuscate/Decode Files or Information](https://attack.mitre.org/techniques/T1140/) |
| Side-load | Old `MsMpEng.exe` loads malicious `mpsvc.dll` | [T1574.001 DLL](https://attack.mitre.org/techniques/T1574/001/) (formerly T1574.002) |
| Encrypt | REvil encrypts files | [T1486 Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/) |

All of these IDs are this cookbook's mapping: the CISA/FBI guidance and Kaseya's pages describe the
behaviour but publish no ATT&CK IDs.

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). The value for an assessor is in the trust model,
not the exploit:

- **Ask who can push code to your machines.** An RMM, EDR console, software-deployment server or
  MDM is a domain controller by another name. Put each one in scope and test who can reach its
  admin interface and how they log in ([methodology and scoping](../../30-red-team/methodology-scoping-roe.md)).
- **Check exposure, not just patch level.** DIVD's counts show thousands of management servers
  on the internet. An assessor reports any RMM console reachable without a VPN or IP allowlist,
  whether or not a CVE is known today ([scanning and enumeration](../../30-red-team/scanning-enumeration.md)).
- **Test that tamper protection holds.** In a lab, confirm that a script run by the management
  agent cannot turn off endpoint protection, and report the configuration if it can
  ([OPSEC and detection awareness](../../30-red-team/opsec-detection-awareness.md)).

## Use case: defender side
- **Signals:**
  - on the VSA server: IIS requests from `curl/7.69.1` in the order `POST /dl.asp`,
    `GET /done.asp`, `POST /cgi-bin/KUpload.dll`, `POST /userFilterTableRpt.asp` (Kaseya IOC page);
  - a new agent procedure, or one job sent to many agents at once outside a change window;
  - `AgentMon.exe` starting a shell that runs `Set-MpPreference` or decodes a file;
  - a renamed `certutil` (`C:\Windows\cert.exe`) running `-decode`;
  - `MsMpEng.exe` running from anywhere outside the Defender platform folders;
  - Defender event 5001 (real-time protection disabled) or 5007 (configuration changed);
  - the registry key `HKLM\SOFTWARE\WOW6432Node\BlackLivesMatter` (Huntress).
- **Ready-made content:** Kaseya's Compromise Detection Tool and IOC list; SigmaHQ's "File Decoded
  From Base64/Hex Via Certutil.EXE" and its Windows Defender tamper rules; Splunk's REvil
  analytics.
- **Mitigation:**
  - patch on-premises VSA to 9.5.7a or later, and don't reconnect it until patched and its job
    queue is cleared (CISA, Huntress);
  - keep the RMM admin interface off the internet: behind a VPN or an IP allowlist, with MFA on
    every account (CISA/FBI guidance);
  - treat the RMM as tier 0: separate admin accounts, alerts on new procedures and mass jobs;
  - Defender tamper protection and application control, so a script can't switch protection off
    or start a binary from an odd path;
  - customers of an MSP: ask how its RMM is exposed and protected, and keep offline backups.
- **On Windows:** check that tamper protection is on with `Get-MpComputerStatus | Select-Object
  IsTamperProtected, RealTimeProtectionEnabled`, and collect Sysmon process creation (event 1)
  from every managed endpoint ([Sysmon](../../20-windows/sysmon.md)).

### Detection in practice
This Sigma rule covers the two endpoint steps that any RMM-delivered ransomware is likely to
repeat: the agent turning off protection, and Defender's engine running from the wrong folder.
It passes `sigma check`.

```yaml
title: RMM Agent Disables Defender or Runs a Relocated Defender Binary
id: 94645e8a-a0d1-4dc2-87a4-e92251bd5c3d
status: experimental
description: |
  Two steps from the July 2021 Kaseya VSA / REvil attack. The VSA agent (AgentMon.exe) started a
  shell that turned Defender off with Set-MpPreference and decoded a payload with a copy of certutil;
  the payload then dropped an old, signed MsMpEng.exe into C:\Windows to side-load a malicious mpsvc.dll.
  Defender's engine never legitimately runs from outside its own folders.
references:
  - https://helpdesk.kaseya.com/hc/en-gb/articles/4403584098961-Incident-Overview-Technical-Details
  - https://www.huntress.com/blog/rapid-response-kaseya-vsa-mass-msp-ransomware-incident
author: Cyber Cookbook
date: 2026-12-03
tags:
  - attack.execution
  - attack.t1072
  - attack.defense-impairment
  - attack.t1685
  - attack.persistence
  - attack.t1574.001
logsource:
  category: process_creation
  product: windows
detection:
  selection_agent_parent:
    ParentImage|endswith: '\AgentMon.exe'
  selection_agent_tamper:
    CommandLine|contains:
      - 'Set-MpPreference'
      - '-decode'
  selection_msmpeng:
    Image|endswith: '\MsMpEng.exe'
  filter_msmpeng_legit:
    Image|startswith:
      - 'C:\ProgramData\Microsoft\Windows Defender\'
      - 'C:\Program Files\Windows Defender\'
      - 'C:\Program Files\Microsoft Security Client\'
  condition: (selection_agent_parent and selection_agent_tamper) or (selection_msmpeng and not filter_msmpeng_legit)
falsepositives:
  - An MSP script that legitimately changes Defender settings through the RMM agent; such changes should be rare and change-controlled
level: high
```

For other RMM tools, swap `AgentMon.exe` for that product's agent process. See
[detection engineering](../../40-blue-team/detection-engineering-sigma.md) for tuning and testing.

## Lab it
No VSA software or attack recording is used: you test the rule's logic offline against synthetic
process events, by converting it to SQL.

1. **Save the rule** above as `rmm_agent_defender_sideload.yml` and run
   `uvx --from sigma-cli sigma check rmm_agent_defender_sideload.yml`.
2. **Write five synthetic events** to `events.csv` with the header
   `UtcTime,ParentImage,Image,CommandLine`: the agent's `cmd.exe` running `Set-MpPreference` and
   `cert.exe -decode` (16:30:02); `MsMpEng.exe` started from `C:\Windows` by `c:\kworking\agent.exe`
   (16:31:40); and three benign rows (Defender from its platform folder, the agent running
   `ipconfig /all`, and a user running `certutil -decode` from Explorer).
3. **Convert the rule to SQL:**
   `uvx --from sigma-cli --with pysigma-backend-sqlite sigma convert -t sqlite --without-pipeline rmm_agent_defender_sideload.yml > rule.sql`
4. **Run it** against the events with a few lines of Python:

    ```python
    import csv, sqlite3
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE logs (UtcTime, ParentImage, Image, CommandLine)")
    rows = [tuple(r.values()) for r in csv.DictReader(open("events.csv"))]
    db.executemany("INSERT INTO logs VALUES (?,?,?,?)", rows)
    sql = open("rule.sql").read().strip().replace("SELECT *", "SELECT UtcTime, Image")
    for row in db.execute(sql):
        print(*row, sep="  ")
    ```

5. **Expected output:** the two attack rows and none of the benign ones. Then remove the
   `filter_msmpeng_legit` block, re-convert, and see the genuine Defender row become a false
   positive.

    ```text
    2026-01-09 16:30:02  C:\Windows\System32\cmd.exe
    2026-01-09 16:31:40  C:\Windows\MsMpEng.exe
    ```

## Lessons
- Any tool that can push code to every endpoint is tier 0; protect, expose and monitor it like a
  domain controller ([AD hardening](../../20-windows/ad-hardening.md)).
- A supply-chain compromise arrives signed and trusted, so detect on behaviour: parent process,
  path and tampering ([Sysmon](../../20-windows/sysmon.md)).
- Defender running from the wrong folder is a high-fidelity signal for DLL side-loading
  ([persistence](../../20-windows/persistence.md)).
- Shutting the server down fast limits the blast radius; an incident plan for a compromised
  management tool needs that step written in ([incident response](../../40-blue-team/incident-response-lifecycle.md)).
- Coordinated disclosure can lose the race; reduce exposure while a fix is pending
  ([threat intelligence](../../40-blue-team/threat-intelligence.md)).

## Sources
- [Kaseya: Incident overview and technical details](https://helpdesk.kaseya.com/hc/en-gb/articles/4403584098961-Incident-Overview-Technical-Details): counts, IIS sequence, IOCs, detection tool
- [Kaseya: Important notice July 2nd, 2021](https://helpdesk.kaseya.com/hc/en-gb/articles/4403440684689-Important-Notice-July-2nd-2021): patch and restore dates, decryptor
- [DIVD case DIVD-2021-00011](https://csirt.divd.nl/cases/DIVD-2021-00011/): the seven CVEs, disclosure dates
- [DIVD: Kaseya case update 2](https://csirt.divd.nl/2021/07/04/Kaseya-Case-Update-2/) (2021-07-04): CVE-2021-30116 used, exposure counts
- [Huntress: Kaseya VSA mass MSP ransomware incident](https://www.huntress.com/blog/rapid-response-kaseya-vsa-mass-msp-ransomware-incident): attack chain, registry key, patch changes
- [CISA/FBI guidance for MSPs and customers affected by the Kaseya VSA attack](https://www.cisa.gov/news-events/alerts/2021/07/04/cisa-fbi-guidance-msps-and-their-customers-affected-kaseya-vsa-supply-chain-ransomware-attack) (2021-07-04)
- [NVD: CVE-2021-30116](https://nvd.nist.gov/vuln/detail/CVE-2021-30116): CVSS, CWE
- [DOJ: Ukrainian arrested and charged with ransomware attack on Kaseya](https://web.archive.org/web/2021/https://www.justice.gov/opa/pr/ukrainian-arrested-and-charged-ransomware-attack-kaseya) (2021-11-08, archived)
