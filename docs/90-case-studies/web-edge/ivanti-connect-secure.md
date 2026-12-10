# Ivanti Connect Secure: two zero-days in the VPN gateway (2023–24)

| | |
|---|---|
| **Date** | earliest known activity 2023-12-03; disclosed with an interim mitigation 2024-01-10; first patches 2024-01-31 |
| **CVE / CVSS** | CVE-2023-46805 (authentication bypass, NVD 8.2) chained with CVE-2024-21887 (command injection, NVD 9.1); follow-ups CVE-2024-21888, CVE-2024-21893 (SSRF, 8.2) and CVE-2024-22024 (XXE, 8.3) |
| **CISA KEV** | CVE-2023-46805 and CVE-2024-21887 added 2024-01-10; CVE-2024-21893 added 2024-01-31; CISA Emergency Directive 24-01 on 2024-01-19 |
| **Affected** | all supported Ivanti Connect Secure and Ivanti Policy Secure 9.x and 22.x gateways (the later SAML bugs also hit ZTA gateways) |
| **Bug class** | authentication bypass plus OS command injection in the appliance's web components: unauthenticated remote code execution on an internet-facing edge device |
| **Impact** | Volexity counted more than 1,700 appliances carrying a web shell by 2024-01-14, out of about 30,000 scanned, across government, defence, telecoms and finance; CISA's own Chemical Security Assessment Tool (CSAT) appliance was breached |

## Timeline
- **2023-12-03**: earliest suspicious activity on a victim's appliance, found later by Volexity.
  In the second week of December, Volexity's network monitoring sees lateral movement inside a
  customer and traces it to the VPN appliance, whose logs had been wiped and logging switched off.
- **2024-01-10**: Ivanti publishes an advisory with a mitigation XML file but no patch; Volexity
  publishes its findings, naming the actor UTA0178. CISA adds both CVEs to KEV the same day.
- **2024-01-11**: Mandiant publishes on UNC5221 (likely the same or an overlapping cluster; neither
  firm equates them) and its implants. Mass scanning and exploitation by other actors begins.
- **2024-01-19**: CISA Emergency Directive 24-01 orders federal agencies to apply the mitigation and
  run Ivanti's external Integrity Checker Tool (ICT).
- **2024-01-23 to 01-26**: an intruder uses a web shell on the Ivanti appliance in front of CISA's
  CSAT environment. CISA published the notice in mid-2024; it doesn't name the CVEs.
- **2024-01-30/31**: CISA warns that actors have bypassed the mitigation and tampered with the ICT.
  Ivanti ships the first patches and discloses CVE-2024-21888 and CVE-2024-21893; CISA orders
  agencies to disconnect every such appliance by 2024-02-02.
- **2024-02-08/09**: Ivanti discloses CVE-2024-22024 and reissues fixes for all four bugs.
- **2024-02-29**: CISA and partners publish AA24-060B: in CISA's tests the ICT missed compromise,
  and root-level persistence could survive a factory reset.

## How it works
An SSL VPN gateway is an internet-facing Linux appliance that terminates remote access and also
serves its own web admin interface and API. Customers can't install EDR on it and can't see inside.

1. **Authentication bypass (CVE-2023-46805).** A crafted request reaches restricted API endpoints
   without logging in, because the access-control check can be sidestepped through path handling.
   Volexity noted the exploit requests didn't appear in the appliance logs even with
   unauthenticated-request logging on.
2. **Command injection (CVE-2024-21887).** Several web components pass request data to a shell. On
   its own the flaw needs an administrator; chained after the bypass, it needs nothing.
3. **Root on the edge.** The result is unauthenticated command execution as root on the device every
   remote user logs in through.

The actors then made the appliance theirs. The root filesystem is read-only, so they remounted it
read/write, **trojanised legitimate files** (a CGI script, a Python API handler, the login page's
JavaScript, a Perl logging module) and remounted it read-only again. Mandiant's ZIPLINE implant also
edited the ICT's exclusion list and file-hash manifest, so the checker reported tampered files as
clean. The login-page JavaScript (WARPWIRE) sent every user's plaintext VPN password to the actors.

```mermaid
flowchart LR
  I[Internet] -->|CVE-2023-46805<br/>auth bypass| W[ICS web API]
  W -->|CVE-2024-21887<br/>command injection| R[root on appliance]
  R --> P[Trojanised files:<br/>web shells, WARPWIRE]
  R --> T[ICT tampered<br/>logs wiped]
  P -->|harvested VPN passwords| AD[Internal network:<br/>RDP/SMB, LSASS, ntds.dit]
```

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Exploit the gateway | Chain the bypass and injection for unauthenticated root | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |
| Persist | Web shells hidden in legitimate files (GIFTEDVISITOR/WIREFIRE in `visits.py`, LIGHTWIRE in `compcheckresult.cgi`, GLASSTOKEN on internal servers) | [T1505.003 Web Shell](https://attack.mitre.org/techniques/T1505/003/) |
| Steal credentials | WARPWIRE JavaScript in the login page captures VPN passwords | [T1056.003 Web Portal Capture](https://attack.mitre.org/techniques/T1056/003/) |
| Cover tracks | Wipe logs, disable logging, tamper with the ICT, time-stomp files | [T1070.006 Timestomp](https://attack.mitre.org/techniques/T1070/006/) |
| Move inside | RDP, SMB and SSH with stolen credentials; tunnels through compromised appliances | [T1021.001 Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001/) |
| Take the domain | LSASS dumps, `ntds.dit` from a mounted domain-controller backup | [T1003.003 NTDS](https://attack.mitre.org/techniques/T1003/003/) |

T1190 and T1505.003 are from AA24-060B; the others are this cookbook's mapping of behaviour that
Volexity and Mandiant described.

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). There's no lab image for this commercial appliance,
and this note doesn't show the exploit requests. What an assessor takes from it:

- **Edge devices are the front door now.** VPNs, firewalls and file-transfer appliances are exposed
  to the internet, run as root, and have no EDR. Inventory them, their versions and their admin
  interfaces early in an engagement ([methodology and scoping](../../30-red-team/methodology-scoping-roe.md)).
- **An appliance's management interface should never face the internet.** If an external scan can
  reach it, that's a finding on its own ([web OWASP Top 10](../../30-red-team/web-owasp-top10.md)).
- **Report what the appliance can reach.** A VPN gateway that can open RDP to every server and holds
  an LDAP bind account with broad rights turns one bug into domain compromise
  ([reporting](../../30-red-team/reporting.md)).

## Use case: defender side
- **Signals:**
  - Ivanti ICT events `SYS32039` (new files) and `SYS32040` (mismatched files). CISA found web shells
    on appliances that the ICT reported as clean, so a clean result proves nothing;
  - POSTs to `/api/v1/cav/client/visits` and `compcheckresult.cgi` requests carrying a `compid`
    parameter (the WIREFIRE and LIGHTWIRE web shells);
  - outbound connections from the appliance that aren't SSO, MFA or update traffic;
  - RDP, SMB or SSH from the appliance's internal IP to servers; gaps in the appliance's syslog.
- **Ready-made content:** Mandiant's YARA rules (`M_Hunting_Dropper_WIREFIRE_1`,
  `M_Hunting_Webshell_LIGHTWIRE_2`, `M_Hunting_CredTheft_WARPWIRE_1`), Volexity's IOC files and
  AA24-060B Appendix D. SigmaHQ has rules only for the older 2019 and 2021 Pulse Secure bugs.
- **Mitigation:**
  - patch; the January mitigation XML was bypassed and did nothing for appliances already compromised;
  - if compromise is suspected: image memory and disk *before* running the external ICT (it reboots
    the device), then factory reset, rebuild and upgrade, and rotate everything the appliance held:
    admin passwords, API keys, certificates, VPN users' passwords and the AD bind account;
  - forward the appliance's syslog off-box; limit its outbound internet and internal reach.
- **On Windows:** the appliance isn't Windows, but the follow-on is. Watch 4624 logon types 3 and 10
  from the appliance's IP, LSASS access (Sysmon event 10) and `ntdsutil` or VSS use on domain
  controllers ([Sysmon](../../20-windows/sysmon.md), [AD attacks](../../20-windows/ad-attacks.md)).

### Detection in practice
The appliance's web access log (forwarded to your SIEM) is one of the few places the web shells
show up. This Sigma rule flags requests to the two endpoints the web shells were hidden in; both
paths exist on clean appliances, so it raises leads to compare against a baseline:

```yaml
title: Ivanti Connect Secure Web Shell Endpoints Requested
id: afd57b0f-7dd4-406b-8a91-f505f44ce682
status: experimental
description: |
  Requests to the Ivanti Connect Secure endpoints that GIFTEDVISITOR/WIREFIRE and LIGHTWIRE web shells
  were planted in during the 2024 CVE-2023-46805/CVE-2024-21887 campaign. Both paths exist on clean
  appliances, so a POST to visits or a compcheckresult.cgi call carrying compid is a lead, not proof.
references:
  - https://www.volexity.com/blog/2024/01/10/active-exploitation-of-two-zero-day-vulnerabilities-in-ivanti-connect-secure-vpn/
  - https://cloud.google.com/blog/topics/threat-intelligence/suspected-apt-targets-ivanti-zero-day
author: Cyber Cookbook
date: 2026-12-03
tags:
  - attack.persistence
  - attack.t1505.003
  - attack.initial-access
  - attack.t1190
logsource:
  category: webserver
detection:
  selection_visits:
    cs-method: POST
    cs-uri-stem|contains: '/api/v1/cav/client/visits'
  selection_compcheck:
    cs-uri-stem|endswith: '/compcheckresult.cgi'
    cs-uri-query|contains: 'compid='
  condition: 1 of selection_*
falsepositives:
  - Host-checker clients posting legitimate visit data; baseline normal volume and source IPs first
level: high
```

Mandiant gives LIGHTWIRE's `comp=comp` and `compid` parameters but not whether they arrive in the
query string or a POST body; if your logs don't record bodies, the second selection will miss POSTs.
The stronger signal is on the network: an appliance that suddenly talks to new external IPs
([detection engineering](../../40-blue-team/detection-engineering-sigma.md)).

## Lab it
There's no lab image of the appliance, so practise the triage on a synthetic log.

1. **Write the log.** Create `access.log` in combined log format with normal traffic (a welcome
   page GET, a login POST, an internal host-checker GET to `/api/v1/cav/client/visits`) and two
   attacker lines from `198.51.100.23`: a POST to `/api/v1/cav/client/visits`, and a GET to
   `.../compcheckresult.cgi?comp=comp&compid=SGVsbG8K`. Add a benign `compcheckresult.cgi?status=ok`.
2. **Validate the rule.** Save the Sigma rule above and run `uvx --from sigma-cli sigma check ivanti_webshell_requests.yml`.
3. **Triage by hand.** The same logic as a grep:
   `grep -E '"POST [^ ]*/api/v1/cav/client/visits|"[A-Z]+ [^ ]*/compcheckresult\.cgi\?[^ ]*compid=' access.log | awk '{print $1, $4, $6, $7}'`.
4. **Decide.** Treat a hit as "possibly compromised": in a real case you'd image the appliance,
   then run the external ICT, then rebuild. Write down which credentials you'd rotate.
5. **Expected output** (illustrative, from the synthetic log):

    ```text
    198.51.100.23 [11/Jan/2024:23:41:17 "POST /api/v1/cav/client/visits
    198.51.100.23 [11/Jan/2024:23:43:02 "GET /dana-na/auth/url_default/compcheckresult.cgi?comp=comp&compid=SGVsbG8K
    ```

## Lessons
- Edge appliances are high-value, low-visibility targets: forward their logs and treat them as
  servers you have to monitor ([log sources](../../40-blue-team/log-sources.md)).
- A vendor's integrity checker running on a compromised device can be lied to. Collect evidence
  off-box first ([incident response](../../40-blue-team/incident-response-lifecycle.md)).
- Interim mitigations buy time but don't clean a device that's already compromised; assume breach
  and rotate what it held ([threat hunting](../../40-blue-team/threat-hunting.md)).
- Segment what the VPN gateway can reach and keep its directory bind account low-privilege
  ([AD hardening](../../20-windows/ad-hardening.md)).
- Compare [Cisco ASA/FTD ArcaneDoor](cisco-asa-arcanedoor.md), where the same class of actor went a step
  further and planted firmware/bootkit persistence that survived a patch — on an appliance you also
  can't easily inspect ([threat intelligence](../../40-blue-team/threat-intelligence.md)).

## Sources
- [Volexity: Active exploitation of two zero-days in Ivanti Connect Secure VPN](https://www.volexity.com/blog/2024/01/10/active-exploitation-of-two-zero-day-vulnerabilities-in-ivanti-connect-secure-vpn/) (2024-01-10): discovery, first activity, web shells, ICT events, lateral movement
- [Volexity: Ivanti Connect Secure VPN exploitation goes global](https://www.volexity.com/blog/2024/01/15/ivanti-connect-secure-vpn-exploitation-goes-global/) (2024-01-15): 1,700+ compromised appliances
- [Mandiant: Suspected APT targets Ivanti Connect Secure VPN](https://cloud.google.com/blog/topics/threat-intelligence/suspected-apt-targets-ivanti-zero-day) (2024-01-11): UNC5221, implants, YARA, ICT tampering
- [CISA ED 24-01](https://www.cisa.gov/news-events/directives/ed-24-01-mitigate-ivanti-connect-secure-and-ivanti-policy-secure-vulnerabilities): required agency actions and disconnection
- [CISA/partners AA24-060B](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-060b) (2024-02-29): ICT failures, persistence through reset, YARA, mitigations
- [Ivanti: Security update for Connect Secure and Policy Secure](https://www.ivanti.com/blog/security-update-for-ivanti-connect-secure-and-ivanti-policy-secure-gateways) (2024-01-31): patched versions, new CVEs
- [CISA: CSAT notification](https://www.cisa.gov/csat-notification): CISA's own appliance compromise and data at risk
