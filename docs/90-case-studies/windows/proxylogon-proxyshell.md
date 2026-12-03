# ProxyLogon and ProxyShell: Exchange's front door proxies the attacker in (2021)

| | |
|---|---|
| **Date** | ProxyLogon exploited from 2021-01-03, patched 2021-03-02; ProxyShell patched April and May 2021, CVEs published July, exploited from August 2021 |
| **CVE / CVSS** | ProxyLogon: CVE-2021-26855 (SSRF; Microsoft 9.1, NVD 9.8), CVE-2021-26857, CVE-2021-26858, CVE-2021-27065 (7.8 each). ProxyShell: CVE-2021-34473 (MS 9.1, NVD 9.8), CVE-2021-34523 (MS 9.0, NVD 9.8), CVE-2021-31207 (6.6) |
| **CISA KEV** | all seven added 2021-11-03; Emergency Directive 21-02 issued 2021-03-03 for ProxyLogon |
| **Affected** | on-premises Exchange Server 2013, 2016 and 2019 in their default configuration; Exchange Online was not affected |
| **Bug class** | logic flaws in how the Client Access front end proxies requests to the back end (SSRF and identity confusion), chained with post-authentication file writes to plant a web shell |
| **Impact** | unauthenticated remote code execution as SYSTEM over HTTPS on internet-facing mail servers; HAFNIUM (now Silk Typhoon) used it for espionage, then many actors, including DearCry ransomware, used it at scale. No authoritative victim count was published |

## Timeline
- **2020-12-10 to 12-31**: Orange Tsai (DEVCORE) finds the pre-auth proxy bug and builds a full
  chain; DEVCORE reports it to Microsoft on 2021-01-05.
- **2021-01-03**: Volexity's earliest sighting of the SSRF used in the wild, to steal mailboxes.
- **2021-03-02**: Microsoft ships out-of-band patches and names HAFNIUM; Volexity publishes. From
  late February many more actors had started exploiting it.
- **2021-03-03**: CISA Emergency Directive 21-02 tells agencies to triage and patch or disconnect.
- **2021-03-05 to 03-15**: Microsoft publishes interim mitigations and a one-click mitigation
  tool; DearCry ransomware appears on exploited servers.
- **2021-04**: Orange Tsai shows ProxyShell at Pwn2Own Vancouver. Microsoft fixes it quietly in
  the April and May security updates and publishes CVEs only in July.
- **2021-08-05 to 08-21**: Black Hat talk and write-ups; scanning and web-shell drops follow within
  days; CISA issues an urgent alert on 2021-08-21.

## How it works
Exchange's Client Access Service runs two IIS sites on the same server: a **front end** on 443 and
a **back end** on 444. The front end authenticates the user, picks a back-end server for the request,
and forwards it with internal headers that say who the caller is. The back end trusts those headers.
Both chains abuse that trust.

**ProxyLogon:**

1. **SSRF (CVE-2021-26855).** One front-end handler takes the back-end target from a cookie the
   client controls. An unauthenticated request can make Exchange send requests to an internal URL
   it chooses, authenticated as the Exchange server itself.
2. **Become an admin.** Through that SSRF the attacker reaches internal APIs that hand out a valid
   Exchange Control Panel (ECP) session for an administrator.
3. **Write a file (CVE-2021-27065 / 26858).** As admin, an ECP setting (an offline address book
   virtual directory URL) can be filled with script and saved to a chosen path under the web root.
   That file is a web shell. CVE-2021-26857, a deserialization bug in Unified Messaging, gave a
   second route to SYSTEM.

**ProxyShell** gets to the same place by a different route:

1. **Path confusion (CVE-2021-34473).** Autodiscover strips an email address from the URL before
   routing; a crafted `autodiscover.json?@...` request leaves a back-end path the attacker chose.
2. **Impersonation (CVE-2021-34523).** The Exchange PowerShell back end rebuilds the caller's
   identity from an `X-Rps-CAT` query parameter if the normal header is missing, so the attacker
   can claim to be any user, including an admin.
3. **Export to the web root (CVE-2021-31207).** As admin, the attacker grants the
   "Mailbox Import Export" role and exports a mailbox to a `.aspx` file. A PST only uses a simple
   reversible encoding, so script they mailed in earlier comes out as a working web shell.

```mermaid
flowchart LR
  I[Internet, port 443] -->|crafted request| F[Exchange front end]
  F -->|trusted internal headers| B[Back end on 444]
  B -->|admin session or<br/>PowerShell as admin| W[File write:<br/>OAB setting / mailbox export]
  W --> S[.aspx web shell<br/>runs as SYSTEM]
  S --> L[LSASS dump, mailbox theft,<br/>ransomware]
```

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Exploit Exchange | Unauthenticated proxy bugs give admin rights on the server | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |
| Plant a web shell | China Chopper-style `.aspx` files in `owa\auth` and `aspnet_client` | [T1505.003 Web Shell](https://attack.mitre.org/techniques/T1505/003/) |
| Give yourself rights | Assign the "Mailbox Import Export" role | [T1098 Account Manipulation](https://attack.mitre.org/techniques/T1098/) |
| Steal mail | Export mailboxes through Exchange PowerShell and the SSRF | [T1114.002 Remote Email Collection](https://attack.mitre.org/techniques/T1114/002/) |
| Dump credentials | ProcDump or `comsvcs.dll` MiniDump on LSASS | [T1003.001 LSASS Memory](https://attack.mitre.org/techniques/T1003/001/) |
| Package it | 7-Zip or WinRAR archives in `C:\ProgramData` before exfiltration | [T1560.001 Archive via Utility](https://attack.mitre.org/techniques/T1560/001/) |

T1190 and T1505.003 are SigmaHQ's tags; the other rows are this cookbook's mapping of what
Microsoft and Volexity described.

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). This note doesn't show exploit requests. What an
assessor takes from it:

- **Fingerprint and version Exchange early.** The build number in OWA's page source maps to a
  cumulative and security update in Microsoft's build table; an old build on the internet is a
  critical finding by itself ([methodology and scoping](../../30-red-team/methodology-scoping-roe.md)).
- **Trust between a proxy and its back end is attack surface.** Any header or parameter that one
  tier adds and the other trusts is worth testing for spoofing; this is SSRF and broken access
  control from the [OWASP Top 10](../../30-red-team/web-owasp-top10.md).
- **Report what the server holds.** Exchange runs as SYSTEM, has historically held broad rights in AD, and
  keeps every mailbox: one bug there is a domain-wide story ([reporting](../../30-red-team/reporting.md)).

## Use case: defender side
- **Signals:**
  - HttpProxy logs (`...\Exchange Server\V15\Logging\HttpProxy\`) with an empty `AuthenticatedUser`
    and an `AnchorMailbox` like `ServerInfo~*/*` (ProxyLogon SSRF);
  - ECP logs with `Set-OabVirtualDirectory` whose `ExternalUrl` holds script; OAB generator logs
    saying "Download failed and temporary file";
  - Application log errors from `MSExchange Unified Messaging` with `System.InvalidCastException`;
  - IIS requests to `/autodiscover/autodiscover.json` containing `@` plus `/powershell`, `/mapi/`,
    `/EWS/` or `X-Rps-CAT` (ProxyShell);
  - MSExchange Management log: `New-ManagementRoleAssignment -Role "Mailbox Import Export"`,
    `New-MailboxExportRequest -FilePath ...aspx`, then `Remove-MailboxExportRequest`;
  - `w3wp.exe` (the MSExchange app pools) writing `.aspx` files or starting `cmd.exe`/`powershell.exe`.
- **Ready-made content:** Microsoft's `Test-ProxyLogon.ps1` in CSS-Exchange and the Microsoft Safety
  Scanner; SigmaHQ's ProxyShell, HAFNIUM, OAB virtual directory and mailbox-export rules; CISA's
  China Chopper malware analysis reports with YARA.
- **Mitigation:**
  - stay on a supported cumulative update plus the latest security update; the May 2021 update
    fixed all three ProxyShell bugs;
  - patching doesn't evict anyone: hunt for web shells, new accounts and LSASS dumps, then reset
    credentials, and rebuild if compromised;
  - don't publish ECP, Exchange PowerShell or unused EWS to the internet; limit who holds
    "Mailbox Import Export"; give Exchange AMSI-aware antivirus and EDR.
- **On Linux:** if mail is fronted by a Linux reverse proxy, log full request URIs there too; the
  ProxyShell pattern shows in its access log even when IIS logs are lost.

### Detection in practice
Two logs catch ProxyShell from both ends: the IIS log shows the `autodiscover.json` trick, and the
MSExchange Management log shows the role grant and the export to a web file. This Python script
reads both (tested against Splunk's attack_data recordings, and silent on a benign sample):

```python
"""Triage Exchange logs for the ProxyShell chain (CVE-2021-34473/34523/31207).
usage: python3 exchange_proxyshell_triage.py --iis u_ex*.log --mgmt msexchangemanagement.txt"""
import argparse, re, sys
from collections import Counter

# autodiscover.json reached with an "@" mailbox trick and a back-end path or X-Rps-CAT token
PROXY = re.compile(r"/autodiscover/autodiscover\.json.*@.*?(/powershell|/ews/|/mapi/|X-Rps-CAT)", re.I)
CLIENT = re.compile(r" 443 \S+ (\S+) ")  # s-port, cs-username, c-ip in IIS's default field order
CMDLET = re.compile(r"Cmdlet (?:suc+eeded|failed)\. Cmdlet ([\w-]+), parameters (.*)")
WEBEXT = re.compile(r'-FilePath "[^"]*\.(aspx?|ashx|asmx|config)"', re.I)

def iis(paths):
    hits = Counter()
    for p in paths:
        for line in open(p, encoding="utf-8", errors="replace"):
            if not line.startswith("#") and PROXY.search(line):
                m = CLIENT.search(line)
                hits[(line[:10], m.group(1) if m else "?", PROXY.search(line).group(1).lower())] += 1
    return [f"IIS   {d} client={ip} autodiscover.json -> {p} x{n}" for (d, ip, p), n in sorted(hits.items())]

def mgmt(path):
    out, when = [], "?"
    for line in open(path, encoding="utf-8", errors="replace"):
        line = line.strip()
        if re.match(r"\d{2}/\d{2}/\d{4} ", line):
            when = line
        m = CMDLET.search(line)
        if not m:
            continue
        name, params = m.groups()
        if name == "New-MailboxExportRequest" and WEBEXT.search(params):
            out.append(f"MGMT  {when} {name} writes a web file: {WEBEXT.search(params).group(0)}")
        elif name == "New-ManagementRoleAssignment" and "Mailbox Import Export" in params:
            out.append(f"MGMT  {when} {name} grants 'Mailbox Import Export'")
    return out

ap = argparse.ArgumentParser()
ap.add_argument("--iis", nargs="*", default=[])
ap.add_argument("--mgmt")
a = ap.parse_args()
findings = iis(a.iis) + (mgmt(a.mgmt) if a.mgmt else [])
print("\n".join(findings) if findings else "no ProxyShell indicators")
sys.exit(1 if findings else 0)
```

Hits are leads: some vulnerability scanners send the same `autodiscover.json` probes. A
management-log hit is stronger, because legitimate exports go to a file share as `.pst`
([threat hunting](../../40-blue-team/threat-hunting.md)).

## Lab it
There's no free Exchange lab image, so hunt recorded attacks instead.

1. **Get the data.** From Splunk's attack_data (via `https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/attack_techniques/`),
   download `T1190/proxyshell/proxyshell.log` (IIS) and `T1059.001/exchange/msexchangemanagement.log`.
2. **Read the IIS log by eye.** Find the `autodiscover.json @evil.corp/powershell/?X-Rps-CAT=...`
   requests and note the client IP and user agent (`python-requests`).
3. **Read the management log.** Find the role grant, the export request, and the clean-up
   (`Remove-MailboxExportRequest`, then `Search-Mailbox -DeleteContent` on the lure email).
4. **Make a benign sample.** Write two normal IIS lines (an Outlook `POST /autodiscover/autodiscover.json`
   and `POST /EWS/Exchange.asmx` from an internal user) and one export to `\\fs01\pst$\bob.pst`; run
   the script on them and confirm it prints `no ProxyShell indicators` and exits 0.
5. **Run the triage** on the attack data:
   `python3 exchange_proxyshell_triage.py --iis proxyshell.log --mgmt msexchangemanagement.log`.
   Expected output (real, from the Splunk recordings; exit code 1, paths trimmed here):

    ```text
    IIS   2022-10-03 client=89.23.145.158 autodiscover.json -> /ews/ x4
    IIS   2022-10-03 client=89.23.145.158 autodiscover.json -> /powershell x42
    MGMT  11/21/2022 08:03:51 PM New-MailboxExportRequest writes a web file: -FilePath "\\win-dc-exch01...\FrontEnd\HttpProxy\owa\auth\43yYO1sP.aspx"
    MGMT  11/21/2022 08:03:50 PM New-ManagementRoleAssignment grants 'Mailbox Import Export'
    MGMT  11/21/2022 05:22:01 PM New-MailboxExportRequest writes a web file: -FilePath "\\win-dc-exch01...\FrontEnd\HttpProxy\owa\auth\ZnTQs2wv.aspx"
    MGMT  11/21/2022 05:21:55 PM New-ManagementRoleAssignment grants 'Mailbox Import Export'
    ```

## Lessons
- Patching closes the door but doesn't remove who came in: after a mass-exploited bug, hunt before
  declaring victory ([incident response](../../40-blue-team/incident-response-lifecycle.md)).
- A server that holds everyone's mail and runs as SYSTEM deserves the same attention as a domain
  controller ([AD hardening](../../20-windows/ad-hardening.md)).
- Proxies that pass identity in headers need the back end to re-check it; trust between tiers is
  where both chains broke ([web deep dives](../../30-red-team/web-deep-dives.md)).
- Application logs (HttpProxy, ECP, MSExchange Management) hold the clearest evidence; collect them,
  not only Windows Security events ([log sources](../../40-blue-team/log-sources.md)).
- Web shells are files written by the web server process: `w3wp.exe` creating `.aspx` files is
  worth an alert everywhere ([Sysmon](../../20-windows/sysmon.md)).

## Sources
- [Microsoft: HAFNIUM targeting Exchange Servers with 0-day exploits](https://www.microsoft.com/en-us/security/blog/2021/03/02/hafnium-targeting-exchange-servers/) (2021-03-02): the four CVEs, log locations, web-shell names, tools
- [Volexity: Active exploitation of Microsoft Exchange zero-day vulnerabilities](https://www.volexity.com/blog/2021/03/02/active-exploitation-of-microsoft-exchange-zero-day-vulnerabilities/) (2021-03-02, updated 03-08): first sighting, IIS and ECP indicators
- [DEVCORE: ProxyLogon](https://proxylogon.com/): discoverer's timeline
- [CISA ED 21-02](https://www.cisa.gov/news-events/directives/ed-21-02-mitigate-microsoft-exchange-premises-product-vulnerabilities-closed) and [AA21-062A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-062a): required actions, CU baselines, China Chopper reports
- [ZDI: ProxyShell, a new attack surface on Microsoft Exchange](https://www.zerodayinitiative.com/blog/2021/8/17/from-pwn2own-2021-a-new-attack-surface-on-microsoft-exchange-proxyshell) (2021-08-17): ProxyShell mechanism and fixes
- [CISA: Urgent, protect against active exploitation of ProxyShell](https://www.cisa.gov/news-events/alerts/2021/08/21/urgent-protect-against-active-exploitation-proxyshell-vulnerabilities) (2021-08-21): exploitation and the May 2021 update
- [Microsoft CSS-Exchange: Test-ProxyLogon.ps1](https://github.com/microsoft/CSS-Exchange): Microsoft's hunting script
