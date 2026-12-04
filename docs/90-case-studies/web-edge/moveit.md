# MOVEit Transfer: one SQL injection, thousands of victims (CVE-2023-34362, 2023)

| | |
|---|---|
| **Date** | mass exploitation from 2023-05-27; Progress advisory and patch 2023-05-31; CISA/FBI advisory 2023-06-07 |
| **CVE / CVSS** | CVE-2023-34362, CVSS 3.1 **9.8** (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`), SQL injection (CWE-89). Follow-up SQL injections found in the code review: CVE-2023-35036 (9.1) and CVE-2023-35708 (9.8) |
| **CISA KEV** | CVE-2023-34362: yes, added 2023-06-02, known ransomware-campaign use |
| **Affected** | Progress MOVEit Transfer (on-premises) before 2021.0.6 (13.0.6), 2021.1.4 (13.1.4), 2022.0.4 (14.0.4), 2022.1.5 (14.1.5) and 2023.0.1 (15.0.1), plus older unsupported versions. Those are the *first* fixed builds; the June and July follow-up fixes supersede them, so patch to the latest build of your branch. MOVEit Cloud was patched by Progress |
| **Bug class** | unauthenticated SQL injection in a managed-file-transfer web app, chained to authentication bypass and code execution |
| **Impact** | pure data theft and extortion, no encryption. Emsisoft's running tally (as of 2024-06-28) counted **2,773 organisations** and about **95.8 million** individuals, a mix of confirmed notices and Cl0p's claims; many victims were downstream of a vendor that used MOVEit |

## Timeline
- **2023-01 to 2023-02**: the same group, Cl0p, exploits a zero-day in another file-transfer
  product, Fortra GoAnywhere MFT (CVE-2023-0669). It had done the same to Accellion FTA in 2020-21.
- **2023-05-27**: mass exploitation of MOVEit Transfer begins, over a US holiday weekend. Rapid7
  dates the first indicators to 05-27 and data theft to 05-28; Mandiant saw data stolen within
  minutes of the web shell landing in some cases.
- **2023-05-31**: Progress publishes its advisory and patches, and tells customers to block HTTP and
  HTTPS to MOVEit until they can patch.
- **2023-06-02**: CVE-2023-34362 is published and added to CISA's KEV catalog.
- **2023-06-05**: Microsoft attributes the exploitation to Lace Tempest (Storm-0950), the group that
  runs the Cl0p extortion site and overlaps with FIN11 and TA505 (posted on X, not a blog).
- **2023-06-06**: Cl0p claims the campaign on its leak site and gives victims until 2023-06-14 to
  make contact. Mandiant folds its tracking cluster into FIN11.
- **2023-06-07**: CISA and the FBI publish advisory AA23-158A.
- **2023-06-09 and 06-15**: Progress patches two further SQL injections found during review,
  CVE-2023-35036 and CVE-2023-35708.
- **2023-07-05**: a third round of fixes: CVE-2023-36934 (unauthenticated SQL injection, 9.1),
  CVE-2023-36932 (authenticated SQL injection, 8.1) and CVE-2023-36933 (crash, 7.5). None of the
  follow-up CVEs is in KEV; only CVE-2023-34362 is.
- **2023 onwards**: Cl0p publishes stolen data in batches; victims' breach notices continue for over a year.
- **2024-08-07**: Progress says the SEC has closed its MOVEit investigation and does not intend to
  recommend enforcement action.
- **2024-12 and 2025-09**: the same playbook again. Cl0p claims mass exploitation of Cleo
  file-transfer products (CVE-2024-50623, CVE-2024-55956), and in 2025 an actor claiming Cl0p
  affiliation extorts Oracle E-Business Suite customers (CVE-2025-61882); Google notes FIN11
  overlap but makes no formal attribution.
- **2025-07-31**: in the US multidistrict litigation over MOVEit (MDL 3083, D. Mass.), the court
  largely denies Progress's motion to dismiss the negligence and contract claims; the case moves
  into bellwether discovery.
- **2026-04-30**: New York's financial regulator (NYDFS) fines Delta Dental USD 2.25 million under
  its cybersecurity rule, citing missing incident-response and data-disposal policies and late
  notice: the web shell was found on 2023-06-01 but NYDFS was told on 2023-12-15.

## How it works
MOVEit Transfer is an ASP.NET web application on IIS that keeps everything, users, sessions,
permissions and file records, in its database. Control the database and you control the app.

1. **Reach an internal handler.** A request-routing flaw in MOVEit's ISAPI component let an outside
   request reach a backend handler meant only for local calls, which in turn let request headers
   set session values (Horizon3's analysis).
2. **SQL injection.** One of those session values was later built into a SQL statement without
   being escaped. Mandiant saw POSTs to `guestaccess.aspx` just before web-shell activity.
3. **Become an admin.** Through the injection the attacker rewrote identity data in the database
   and got a valid administrator session: an authentication bypass done in SQL.
4. **Run code.** Horizon3 describes an unsafe .NET deserialization of a database field, giving code
   execution as the IIS application pool.
5. **Plant LEMURLOOT.** A web shell named `human2.aspx`, next to the real `human.aspx`, which only
   answers requests carrying a secret value in an `X-siLock-Comment` header (otherwise it returns
   404). It could list and download any stored file, read Azure Blob storage keys, and create or
   delete a temporary admin account called "Health Check Service".
6. **Take everything.** The operation was automated across hundreds of servers. No ransomware, no
   lateral movement: the stolen files were the product, and extortion emails came later.

```mermaid
flowchart LR
  A[Internet scan for<br/>MOVEit Transfer] --> B[ISAPI routing flaw<br/>reaches internal handler]
  B --> C[SQL injection<br/>via session value]
  C --> D[Admin session forged<br/>in the database]
  D --> E[Code execution<br/>human2.aspx web shell]
  E --> F[Bulk file download,<br/>Azure keys]
  F --> G[Cl0p leak site<br/>extortion]
```

The lesson isn't new: a single internet-facing app that holds other people's files is a bulk
target, and Cl0p had done this twice before with other file-transfer products.

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Exploit | SQL injection in the internet-facing web app | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |
| Persist | `human2.aspx` (LEMURLOOT) in the web root | [T1505.003 Web Shell](https://attack.mitre.org/techniques/T1505/003/) |
| Admin access | Forged admin session and "Health Check Service" account | [T1136.001 Local Account](https://attack.mitre.org/techniques/T1136/001/) |
| Collect | Files stored in MOVEit and in Azure Blob storage | [T1005 Data from Local System](https://attack.mitre.org/techniques/T1005/), [T1530 Data from Cloud Storage](https://attack.mitre.org/techniques/T1530/) |
| Exfiltrate | Downloads through the web shell | [T1041 Exfiltration Over C2 Channel](https://attack.mitre.org/techniques/T1041/) |
| Extort | Leak-site listings and emails | [T1657 Financial Theft](https://attack.mitre.org/techniques/T1657/) |

CISA's advisory maps T1190, T1505.003 and T1041; the rest is the cookbook's mapping. The
admin account lives in MOVEit's own user table, the closest fit being a local account.

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). Mass exploitation of someone else's servers is
crime; this is about what an authorised assessment of a file-transfer service should look at.

- **Is the admin and web interface on the internet at all?** Many MFT servers only need SFTP or a
  partner-facing page; everything else can sit behind a VPN or allow-list ([scanning](../../30-red-team/scanning-enumeration.md)).
- **Injection in headers, cookies and session state,** not just form fields. The MOVEit chain began
  with a header ([web deep dives](../../30-red-team/web-deep-dives.md), [OWASP Top 10](../../30-red-team/web-owasp-top10.md)).
- **What can the app's database account do?** If it can write user and permission tables, one
  injection is full admin.
- **How long are files kept?** Data that should have been deleted after transfer was stolen too.

## Use case: defender side
- **Signals:**
  - IIS logs: requests to `/human2.aspx` or `/_human2.aspx`; calls to `moveitisapi.dll` with
    `action=m2` from anywhere but localhost; bursts of large downloads to one IP;
  - files: `human2.aspx` in the MOVEit `wwwroot`, new `App_Web_*.dll` assemblies under
    "Temporary ASP.NET Files", `.cmdline` compiler leftovers;
  - processes: `w3wp.exe` running the MOVEit application pool starting `csc.exe` (the shell being
    compiled) or a shell;
  - database: admin users (permission level 30) you don't recognise, or named "Health Check Service";
  - cloud: Azure storage keys used from unknown IPs.
- **Ready-made content:** SigmaHQ's
  `rules-emerging-threats/2023/Exploits/CVE-2023-34362-MOVEit-Transfer-Exploit/` (web-shell request,
  file creation, `csc.exe` from the app pool); YARA from CISA and Mandiant for LEMURLOOT; CISA's list
  of IPs and hashes in AA23-158A.
- **Mitigation:**
  - patch to the fixed builds, including the two follow-up fixes; block HTTP/HTTPS from the
    internet until done;
  - Progress's cleanup: delete the shell and `App_Web_*.dll` files, remove unknown accounts, reset
    all sessions, rotate the service account and Azure storage keys; Rapid7 relays Progress's advice
    to look back over at least the past 30 days;
  - keep only what partners need exposed; restrict outbound traffic from the server;
  - turn on download logging so you can tell which files left, and therefore whom to notify.
- **On Windows:** MOVEit runs on Windows Server and IIS, so the Windows view *is* the incident: IIS
  logs under `C:\inetpub\logs\LogFiles`, Sysmon event 1 for `w3wp.exe` children, event 11 for new
  files in the web root ([Sysmon](../../20-windows/sysmon.md), [event logs](../../20-windows/event-logs.md)).

### Detection in practice
The IIS logs tell you whether the shell was used, from where, and since when. This script groups the
two strong signs per client IP:

```python
"""moveit_iis_hunt.py - hunt IIS W3C logs from a MOVEit Transfer server for the 2023 Cl0p pattern:
requests to the LEMURLOOT web shell (human2.aspx) and outside calls to the internal ISAPI action (action=m2),
grouped per client IP. POSTs to guestaccess.aspx are normal on their own (guest file sharing), so
they are only counted as context for an IP that also shows one of the other two signs.
Usage: python3 moveit_iis_hunt.py u_ex*.log"""
import sys
from collections import defaultdict

SIGNS = {
    "webshell":   lambda r: r["cs-uri-stem"].lower() in ("/human2.aspx", "/_human2.aspx"),
    "isapi_m2":   lambda r: r["cs-uri-stem"].lower().endswith("/moveitisapi.dll") and "action=m2" in r["cs-uri-query"].lower(),
    "guest_post": lambda r: r["cs-method"] == "POST" and r["cs-uri-stem"].lower() == "/guestaccess.aspx",
}
INTERNAL = ("127.", "::1", "10.", "192.168.")  # adjust to your ranges; the ISAPI relay talks to localhost

def rows(path):
    fields = []
    for line in open(path, encoding="utf-8", errors="replace"):
        if line.startswith("#Fields:"):
            fields = line.split()[1:]
        elif fields and not line.startswith("#") and line.strip():
            yield dict(zip(fields, line.split()))

seen = defaultdict(lambda: defaultdict(list))  # client ip -> sign -> [time + status]
for path in sys.argv[1:]:
    for r in rows(path):
        r.setdefault("cs-uri-query", "-")
        ip = r.get("c-ip", "?")
        for name, test in SIGNS.items():
            if test(r) and not (name == "isapi_m2" and ip.startswith(INTERNAL)):
                seen[ip][name].append(f"{r.get('date', '')}T{r.get('time', '')} {r.get('sc-status', '?')}")

hits = {ip: s for ip, s in seen.items() if "webshell" in s or "isapi_m2" in s}
for ip, signs in sorted(hits.items(), key=lambda kv: -len(kv[1])):
    first = min(t for ts in signs.values() for t in ts)
    print(f"{ip:<16} signs={','.join(sorted(signs))}  first={first.split()[0]}  "
          + "  ".join(f"{k}={len(v)}" for k, v in sorted(signs.items())))
sys.exit(1 if hits else 0)
```

A `404` on `human2.aspx` is usually someone else's scanner checking for the shell; a `200` means it
exists. IIS doesn't log request headers by default, so the `X-siLock-Comment` header shows up only
in a proxy or WAF log. On the server itself, a read-only file sweep:

```powershell
# find_moveit_webshell.ps1 - read-only sweep of a MOVEit Transfer server for the files Progress told
# customers to look for in 2023: the human2.aspx web shell, and ASP.NET assemblies compiled from it.
param(
  [string]$WebRoot = "$env:SystemDrive\MOVEitTransfer\wwwroot",
  [string]$AspNetTemp = "$env:windir\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files",
  [datetime]$Since = (Get-Date).AddDays(-90)
)
# 1. Web shell names, plus any script or binary in the web root that isn't one of the app's own .aspx files
Get-ChildItem -Path $WebRoot -File -ErrorAction SilentlyContinue |
  Where-Object { $_.Name -match '^_?human2\.aspx$' -or $_.Extension -match '^\.(exe|dll|bat|ps1|zip|cmdline)$' } |
  ForEach-Object { 'WEBROOT  {0}  {1:u}  {2} bytes' -f $_.FullName, $_.LastWriteTimeUtc, $_.Length }
# 2. Assemblies compiled recently from the web root (App_Web_*.dll); the shell compiles into one on first use
Get-ChildItem -Path $AspNetTemp -Recurse -Filter 'App_Web_*.dll' -File -ErrorAction SilentlyContinue |
  Where-Object { $_.LastWriteTime -ge $Since } |
  ForEach-Object { 'COMPILED {0}  {1:u}' -f $_.FullName, $_.LastWriteTimeUtc }
# 3. C# compiler leftovers in temp folders
Get-ChildItem -Path "$env:windir\Temp", $AspNetTemp -Recurse -Filter '*.cmdline' -File -ErrorAction SilentlyContinue |
  Where-Object { $_.LastWriteTime -ge $Since } |
  ForEach-Object { 'CMDLINE  {0}  {1:u}' -f $_.FullName, $_.LastWriteTimeUtc }
```

`App_Web_*.dll` files also appear after every legitimate app update, so compare their times with
your patch dates ([threat hunting](../../40-blue-team/threat-hunting.md), [incident response](../../40-blue-team/incident-response-lifecycle.md)).

## Lab it
MOVEit is commercial and there's no free vulnerable build; don't look for one. Practise the hunt.

1. **Make an IIS log.** Write `u_ex230531.log` with a `#Fields:` header (`date time s-ip cs-method
   cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status
   sc-substatus sc-win32-status time-taken`) and a few normal lines: `GET /human.aspx`, a guest
   `POST /guestaccess.aspx`, and a localhost `moveitisapi.dll?action=m2`.
2. **Plant the attack.** From `5.252.189.17`: an external `action=m2`, two guest POSTs, then two
   `GET /human2.aspx` with status 200. From a second IP, one `GET /human2.aspx` with 404 (a scanner).
3. **Hunt.** `python3 moveit_iis_hunt.py u_ex230531.log`. The localhost ISAPI call and the lone guest
   POST should not appear.
4. **Sweep files.** On a Windows VM, make a fake `wwwroot` with `human.aspx`, `human2.aspx` and a
   `.zip`, and a fake temp folder with `App_Web_x.dll`; run `find_moveit_webshell.ps1 -WebRoot …
   -AspNetTemp …`.
5. **Tabletop the cleanup.** Walk through Progress's steps in order, and decide which logs you must
   copy *before* deleting the shell, and how you'd work out which customers' files were taken.
6. **Expected output** (illustrative, from the synthetic log):

    ```text
    5.252.189.17     signs=guest_post,isapi_m2,webshell  first=2023-05-31T09:14:31  guest_post=2  isapi_m2=1  webshell=2
    203.0.113.77     signs=webshell  first=2023-05-31T11:40:00  webshell=1
    ```

## Lessons
- Internet-facing file-transfer servers are high-value, low-visibility targets; three products in
  three years fell to the same group ([threat intelligence](../../40-blue-team/threat-intelligence.md)).
- Injection isn't only in form fields; headers and session state are input too
  ([web deep dives](../../30-red-team/web-deep-dives.md)).
- Patch day is the start of the hunt, not the end: exploitation began four days before the advisory
  ([incident response](../../40-blue-team/incident-response-lifecycle.md)).
- Your vendors' MOVEit was your breach: most notified individuals never used MOVEit themselves.
  Know which suppliers hold your data ([log sources](../../40-blue-team/log-sources.md)).
- Compare [Log4Shell](log4shell.md) for a library everyone had, and [Equifax](equifax-struts2.md)
  for an unpatched web framework.

## Sources
- [CISA/FBI AA23-158A: CL0P exploits MOVEit vulnerability](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-158a) (2023-06-07): timeline, LEMURLOOT, IOCs, ATT&CK, YARA
- [Mandiant: zero-day vulnerability in MOVEit Transfer exploited for data theft](https://cloud.google.com/blog/topics/threat-intelligence/zero-day-moveit-data-theft) (2023-06-02, updated): first exploitation, web-shell headers, FIN11
- [Progress: MOVEit Transfer critical vulnerability (May 2023)](https://community.progress.com/s/article/MOVEit-Transfer-Critical-Vulnerability-31May2023): fixed versions, workaround, cleanup steps
- [Rapid7: observed exploitation of MOVEit Transfer](https://www.rapid7.com/blog/post/2023/06/01/rapid7-observed-exploitation-of-critical-moveit-transfer-vulnerability/) (2023-06-01, updated): dates, logging
- [Horizon3.ai: MOVEit Transfer CVE-2023-34362 deep dive](https://www.horizon3.ai/attack-research/attack-blogs/moveit-transfer-cve-2023-34362-deep-dive-and-indicators-of-compromise/): root-cause chain and indicators
- [Emsisoft: unpacking the MOVEit breach](https://www.emsisoft.com/en/blog/44123/unpacking-the-moveit-breach-statistics-and-analysis/): victim tally (third-party, mixes claims and notices)
- [Microsoft Threat Intelligence on X: Lace Tempest attribution](https://x.com/MsftSecIntel/status/1665537730946670595) (2023-06-05): attribution, "authenticate as any user"
- [Progress: SEC concludes MOVEit investigation](https://www.sec.gov/Archives/edgar/data/876167/000087616724000138/pressrelease-sec.htm) (2024-08-07): no enforcement action
- [D. Mass. MDL 3083, Order No. 22](https://www.mad.uscourts.gov/caseinfo/pdf/mdl/3083/Order%2022.pdf) (2025-07-31): motion to dismiss largely denied
- [NYDFS: Delta Dental consent order](https://www.dfs.ny.gov/reports_and_publications/press_releases/pr20260430) (2026-04-30): USD 2.25M penalty
- [Google Threat Intelligence: Oracle E-Business Suite zero-day extortion](https://cloud.google.com/blog/topics/threat-intelligence/oracle-ebusiness-suite-zero-day-exploitation) (2025): the next campaign
- [NVD: CVE-2023-34362](https://nvd.nist.gov/vuln/detail/CVE-2023-34362): CVSS and CWE
- [SigmaHQ MOVEit rules](https://github.com/SigmaHQ/sigma/tree/master/rules-emerging-threats/2023/Exploits/CVE-2023-34362-MOVEit-Transfer-Exploit): ready-made detections
