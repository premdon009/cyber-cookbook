# SharePoint "ToolShell": stolen keys outlive the patch (CVE-2025-53770, 2025)

| | |
|---|---|
| **Date** | exploitation attempts from as early as 2025-07-07 (Microsoft); mass exploitation from 2025-07-18 (Eye Security); CVE-2025-53770 published 2025-07-19 |
| **CVE / CVSS** | a chain of two bugs fixed on 2025-07-08, CVE-2025-49706 (authentication bypass, CVSS 6.5) and CVE-2025-49704 (code injection, 8.8), then fixed more robustly as CVE-2025-53771 (6.5) and **CVE-2025-53770** (deserialization of untrusted data, CWE-502, **9.8**, `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) |
| **CISA KEV** | CVE-2025-53770 added 2025-07-20; CVE-2025-49704 and CVE-2025-49706 added 2025-07-22; all three flagged for known ransomware use. CVE-2025-53771 is not in KEV |
| **Affected** | on-premises SharePoint Server 2016, 2019 and Subscription Edition. SharePoint Online (Microsoft 365) was not affected. CISA said to disconnect 2013 and older, which are out of support (2013 since 2023-04-11). Fixed builds: SE 16.0.18526.20508 (KB5002768), 2019 16.0.10417.20037 (KB5002754 + KB5002753), 2016 16.0.5513.1001 (KB5002760 + KB5002759) |
| **Bug class** | unauthenticated access to an editing page through a spoofed `Referer`, plus unsafe .NET deserialization, giving code execution in the IIS worker; the stolen ASP.NET machine keys then let attackers come back without any bug |
| **Impact** | Eye Security scanned over 23,000 SharePoint servers and found more than 400 actively compromised, with over 8,000 still exposed (2025-07-29 update). Microsoft named two Chinese state groups and Storm-2603, which deployed Warlock ransomware. The US Department of Energy said it was "minimally impacted" |

## Timeline
- **2025-05-16**: at Pwn2Own Berlin, Dinh Ho Anh Khoa of Viettel Cyber Security chains an
  authentication bypass and an insecure deserialization in SharePoint and wins US$100,000. The
  researcher later calls it "ToolShell".
- **2025-07-07**: the earliest date Microsoft's analysis shows actors trying to exploit the bugs.
- **2025-07-08**: Patch Tuesday fixes CVE-2025-49706 and CVE-2025-49704.
- **2025-07-17**: Eye Security sees a first, probably test, wave of requests.
- **2025-07-18 to 07-19**: mass exploitation in at least two waves from different IPs. Microsoft
  says Storm-2603 began deploying ransomware through these bugs on 07-18.
- **2025-07-19**: Microsoft publishes CVE-2025-53770 as exploited in the wild, with mitigations but
  no patch yet: enable AMSI, or take the server off the internet.
- **2025-07-20 to 07-21**: patches for Subscription Edition and 2019 (07-20), then 2016 (07-21);
  CVE-2025-53771 is published; CISA adds CVE-2025-53770 to KEV.
- **2025-07-22**: Microsoft attributes the activity to Linen Typhoon, Violet Typhoon and Storm-2603;
  CISA adds the two original CVEs to KEV.
- **2025-07-29**: Eye corrects its early reports: the attacks it saw used the original July-8 bugs,
  "an N-day exploitation, not a true zero-day", against servers that hadn't patched.
- **2025-07-31**: Check Point traces Storm-2603 back to at least March 2025, with a custom C2
  framework and both LockBit Black and Warlock ransomware.
- **2025-08-06**: CISA publishes malware analysis report AR25-218A on the web shells and
  key-stealing modules.
- **2026-03 to 2026-09**: CISA adds eight more SharePoint CVEs to KEV, from CVE-2026-20963 (March)
  to CVE-2026-65660 (September). Its July 2026 alert names no actor and doesn't tie them to ToolShell.
- **2026-07-14**: SharePoint Server 2016 and 2019 reach end of support; only Subscription Edition
  still gets fixes.

## How it works
SharePoint is an ASP.NET application on IIS. Every site has a `/_layouts/15/` (or `/16/`) folder of
shared pages, served from `...\Web Server Extensions\16\TEMPLATE\LAYOUTS` on disk.

1. **Skip the login.** `ToolPane.aspx` is a page for editing web parts and needs a signed-in user. A
   POST to it in edit mode whose `Referer` header claims to come from `/_layouts/SignOut.aspx` was let
   through without authentication (CVE-2025-49706, re-fixed as CVE-2025-53771).
2. **Run code.** The page then deserialized attacker-supplied .NET data from a web-part parameter
   without checking the types, giving code execution in `w3wp.exe` as the SharePoint app-pool account
   (CVE-2025-49704, re-fixed as CVE-2025-53770). This can run entirely in memory.
3. **Steal the keys.** The common first payload dropped `spinstall0.aspx` into LAYOUTS. It isn't a
   command shell: it reads the server's ASP.NET machine keys (ValidationKey, DecryptionKey) and returns
   them in the response. CISA's report covers .NET modules that do the same through response headers.
4. **Come back without a bug.** SharePoint signs ViewState, the page state the browser sends back,
   with the machine key. Anyone holding the key can forge signed ViewState that the server trusts and
   deserializes, which is code execution again. Patching doesn't change the key, so **a patched
   server with old keys is still open to whoever stole them**. Microsoft's post describes the key
   theft; the forging step is described by Eye Security and Unit 42.
5. **Act on objectives.** Storm-2603 ran encoded PowerShell from `w3wp.exe`, dumped LSASS with
   Mimikatz, moved with PsExec and Impacket, turned off Defender through the registry, and pushed
   Warlock ransomware through Group Policy.

```mermaid
flowchart LR
  A[POST ToolPane.aspx<br/>Referer: SignOut.aspx] --> B[Auth skipped]
  B --> C[Unsafe deserialization:<br/>code in w3wp.exe]
  C --> D[spinstall0.aspx<br/>reads machine keys]
  D --> E[Forged ViewState:<br/>code again, even after patch]
  C --> F[PowerShell, Mimikatz,<br/>PsExec, GPO]
  F --> G[Warlock ransomware]
```

Why AMSI was the stop-gap: with AMSI integration and Defender in Full Mode, which scans HTTP request
bodies, the unauthenticated request is blocked before SharePoint handles it (Microsoft).

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Find targets | Scanning for on-premises SharePoint | [T1595.002 Vulnerability Scanning](https://attack.mitre.org/techniques/T1595/002/) |
| Exploit | Spoofed-referer auth bypass and deserialization | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |
| Persist | `spinstall0.aspx` and other pages in LAYOUTS; IIS modules | [T1505.003 Web Shell](https://attack.mitre.org/techniques/T1505/003/), [T1505.004 IIS Components](https://attack.mitre.org/techniques/T1505/004/) |
| Steal keys | Machine keys read from the server's configuration | [T1552.001 Credentials In Files](https://attack.mitre.org/techniques/T1552/001/) |
| Execute | `w3wp.exe` → `cmd.exe` → encoded PowerShell | [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/) |
| Credentials | Mimikatz against LSASS | [T1003.001 LSASS Memory](https://attack.mitre.org/techniques/T1003/001/) |
| Blind defences | Defender disabled through the registry | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) (formerly T1562.001) |
| Spread and encrypt | Group Policy pushes Warlock | [T1484.001 Group Policy Modification](https://attack.mitre.org/techniques/T1484/001/), [T1486 Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/) |

Most IDs come from MITRE's campaign page C0058 (SharePoint ToolShell Exploitation); mapping the
machine-key theft to T1552.001 is the cookbook's choice. CISA's alert and report carry no ATT&CK IDs.

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). Exploiting someone else's SharePoint is crime; an
authorised assessment checks exposure and configuration, not the exploit.

- **Is on-premises SharePoint reachable from the internet at all?** Most farms only need to be
  reachable through a VPN or an authenticating proxy ([scanning](../../30-red-team/scanning-enumeration.md)).
- **Which build is it?** Compare the build with the fixed builds on the card, and treat 2016 and
  2019 as out of support since July 2026.
- **Deserialization is a bug class, not one bug.** Wherever a server turns client-supplied data back
  into objects, the questions are which types it allows and what signs the data ([web deep dives](../../30-red-team/web-deep-dives.md)).
- **Who can read the machine keys?** They sit in `web.config`; any file-read bug or over-broad
  share that exposes them is as serious as RCE.

## Use case: defender side
- **Signals:**
  - IIS logs (`C:\inetpub\logs\LogFiles\W3SVC*`): a POST to `/_layouts/15/ToolPane.aspx` or `/16/`
    with `DisplayMode=Edit` and a `Referer` of `/_layouts/SignOut.aspx`, usually with no user name;
    later a GET for `spinstall0.aspx` or a sibling;
  - files: new `.aspx` or `.js` in LAYOUTS (`spinstall0.aspx`, `spinstall1.aspx`, `spinstall2.aspx`,
    `debug_dev.js`; CISA's report adds `info3.aspx`, `spinstallp.aspx`, `spinstallb.aspx`) written by
    `w3wp.exe`, `cmd.exe` or `powershell.exe`;
  - processes: `w3wp.exe` starting `cmd.exe` or `powershell.exe -EncodedCommand`;
  - IIS: unknown modules in `applicationHost.config` or `web.config`, unexpected assemblies loaded by
    `w3wp.exe`;
  - Defender names from Microsoft: `Exploit:Script/SuspSignoutReq.A`,
    `Trojan:Win32/HijackSharePointServer.A`, `Trojan:PowerShell/MachineKeyFinder.DA!amsi`.
- **Ready-made content:** SigmaHQ's `rules-emerging-threats/2025/Exploits/CVE-2025-53770/` (IIS
  request, file create, process indicators); CISA AR25-218A's YARA, Sigma and STIX; Microsoft's
  advanced-hunting queries in its 2025-07-22 post. The IPs in these sources were short-lived; use them
  for looking back, not for blocking.
- **Mitigation:**
  - patch to the fixed builds or later, including the language-pack updates;
  - if you can't patch, enable AMSI in Full Mode with Defender, or take the server off the internet;
  - **rotate the machine keys and restart IIS on every server in the farm.** Microsoft's order is
    `Set-SPMachineKey`, then `Update-SPMachineKey`, then `iisreset.exe`. Remove unknown IIS modules
    first, or they reload. CISA's 2025 alert said to rotate both before and after patching;
  - if the server was exposed and unpatched in July 2025, assume compromise: hunt, reset credentials
    and secrets kept on SharePoint, and call in incident response;
  - move off 2016 and 2019, which left support on 2026-07-14.
- **On Windows:** the whole case is Windows. Sysmon event 1 catches `w3wp.exe` children, event 11 the
  new LAYOUTS files, event 10 access to LSASS and event 13 the Defender registry changes. Security
  events 5136 show the GPO edit ([Sysmon](../../20-windows/sysmon.md), [event logs](../../20-windows/event-logs.md)).

### Detection in practice
The IIS logs answer three questions: was the bypass tried, did it work, and was the key-stealing page
fetched afterwards. This script groups the signs per client IP:

```python
"""toolshell_iis_hunt.py - hunt SharePoint IIS W3C logs for the July 2025 ToolShell pattern:
a POST to ToolPane.aspx in edit mode that claims to come from SignOut.aspx (the auth bypass),
and requests for the files attackers dropped in LAYOUTS (spinstall0.aspx and siblings, stolen
config in debug_dev.js). Results are grouped per client IP. An anonymous ToolPane POST
without the SignOut referer is weaker, so it is only shown for an IP that has a stronger sign.
Needs the cs(Referer) field, which IIS logs by default. Usage: python3 toolshell_iis_hunt.py u_ex*.log"""
import re
import sys
from collections import defaultdict

TOOLPANE = re.compile(r"^/_layouts/1[56]/toolpane\.aspx$")
DROPPED = re.compile(r"^/_layouts/1[56]/(spinstall\w*|xxx|3plx|info3)\.aspx$|^/_layouts/1[56]/debug_dev\.js$")
SIGNS = {
    "signout_bypass": lambda r: r["cs-method"] == "POST" and TOOLPANE.match(r["stem"])
                                and "displaymode=edit" in r["query"] and "/_layouts/signout.aspx" in r["referer"],
    "dropped_file":   lambda r: DROPPED.match(r["stem"]) is not None,
    "toolpane_anon":  lambda r: r["cs-method"] == "POST" and TOOLPANE.match(r["stem"]) and r.get("cs-username", "-") == "-",
}
STRONG = ("signout_bypass", "dropped_file")

def rows(path):
    fields = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.startswith("#Fields:"):
                fields = line.split()[1:]
            elif fields and not line.startswith("#") and line.strip():
                r = dict(zip(fields, line.split()))
                r["stem"] = r.get("cs-uri-stem", "").lower()
                r["query"] = r.get("cs-uri-query", "-").lower()
                r["referer"] = r.get("cs(Referer)", "-").lower()
                yield r

seen = defaultdict(lambda: defaultdict(list))  # client ip -> sign -> ["date time status"]
for path in sys.argv[1:]:
    for r in rows(path):
        for name, test in SIGNS.items():
            if test(r):
                seen[r.get("c-ip", "?")][name].append(f"{r.get('date', '')}T{r.get('time', '')} {r.get('sc-status', '?')}")

hits = {ip: s for ip, s in seen.items() if any(k in s for k in STRONG)}
for ip, signs in sorted(hits.items(), key=lambda kv: -len(kv[1])):
    first = min(t for ts in signs.values() for t in ts)
    print(f"{ip:<16} signs={','.join(sorted(signs))}  first={first.split()[0]}  "
          + "  ".join(f"{k}={len(v)}" for k, v in sorted(signs.items())))
sys.exit(1 if hits else 0)
```

An IP with both `signout_bypass` and `dropped_file` was probably successful. A bypass that got a
`401` was blocked, but you should still check the build. A `dropped_file` hit on its own means
someone knew where to look, so check whether the file exists on disk.

The file-write signal is the one that survives log rotation and attackers who never touch the page
again. This Sigma rule covers any script page written into LAYOUTS by the worker or a shell:

```yaml
title: Script Page Written to SharePoint LAYOUTS by the IIS Worker or a Shell
id: 4f3c2a8e-9b1d-4e6a-8c5f-2d7b0a9e6c13
status: experimental
description: |
  Detects a new .aspx, .ashx or .js file in a SharePoint LAYOUTS folder written by w3wp.exe,
  cmd.exe or powershell.exe. In July 2025 ToolShell intrusions dropped spinstall0.aspx there to
  read the server's ASP.NET machine keys. Patches and admins write files through the installer,
  not through these processes.
references:
  - https://www.cisa.gov/news-events/alerts/2025/07/20/update-microsoft-releases-guidance-exploitation-sharepoint-vulnerabilities
  - https://www.microsoft.com/en-us/security/blog/2025/07/22/disrupting-active-exploitation-of-on-premises-sharepoint-vulnerabilities/
author: cyber-cookbook (lab rule)
date: 2026-12-04
tags:
  - attack.persistence
  - attack.t1505.003
logsource:
  category: file_event
  product: windows
detection:
  selection_path:
    TargetFilename|contains|all:
      - '\Web Server Extensions\'
      - '\TEMPLATE\LAYOUTS\'
  selection_ext:
    TargetFilename|endswith:
      - '.aspx'
      - '.ashx'
      - '.js'
  selection_writer:
    Image|endswith:
      - '\w3wp.exe'
      - '\cmd.exe'
      - '\powershell.exe'
      - '\pwsh.exe'
  condition: all of selection_*
falsepositives:
  - Custom solutions deployed by hand with a script instead of a WSP package
level: high
```

On the server itself, this read-only check compares the build, lists recent script files in LAYOUTS,
and prints the clean-up steps. It changes nothing:

```powershell
<# toolshell_check.ps1 - read-only check of one SharePoint server for the July 2025 ToolShell bugs.
   1. Compares the farm build with the first build that fixes CVE-2025-53770/53771.
   2. Lists script files written to LAYOUTS in the last N days, flagging names seen in the attacks.
   3. Prints the machine-key rotation steps; it does not run them.
   Run in an elevated SharePoint Management Shell. -BuildVersion and -LayoutsRoot exist for testing. #>
param(
    [string]$BuildVersion,
    [string]$LayoutsRoot = "$env:CommonProgramFiles\Microsoft Shared\Web Server Extensions",
    [int]$Days = 180
)

if (-not $BuildVersion) {
    Add-PSSnapin Microsoft.SharePoint.PowerShell -ErrorAction Stop
    $BuildVersion = (Get-SPFarm).BuildVersion.ToString()
}
$build = [version]$BuildVersion

# All three products report 16.0.x; the third number tells them apart.
if     ($build.Build -ge 14000) { $product = 'Subscription Edition'; $fixed = [version]'16.0.18526.20508'; $kb = 'KB5002768' }
elseif ($build.Build -ge 10000) { $product = '2019'; $fixed = [version]'16.0.10417.20037'; $kb = 'KB5002754 + KB5002753' }
else                            { $product = '2016'; $fixed = [version]'16.0.5513.1001';   $kb = 'KB5002760 + KB5002759' }

if ($build -ge $fixed) { "[OK]    SharePoint $product build $build has the ToolShell fix ($fixed); later bugs need later updates" }
else                   { "[PATCH] SharePoint $product build $build is below $fixed - install $kb or newer" }
if ($product -ne 'Subscription Edition') { "[EOL]   SharePoint $product left support on 2026-07-14 and gets no more fixes - plan the move" }

$known = '^(spinstall\w*|xxx|3plx|info3)\.aspx$|^debug_dev\.js$'
$since = (Get-Date).AddDays(-$Days)
Get-ChildItem -Path $LayoutsRoot -Recurse -File -Include *.aspx, *.ashx, *.js -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match '\\TEMPLATE\\LAYOUTS\\' -and $_.LastWriteTime -ge $since } |
    Sort-Object LastWriteTime -Descending |
    ForEach-Object {
        $tag = if ($_.Name -match $known) { '[KNOWN-IOC]' } else { '[REVIEW]   ' }
        '{0} {1:u} {2}' -f $tag, $_.LastWriteTime, $_.FullName
    }

@'
If anything above is KNOWN-IOC, or the server was exposed and unpatched in July 2025, treat it as compromised:
  1. Isolate it and collect IIS logs, ULS logs and the file(s) before changing anything.
  2. Remove unknown modules from applicationHost.config / web.config.
  3. Patch, then rotate the machine keys for each web application and restart IIS on EVERY server:
       Set-SPMachineKey    -WebApplication <url>
       Update-SPMachineKey -WebApplication <url>
       iisreset.exe
'@
```

A `KNOWN-IOC` line means isolate first, then rotate keys. A `REVIEW` line needs a comparison with
your custom solutions' deployment dates ([threat hunting](../../40-blue-team/threat-hunting.md),
[detection engineering](../../40-blue-team/detection-engineering-sigma.md)).

## Lab it
SharePoint needs a licensed Windows Server farm, and there's no safe vulnerable build to practise on.
Don't look for exploit code. Practise the hunt and the key rotation.

1. **Make an IIS log.** Write `u_ex250719.log` with the default `#Fields:` header (`date time s-ip
   cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status
   sc-substatus sc-win32-status time-taken`) and normal lines: a signed-in user's `start.aspx`, and a
   signed-in user's ToolPane POST with a real page as the referer.
2. **Plant the attack.** From one IP, the ToolPane POST with `DisplayMode=Edit` and the SignOut
   referer, then a `GET /_layouts/15/spinstall0.aspx`. From a second IP, the same POST answered with
   `401`. From a third, a lone `GET /_layouts/15/debug_dev.js`. From an internal IP, an anonymous
   ToolPane POST with no referer.
3. **Hunt.** `python3 toolshell_iis_hunt.py u_ex250719.log`. The signed-in user and the lone internal
   POST should not appear.
4. **Sweep a fake server.** On a Windows VM, make `...\16\TEMPLATE\LAYOUTS\spinstall0.aspx` and
   `...\LAYOUTS\1033\custom.js` under a test folder, and run `toolshell_check.ps1 -BuildVersion
   16.0.10417.20027 -LayoutsRoot <folder>`. Expect `[PATCH]`, `[EOL]`, one `KNOWN-IOC` and one `REVIEW`.
5. **Practise the rotation on plain IIS.** On a test ASP.NET site, set a machine key in IIS Manager,
   sign in, change the key and run `iisreset`. Old forms-auth cookies and ViewState should now be
   rejected: that is what rotation does to a stolen key.
6. **Expected output** (illustrative, from the synthetic log in step 3):

    ```text
    203.0.113.50     signs=dropped_file,signout_bypass,toolpane_anon  first=2025-07-19T07:28:13  dropped_file=1  signout_bypass=1  toolpane_anon=1
    198.51.100.7     signs=signout_bypass,toolpane_anon  first=2025-07-19T07:31:05  signout_bypass=1  toolpane_anon=1
    192.0.2.99       signs=dropped_file  first=2025-07-19T08:10:40  dropped_file=1
    ```

## Lessons
- Patching closes the hole, but it doesn't evict anyone who already stole secrets through it. Rotate
  keys and credentials as part of the fix ([incident response](../../40-blue-team/incident-response-lifecycle.md)).
- Machine keys, signing keys and session secrets are credentials, and need the same protection and
  rotation ([credential storage](../../20-windows/credential-storage.md)).
- Deserializing data the client controls is code execution waiting for a way in
  ([web deep dives](../../30-red-team/web-deep-dives.md)).
- The "zero-day" turned out to be an n-day against servers that hadn't applied the July 8 patch, and
  Microsoft saw attempts twelve days before its 07-19 alert. Hunt back from before the advisory
  ([threat hunting](../../40-blue-team/threat-hunting.md)).
- Compare [ProxyLogon and ProxyShell](proxylogon-proxyshell.md), the same pattern on on-premises
  Exchange, and [Citrix Bleed](../web-edge/citrix-bleed.md), where stolen sessions also survived the
  patch ([threat intelligence](../../40-blue-team/threat-intelligence.md)).

## Sources
- [Microsoft MSRC: customer guidance for CVE-2025-53770](https://www.microsoft.com/en-us/msrc/blog/2025/07/customer-guidance-for-sharepoint-vulnerability-cve-2025-53770) (2025-07-19, updated): patches, AMSI, key-rotation commands, Defender detections
- [Microsoft Threat Intelligence: disrupting active exploitation of on-premises SharePoint](https://www.microsoft.com/en-us/security/blog/2025/07/22/disrupting-active-exploitation-of-on-premises-sharepoint-vulnerabilities/) (2025-07-22, updated 07-23): actors, dates, Storm-2603 tradecraft, hunting queries
- [CISA alert: exploitation of SharePoint vulnerabilities](https://www.cisa.gov/news-events/alerts/2025/07/20/update-microsoft-releases-guidance-exploitation-sharepoint-vulnerabilities) (2025-07-20, updated to 08-06): indicators, key rotation, EOL versions
- [CISA AR25-218A](https://www.cisa.gov/news-events/analysis-reports/ar25-218a) (2025-08-06): web shells and key-stealing modules, YARA and Sigma
- [Eye Security: SharePoint under siege](https://labs.eye.security/sharepoint-under-siege/) (July 2025, updated 07-29): first waves, request indicators, server counts, n-day correction
- [Palo Alto Unit 42: active exploitation of SharePoint](https://unit42.paloaltonetworks.com/microsoft-sharepoint-cve-2025-49704-cve-2025-49706-cve-2025-53770/): mechanism, ViewState forging, Pwn2Own origin
- [ZDI: Pwn2Own Berlin 2025 day two](https://www.zerodayinitiative.com/blog/2025/5/16/pwn2own-berlin-2025-day-two-results) (2025-05-16): the original chain
- [Check Point Research: before ToolShell, Storm-2603's earlier operations](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/) (2025-07-31): Storm-2603 history
- [MITRE ATT&CK C0058: SharePoint ToolShell Exploitation](https://attack.mitre.org/campaigns/C0058/): techniques
- [CISA: SharePoint hardening after new exploitation](https://www.cisa.gov/news-events/alerts/2026/07/14/cisa-urges-sharepoint-hardening-after-new-exploitations) (2026-07-14): the 2026 bugs
- [Microsoft lifecycle: SharePoint Server 2019](https://learn.microsoft.com/en-us/lifecycle/products/sharepoint-server-2019): end of support
- [NVD: CVE-2025-53770](https://nvd.nist.gov/vuln/detail/CVE-2025-53770): CVSS, CWE and KEV dates
