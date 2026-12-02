# Equifax and Apache Struts 2 (2017)

| | |
|---|---|
| **Date** | Struts flaw disclosed and patched 7 March 2017; Equifax breached 13 May – 30 July 2017; announced 7 September 2017 |
| **CVE / CVSS** | CVE-2017-5638 (Apache bulletin S2-045) · CVSS 3.1 **9.8** (NVD); CVSS 2.0 10.0 |
| **CISA KEV** | yes, added 2021-11-03 |
| **Affected** | Apache Struts 2.3.5–2.3.31 and 2.5–2.5.10 (fixed in 2.3.32 and 2.5.10.1); at Equifax, the ACIS online dispute portal |
| **Bug class** | improper handling of exceptional conditions (CWE-755): the Jakarta multipart parser evaluated an attacker's `Content-Type` header as an OGNL expression |
| **Impact** | personal data of about 145.5 million US consumers (GAO; the FTC later said about 147 million), plus nearly 1 million outside the US; a settlement of at least $575 million |

## Timeline
- **2017-03-07**: the Apache Struts team discloses S2-045 and releases the fix. The flaw was
  reported by Nike Zheng. Exploit details spread online the same day.
- **2017-03-08**: US-CERT alerts Equifax. On **03-09** Equifax's vulnerability team emails the
  alert to over 400 staff, asking for a patch within 48 hours. The mailing list is out of date,
  and the alert doesn't reach the people responsible for the ACIS dispute portal.
- **2017-03-10**: unknown scanners find the unpatched portal and confirm they can run commands.
  GAO reports that no data was taken at this point.
- **2017-03-15**: Equifax's own scan for the flaw doesn't find it on any internet-facing system.
- **2017-05-13**: attackers get in through the same flaw, drop web shells and start the 76-day
  intrusion.
- **2017-07-29**: Equifax replaces an expired certificate on the device that inspected the
  portal's encrypted traffic, sees suspicious traffic at once, and blocks the IP addresses.
- **2017-07-30**: more suspicious traffic; the portal is taken offline. On **08-02** Equifax
  hires Mandiant and tells the FBI.
- **2017-09-07**: public announcement.
- **2018-08 / 2018-12**: GAO report GAO-18-559, and the House Oversight Committee majority staff report.
- **2019-07-22**: settlement with the FTC, CFPB and 50 states and territories: at least $575
  million, up to $700 million.
- **2020-02-10**: the US Justice Department indicts four members of China's PLA 54th Research
  Institute for the breach.

## How it works
**The bug.** Struts 2 is a Java web framework. When a request uploads a file, Struts picks a
multipart parser; the default, Jakarta, is based on Apache Commons FileUpload. If the request's
`Content-Type` header was invalid, the parser built an error message from the header and passed
it to a function that *evaluated* OGNL (Object-Graph Navigation Language) expressions inside it.
An attacker put an OGNL expression in the `Content-Type` header. Struts ran it with the web
server's rights, and the expression could start any operating system command. One HTTP request
was enough; no login was needed, and the app didn't have to offer an upload form.

**The breach.** The House report, based on Mandiant's briefing, describes the steps:

- **Foothold:** the attackers exploited the flaw on ACIS's two application servers and
  installed about **30 different web shells**.
- **Credentials:** on a mounted file share, they found a configuration file with application
  usernames and passwords in plain text.
- **Movement:** ACIS needed only 3 databases, but the network wasn't segmented, so the
  credentials reached **48 unrelated databases**.
- **Search and collection:** about **9,000 queries**; 265 returned personal data. The attackers
  wrote the results to files, compressed them into a web-reachable folder and pulled them out
  with `wget` and the web shells, in small pieces over encrypted connections.
- **Blind spot:** the device that should have inspected this traffic had an expired certificate.
  GAO says it had expired about 10 months earlier; the House report says 19 months. Either way,
  nothing was inspected during the whole breach.

```mermaid
flowchart LR
  A[Attacker] -->|"HTTP request, OGNL in Content-Type"| B[ACIS app server: Struts 2.3.x]
  B -->|"command runs as the app user"| C[~30 web shells]
  C --> D[Mounted share: config file with plain-text DB credentials]
  D --> E[48 unrelated databases, ~9,000 queries]
  E --> F[Compressed results in a web folder]
  F -->|"wget / web shell over HTTPS, small pieces"| A
  G[TLS inspection device: expired certificate] -. "saw nothing for 76 days" .- F
```

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Recon | Scans for unpatched Struts within days of disclosure | [T1595.002 Vulnerability Scanning](https://attack.mitre.org/techniques/T1595/002/) |
| Initial access | OGNL in the `Content-Type` header of a request to ACIS | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |
| Persistence | About 30 web shells on the application servers | [T1505.003 Web Shell](https://attack.mitre.org/techniques/T1505/003/) |
| Credential access | Plain-text DB credentials in a config file on a mounted share | [T1552.001 Credentials In Files](https://attack.mitre.org/techniques/T1552/001/) |
| Lateral movement | The app's own accounts used on 48 other databases | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) |
| Collection | Metadata queries, then data queries | [T1213 Data from Information Repositories](https://attack.mitre.org/techniques/T1213/) |
| Staging | Results compressed into a web-reachable folder | [T1560.001 Archive via Utility](https://attack.mitre.org/techniques/T1560/001/), [T1074.001 Local Data Staging](https://attack.mitre.org/techniques/T1074/001/) |
| Exfiltration | Small pieces over HTTPS through the web shells | [T1041 Exfiltration Over C2 Channel](https://attack.mitre.org/techniques/T1041/), [T1030 Data Transfer Size Limits](https://attack.mitre.org/techniques/T1030/), [T1573 Encrypted Channel](https://attack.mitre.org/techniques/T1573/) |

## Use case: attacker side
Test only systems you own or are authorised to test; see [ethics & legal](../../ethics-and-legal.md).
Points that carry over to pentests:

- **Fingerprint, then confirm safely.** `.action` and `.do` URLs, Struts error pages and
  `struts2-core` versions in exposed files point at Struts. Scanners such as Nuclei and Nessus
  have checks that confirm the flaw with a harmless calculation instead of a command. Use those,
  with the client's written agreement, rather than public exploit scripts.
- **Report the whole chain.** At Equifax the patch gap was the door, but plain-text credentials,
  no segmentation and blind monitoring turned one server into 48 databases. A good report scores
  each finding and shows how they combine ([reporting](../../30-red-team/reporting.md)).
- **Don't drop real web shells** on client systems. If proof of code execution is in scope,
  agree on a harmless marker (a file with a known name, or the output of `id`) and remove it.

## Use case: defender side
- **Signals:**
  - an application server's Java process starting `sh`, `bash`, `curl`, `wget` or `whoami`;
  - new `.jsp` files in the web app's folders outside a deployment;
  - `Content-Type` headers containing `%{` or `${`, in WAF or reverse-proxy logs (web servers
    don't usually log this header);
  - app accounts querying databases they've never used, and many metadata queries;
  - large or steady HTTPS uploads from a server that normally only answers requests.
- **Mitigation:**
  - Know where every library runs. A software bill of materials (SBOM) or a container scanner
    such as Trivy answers "where do we run Struts 2.3.x?" in minutes; Equifax's mailing list
    and scan didn't.
  - Patch internet-facing systems first, and check that the patch landed.
  - Until you can patch, use the S2-045 workaround: a servlet filter that rejects bad
    `Content-Type` values, or a WAF rule for OGNL in headers.
  - Keep secrets out of config files: use a vault, encrypt sensitive data at rest, segment
    databases by application, and check that monitoring keeps working: expiring certificates
    on inspection devices need an owner and an alert.
- **On Windows:** Struts often runs on Tomcat on Windows. The same signal is Sysmon Event ID 1
  with `ParentImage` ending in `\java.exe` (or `\tomcat9.exe`) and `Image` ending in `\cmd.exe`,
  `\powershell.exe` or `\certutil.exe` ([Sysmon](../../20-windows/sysmon.md)).

### Detection in practice
Exploits for S2-045 vary, but every successful one makes Java start a program. This Sigma rule
for Linux process events (Sysmon for Linux, or an EDR feeding a SIEM) catches that:

```yaml
title: Java Application Server Spawns a Shell or Download Tool
id: 6b203fac-235a-472c-a872-42c0bc2ff581
status: experimental
description: Detects a Java process (Tomcat, JBoss or a Struts app) starting a shell, a recon
  command or a download tool, which is what remote code execution such as Struts S2-045
  (CVE-2017-5638) or a JSP web shell looks like on the host.
references:
  - https://cwiki.apache.org/confluence/display/WW/S2-045
author: Cyber Cookbook
date: 2026-12-02
tags:
  - attack.initial-access
  - attack.t1190
  - attack.persistence
  - attack.t1505.003
  - attack.execution
  - attack.t1059.004
  - cve.2017-5638
logsource:
  product: linux
  category: process_creation
detection:
  selection_parent:
    ParentImage|endswith: '/java'
  selection_child:
    Image|endswith: ['/sh', '/bash', '/dash', '/id', '/whoami', '/uname',
                     '/wget', '/curl', '/nc', '/ncat', '/perl', '/python3']
  condition: all of selection_*
falsepositives:
  - Applications that shell out by design (report generators, image converters); baseline each server
level: high
```

Without a process-event feed, this script checks the live process tree, for example from cron:

```bash
#!/bin/bash
# java_children.sh - list shells and download tools whose parent is a Java process.
# Usage: ./java_children.sh [parent-regex]   (default: java). Run as root.
PARENT_RE="${1:-java}"
CHILD_RE='^(sh|bash|dash|id|whoami|uname|wget|curl|nc|ncat|perl|python3)$'
echo "== children of /$PARENT_RE/ that look like shells or tools"
ps -eo pid=,ppid=,user=,comm= | awk -v pre="^($PARENT_RE)\$" -v cre="$CHILD_RE" '
  { comm[$1] = $4; ppid[$1] = $2; user[$1] = $3 }
  END { for (p in comm) { pp = ppid[p]
          if (comm[p] ~ cre && (pp in comm) && comm[pp] ~ pre)
            printf "  pid %s (%s) user %s <- parent pid %s (%s)\n", p, comm[p], user[p], pp, comm[pp] } }'
```

## Lab it
You find the vulnerable library, then reproduce what exploitation leaves on the host with a
harmless stand-in. You don't send an exploit. Use the [home lab](../../lab/index.md) Docker host.

1. **Run the target.** From a clone of Vulhub, `cd struts2/s2-045 && docker compose up -d`.
   It runs Struts 2.3.30 on port 8080. Find the library:
   `docker compose exec struts2 sh -c 'find / -name "struts2-core-*.jar" 2>/dev/null'`.
2. **Find it the way inventory should.** `trivy image vulhub/struts2:2.3.30` lists the Java
   libraries in the image; look for CVE-2017-5638 against `struts2-core`. This is the check that
   would have found ACIS ([Docker security](../../60-cloud-containers/docker-security.md)).
3. **Simulate the process tree.** On a lab VM with a JDK, start `jshell` and run
   `new ProcessBuilder("sh", "-c", "sleep 60").start()`. Java now has a shell child, the same
   shape an S2-045 command or a web shell produces.
4. **Detect it.** Within the minute, run `sudo ./java_children.sh` in another terminal. Then run
   `sigma check java_spawns_shell.yml` and convert the rule for your SIEM.
5. **Simulate a web shell for FIM.** In the container, `touch` an empty `labtest.jsp` in the
   Tomcat `webapps` folder, then list JSP files newer than the server config:
   `find / -path '*webapps*' -name '*.jsp' -newer /usr/local/tomcat/conf/server.xml 2>/dev/null`.
   Mandiant said file integrity monitoring would have caught the 30 web shells.
6. **Clean up** with `docker compose down`. **Expected output** of step 4 (illustrative):

    ```text
    == children of /java/ that look like shells or tools
      pid 4182 (sh) user labuser <- parent pid 4120 (java)
    ```

## Lessons
- You can't patch what you don't know you run. Keep a software inventory that reaches into
  application libraries; A03:2025 *Software Supply Chain Failures* covers this
  ([OWASP Top 10](../../30-red-team/web-owasp-top10.md)).
- Monitoring that silently stops is worse than none, because everyone assumes it works. Alert on
  the health of sensors and inspection devices ([Zeek & Suricata](../../40-blue-team/nsm-zeek-suricata.md)).
- Web shells and Java-spawns-a-shell events are high-value hunts on any internet-facing app
  server ([threat hunting](../../40-blue-team/threat-hunting.md)).
- Plain-text credentials in config files are among the first things an attacker looks for after a
  foothold ([enumeration after a foothold](../../10-linux/enumeration-after-foothold.md)).
- Segmentation decides how far one compromised server reaches: 3 databases needed, 48 reachable
  ([firewalling](../../10-linux/firewalling-nftables-ufw.md)).

## Sources
- [Apache Struts security bulletin S2-045](https://cwiki.apache.org/confluence/display/WW/S2-045): affected and fixed versions, the cause, the reporter and the workaround
- [GAO-18-559, *Data Protection: Actions Taken by Equifax and Federal Agencies in Response to the 2017 Breach*](https://www.gao.gov/products/gao-18-559) (August 2018): the 10 March scan, 13 May start, 9,000 queries, 48 databases, the expired certificate (about 10 months) and 145.5 million consumers
- [House Committee on Oversight and Government Reform, *The Equifax Data Breach*](https://oversight.house.gov/wp-content/uploads/2018/12/Equifax-Report.pdf) (majority staff report, December 2018): the timeline, 30 web shells, credentials on a file share, 265 queries with personal data, `wget` exfiltration and the 19-month certificate figure
- [FTC: Equifax to pay $575 million as part of settlement](https://web.archive.org/web/20261124040204/https://www.ftc.gov/news-events/news/press-releases/2019/07/equifax-pay-575-million-part-settlement-ftc-cfpb-states-related-2017-data-breach) (22 July 2019; archived copy, as ftc.gov blocks automated link checks)
- [US DOJ: Chinese military personnel charged with computer fraud, economic espionage and wire fraud for hacking into Equifax](https://www.justice.gov/archives/opa/pr/chinese-military-personnel-charged-computer-fraud-economic-espionage-and-wire-fraud-hacking) (10 February 2020)
- [NVD: CVE-2017-5638](https://nvd.nist.gov/vuln/detail/CVE-2017-5638) and the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
