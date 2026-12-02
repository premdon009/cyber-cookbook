# Shellshock (2014)

| | |
|---|---|
| **Date** | disclosed 24 September 2014; the feature behind it shipped in bash 1.03 in 1989 |
| **CVE / CVSS** | CVE-2014-6271 · CVSS 3.1 **9.8** (NVD); CVSS 2.0 10.0. The incomplete first fix led to CVE-2014-7169 (also 9.8), then CVE-2014-6277, -6278, -7186 and -7187 |
| **CISA KEV** | yes: CVE-2014-6271 and CVE-2014-7169, both added 2022-01-28 |
| **Affected** | GNU Bash through 4.3; anything that passes untrusted data into bash through environment variables (CGI web scripts, DHCP clients, OpenSSH `ForceCommand`) |
| **Bug class** | OS command injection (CWE-78) in how bash imports functions from the environment |
| **Impact** | remote code execution on web servers and appliances with one HTTP header; mass scanning and botnet infections within days |

## Timeline
- **1989-08**: Brian Fox adds function export to bash; it ships in bash 1.03. Bash's maintainer
  and the finder first said it came later, and corrected that in October 2014.
- **2014-09 (mid)**: Stéphane Chazelas reports the bug to Chet Ramey, the bash maintainer. Linux
  distributions are told under embargo.
- **2014-09-24**: public disclosure and the first patch (`bash43-025` and backports). The
  name "Shellshock" spreads the same day.
- **2014-09-24 to 26**: Tavis Ormandy shows the first patch is incomplete: CVE-2014-7169, fixed
  by `bash43-026`.
  Within a few days, Florian Weimer, Todd Sabin and Michał Zalewski find more parser bugs
  (CVE-2014-7186, -7187, -6277, -6278).
- **2014-09-25**: US-CERT publishes alert TA14-268A and lists CGI, DHCP and OpenSSH as exposed paths.
- **2014-09-27**: `bash43-027` adopts Florian Weimer's approach: exported functions get a
  special variable name (`BASH_FUNC_name%%`), so an ordinary variable such as a web header can no
  longer be read as a function. This closes the whole class.
- **2022-01-28**: CISA adds CVE-2014-6271 and CVE-2014-7169 to KEV. Unpatched embedded devices
  were still being attacked years later.

## How it works
Bash can export a shell function to child processes. It did this by putting the function's body
in an environment variable whose value starts with `() {`. When a new bash starts, it scans its
environment; for each variable whose value starts with `() {`, it runs the value through the
parser to define the function.

The bug: the parser didn't stop at the end of the function body. Anything written after the
closing brace was run as a command, straight away, when the shell started. It didn't matter
what the variable was called or whether the script ever used it.

This wouldn't matter if only trusted code set environment variables. But many programs copy
*untrusted* input into the environment and then start a shell:

- **CGI web scripts.** The CGI standard puts request data into variables: `HTTP_USER_AGENT`,
  `HTTP_REFERER`, `HTTP_COOKIE`, every custom header, and `QUERY_STRING`. If the CGI script is a
  bash script, or calls `system()` and `/bin/sh` is bash, one header carrying `() { :; };` followed
  by a command runs that command as the web server's user.
- **DHCP clients.** `dhclient` passes options from the DHCP server to a shell script. A rogue DHCP
  server on the local network could run commands as root on the client.
- **OpenSSH `ForceCommand`.** Restricted accounts (for example Git-only users) could escape the
  forced command through variables that SSH passes on.

```mermaid
flowchart LR
  A[HTTP request<br/>User-Agent: '() { :; }; cmd'] --> W[Apache mod_cgi]
  W -->|copies headers into<br/>HTTP_USER_AGENT etc.| E[(Environment)]
  E --> B[bash starts for the CGI script]
  B -->|imports '() {' as a function,<br/>keeps parsing| X[runs 'cmd' as the<br/>web server user]
  B --> S[then runs the CGI script as normal]
```

The safe test from the advisories prints `vulnerable` only on an unpatched bash; it runs nothing else:

```bash
env 'x=() { :;}; echo vulnerable' 'BASH_FUNC_x()=() { :;}; echo vulnerable' bash -c "echo test"
```

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Recon | Internet-wide scans hitting common CGI paths with the `() {` string in headers | [T1595.002 Vulnerability Scanning](https://attack.mitre.org/techniques/T1595/002/) |
| Initial access | Header injection into CGI scripts on web servers and appliance admin pages | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |
| Execution | Commands run by bash as the web server's user | [T1059.004 Unix Shell](https://attack.mitre.org/techniques/T1059/004/) |
| Tool transfer | Commands fetched bot and miner payloads with `wget` or `curl` | [T1105 Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) |
| Other paths | Rogue DHCP server against clients; `ForceCommand` escape over SSH | [T1210 Exploitation of Remote Services](https://attack.mitre.org/techniques/T1210/) |

## Use case: attacker side
Test only systems you own or are authorised to test; see [ethics & legal](../../ethics-and-legal.md).
For a tester today, Shellshock shows up on old appliances and forgotten CGI paths. What it teaches:

- **Follow the data into the environment.** Any place where a program turns input into
  environment variables and then starts a shell is a candidate: CGI, mail filters, DHCP hooks,
  SSH forced commands.
- **Prove it with a harmless marker.** A command that echoes a unique string is enough for the
  finding. Don't run anything that changes the system.
- **The first patch isn't the last.** CVE-2014-7169 appeared within a day. Re-test after a fix,
  and expect variants when a whole parser is exposed.

## Use case: defender side
- **Signals:** `() {` in a User-Agent, Referer, Cookie or URL; the web server's user (`www-data`,
  `apache`) starting `wget`, `curl`, `nc` or a shell with an odd command line; outbound connections
  from a web server to addresses it never talks to.
- **What the logs miss:** Apache's combined log keeps only the User-Agent and Referer. An
  attack in a custom header or a cookie leaves no trace there. Use a WAF, a reverse proxy that
  logs all headers, or network sensors to see those.
- **Mitigation (2014):** patch bash, and patch again when the next CVE came; then check every
  appliance whose firmware carried its own bash.
- **Mitigation (today):**
  - Don't run CGI through shells. Where a script must start a program, call it directly with
    an argument list, not through `/bin/sh -c`.
  - Make `/bin/sh` a smaller shell (Debian and Ubuntu use `dash`), so `system()` calls don't go
    through bash.
  - Run web servers as unprivileged users with egress filtering, so even a working injection
    can't download anything.
- **Windows:** Windows itself doesn't use bash, but Git for Windows, Cygwin and MSYS2 ship it. So
  can appliances managed from Windows. Find bundled copies with
  `Get-ChildItem C:\ -Recurse -Filter bash.exe -ErrorAction SilentlyContinue | Select-Object FullName, @{n='Version';e={$_.VersionInfo.ProductVersion}}`.

### Detection in practice
A Sigma rule for web server logs. Legitimate clients never send a bash function definition:

```yaml
title: Shellshock Function Definition in a Web Request
id: 9a3d5e71-2c4b-4f08-b6e1-5d7c0a8f3e29
status: experimental
description: |
  A bash function definition "() {" in a User-Agent, Referer or URL is the Shellshock
  (CVE-2014-6271) pattern. Legitimate browsers and clients never send it. Scanners still do,
  so pair this with the server's response code and a host-side check.
references:
  - https://www.cisa.gov/news-events/alerts/2014/09/25/gnu-bourne-again-shell-bash-shellshock-vulnerability-cve-2014-6271
author: cyber-cookbook
date: 2026-12-02
tags:
  - attack.initial-access
  - attack.t1190
  - cve.2014-6271
logsource:
  category: webserver
detection:
  selection:
    - cs-user-agent|contains: '() {'
    - cs-referer|contains: '() {'
    - cs-uri-query|contains:
        - '() {'
        - '()%20%7B'
        - '%28%29%20%7B'
  condition: selection
falsepositives:
  - Authorised vulnerability scans; tag the scanner's source address
level: high
```

Without a SIEM, the same check works on raw Apache or nginx "combined" logs. It prints the
status code, because a `200` on a CGI path matters more than a scanner's `404`:

```bash
#!/bin/bash
# ss_hunt.sh access.log... - Shellshock attempts in Apache/nginx "combined" logs, with the status code.
# A 200 on a CGI path deserves a look at that host; 404s are usually scanners missing.
awk -F'"' '$0 ~ /\(\) *\{|%28%29%20%7B/ {
    split($1, a, " "); split($3, s, " ")
    printf "%s %-15s %s %s ref=%.40s ua=%.40s\n", substr(a[4], 2), a[1], s[1], $2, $4, $6 }' "$@"
```

## Lab it
Vulhub's `bash/CVE-2014-6271` runs Apache with two CGI scripts: `victim.cgi` on bash 4.3 and
`safe.cgi` on a patched bash. Keep it on the isolated [home lab](../../lab/index.md) network.

1. **Check your own shell first** with the safe test under "How it works". A current bash prints
   only `test`.
2. **Start the target** on a lab VM with Docker: from a clone of
   [Vulhub](https://github.com/vulhub/vulhub), `cd bash/CVE-2014-6271`, then
   `docker compose build && docker compose up -d`. It listens on port `8080`.
3. **Send a harmless marker** from Kali, to both scripts:
   `curl -A '() { :; }; echo; echo SHELLSHOCK-TEST' http://<lab-vm>:8080/victim.cgi`, then the
   same request to `/safe.cgi`. Only the vulnerable one prints the marker.
4. **Find it in the logs.** Copy the container's access log out with
   `docker compose logs web > access.log` (or read the log file inside the container), then run
   `./ss_hunt.sh access.log`. Check the Sigma rule with
   `uvx --from sigma-cli sigma check shellshock_web.yml` and convert it for your SIEM
   ([detection engineering](../../40-blue-team/detection-engineering-sigma.md)).
5. **Clean up** with `docker compose down`.
6. **Expected output** (illustrative): both requests carry the pattern, and the `200` on
   `victim.cgi` is the one to investigate:

    ```text
    02/Dec/2026:10:02:11 10.10.10.66     200 GET /victim.cgi HTTP/1.1 ref=- ua=() { :; }; echo; echo SHELLSHOCK-TEST
    02/Dec/2026:10:02:12 10.10.10.66     200 GET /safe.cgi HTTP/1.1 ref=- ua=() { :; }; echo; echo SHELLSHOCK-TEST
    ```

## Lessons
- Data and code must stay apart. A parser that executes what follows a definition is the same
  mistake as SQL and command injection ([OWASP Top 10](../../30-red-team/web-owasp-top10.md)).
- Environment variables are an input channel. Know which programs fill them from the network
  ([processes, systemd & cron](../../10-linux/processes-systemd-cron.md)).
- The first patch for a parser bug is often incomplete. Plan to patch twice, and re-test after
  each one ([Linux hardening](../../10-linux/hardening-cis-lynis.md)).
- A web server's account starting shells or downloaders is a strong signal, whatever the bug
  ([Linux logging with auditd](../../10-linux/logging-journald-auditd.md)).
- Devices with their own firmware (NAS boxes, routers, appliances) stay vulnerable for years;
  track them in your asset list ([threat hunting](../../40-blue-team/threat-hunting.md)).

## Sources
- [CISA alert TA14-268A: GNU Bourne-Again Shell (Bash) "Shellshock" Vulnerability](https://www.cisa.gov/news-events/alerts/2014/09/25/gnu-bourne-again-shell-bash-shellshock-vulnerability-cve-2014-6271): affected versions, the six CVEs and the exposed paths (CGI, DHCP, `ForceCommand`)
- [Red Hat: Bash code injection vulnerability via specially crafted environment variables](https://access.redhat.com/articles/1200223): the safe test command, affected packages and the `BASH_FUNC_` fix
- [oss-security: CVE-2014-6271 pre-disclosure notice](https://seclists.org/oss-sec/2014/q3/650) (Florian Weimer, September 2014): the CGI attack path and where the `() {` string can appear
- [oss-security: Shellshock timeline](https://seclists.org/oss-sec/2014/q4/93) (Stéphane Chazelas, October 2014): the 1989 bash 1.03 changelog entries
- [NVD: CVE-2014-6271](https://nvd.nist.gov/vuln/detail/CVE-2014-6271), [NVD: CVE-2014-7169](https://nvd.nist.gov/vuln/detail/CVE-2014-7169) and the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
