# Citrix Bleed: stealing logged-in sessions from the VPN gateway (CVE-2023-4966, 2023)

| | |
|---|---|
| **Date** | exploited as a zero-day from late August 2023; Citrix bulletin and fixed builds 2023-10-10; exploitation confirmed 2023-10-17; public write-up 2023-10-24/25 |
| **CVE / CVSS** | [CVE-2023-4966](https://nvd.nist.gov/vuln/detail/CVE-2023-4966): Citrix (CNA) scores it CVSS 3.1 **9.4** (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L`), NVD **7.5** (`C:H/I:N/A:N`); buffer over-read, CWE-119 |
| **CISA KEV** | yes, added 2023-10-18 (due 2023-11-08), known ransomware-campaign use |
| **Affected** | NetScaler ADC and NetScaler Gateway 14.1 before 14.1-8.50, 13.1 before 13.1-49.15, 13.0 before 13.0-92.19, 13.1-FIPS before 13.1-37.164, 12.1-FIPS/NDcPP before 12.1-55.300; 12.1 was end-of-life with no fix. Only appliances set up as a Gateway (VPN, ICA Proxy, CVPN, RDP Proxy) or AAA virtual server |
| **Bug class** | unauthenticated out-of-bounds read: the response length came from `snprintf`'s return value, not from what was written |
| **Impact** | theft of valid session tokens, so attackers took over logged-in VPN and Citrix sessions **without a password or MFA**; used by espionage clusters and by LockBit 3.0 affiliates (Boeing's distribution unit among them) |

## Timeline
- **2023-08 (late)**: Mandiant later finds zero-day exploitation going back to late August.
- **2023-10-10**: Citrix publishes bulletin CTX579459 and fixed builds, with no workaround
  ("mitigating factors: none").
- **2023-10-17**: Citrix says exploitation has been seen; Mandiant publishes remediation guidance,
  warning that stolen sessions survive the patch.
- **2023-10-18**: CISA adds CVE-2023-4966 to KEV.
- **2023-10-24/25**: Assetnote (now Searchlight Cyber) publishes the root cause from a patch diff,
  with a proof of concept. Citrix later said exploitation had been "targeted and limited" until
  then; Shadowserver saw it jump from 2023-10-25.
- **2023-10-31**: Mandiant publishes hunting guidance for four separate clusters using the bug.
- **2023-11**: ransomware incidents follow. CISA, the FBI, MS-ISAC and ACSC publish AA23-325A
  (2023-11-21) on LockBit 3.0 affiliates exploiting Citrix Bleed, with Boeing contributing.
  Press reports also link it to the ICBC Financial Services ransomware attack (2023-11-08; the link
  is researchers' inference, ICBC never confirmed it) and the Comcast Xfinity breach (intrusion
  2023-10-16 to 10-19, disclosed 2023-12-18, about 35.9 million people per its Maine filing as
  reported).
- **2025-06-17**: "Citrix Bleed 2", CVE-2025-5777: a different bug (an uninitialised variable in the
  login handler) with the same effect, leaking memory on the same Gateway/AAA configurations (CNA
  CVSS 4.0 9.3, NVD 7.5). Citrix found no link to the 2023 bug. CISA adds it to KEV on 2025-07-10
  with a one-day deadline; Amazon later reported seeing it exploited before disclosure.
- **2026**: more NetScaler memory over-reads, this time in the SAML identity-provider code:
  CVE-2026-3055 (KEV 2026-03-30) and CVE-2026-8451 (2026-06). The bug class keeps coming back.

## How it works
NetScaler Gateway is the front door to a company's VPN and Citrix desktops. Once a user logs in,
with password and MFA, the appliance hands their browser a session token (the `NSC_AAAC` cookie).
Whoever presents that token *is* that user until the session ends.

1. **An unauthenticated page that echoes input.** The appliance serves an OpenID Connect discovery
   document at `/oauth/idp/.well-known/openid-configuration` (and a relying-party twin under
   `/oauth/rp/`). To build it, the code writes the request's `Host` header, six times over, into a
   fixed 128 KB buffer with `snprintf`.
2. **The length bug.** `snprintf` returns how long the output *would* have been, not how much it
   actually wrote. The code used that return value as the number of bytes to send. With a huge
   `Host` header, the claimed length runs past the end of the buffer, and the appliance sends back
   whatever memory follows it (Searchlight's example response was about 147 KB).
3. **What's in that memory.** The buffer is reused, so the bytes after it hold leftovers from other
   requests, often other users' session tokens.
4. **Replay the token.** The attacker sets the stolen value as their own session cookie. The token
   was issued *after* MFA, so there's no prompt: the attacker is simply logged in as that user.
5. **Patching doesn't log them out.** Tokens stolen before the patch stay valid until the session
   ends. Mandiant and Citrix told customers to kill all sessions after upgrading.

```mermaid
flowchart LR
  A[GET discovery page<br/>with huge Host header] --> B[snprintf length bug<br/>over-reads buffer]
  B --> C[Response leaks memory:<br/>other users' session tokens]
  C --> D[Replay token as cookie<br/>no password, no MFA]
  D --> E[VPN / Citrix desktop<br/>as that user]
  E --> F[AD recon, credential theft,<br/>RDP, RMM tools]
  F --> G[Data theft or<br/>LockBit ransomware]
```

The request to the discovery page isn't logged by the appliance itself, so the first sign is often a
session showing up from somewhere it shouldn't.

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Exploit | Over-read on the internet-facing gateway | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |
| Steal session | Session tokens read from leaked memory | [T1539 Steal Web Session Cookie](https://attack.mitre.org/techniques/T1539/) |
| Replay session | Token used as the attacker's own cookie, skipping MFA | [T1550.004 Web Session Cookie](https://attack.mitre.org/techniques/T1550/004/), [T1133 External Remote Services](https://attack.mitre.org/techniques/T1133/) |
| Credential access | Mimikatz and LSASS dumping on reached hosts | [T1003.001 LSASS Memory](https://attack.mitre.org/techniques/T1003/001/) |
| Move and persist | RDP, then AnyDesk, Atera, Splashtop and other remote-access tools | [T1021.001 RDP](https://attack.mitre.org/techniques/T1021/001/), [T1219 Remote Access Tools](https://attack.mitre.org/techniques/T1219/) |
| Stage | 7-Zip split archives, encoded with `certutil` (Mandiant) | [T1560.001 Archive via Utility](https://attack.mitre.org/techniques/T1560/001/) |
| Impact | LockBit 3.0 encryption and extortion | [T1486 Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/) |

Mandiant saw the stolen sessions used from commercial VPN providers' IPs and from previously
compromised third-party devices. CISA's AA23-325A also maps the session replay to [T1556.006 Multi-Factor Authentication](https://attack.mitre.org/techniques/T1556/006/);
the cookbook uses T1550.004 because nothing about the MFA process was changed, it was simply
skipped.

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). Exploiting someone else's gateway is a crime, and a
public proof of concept doesn't change that; this is about what an authorised test of a remote-access
front door should cover.

- **Version and exposure first.** Edge appliances are fingerprinted from their login pages; know
  which build is exposed and whether Gateway/AAA is enabled ([scanning](../../30-red-team/scanning-enumeration.md)).
- **Does a stolen session work from anywhere?** Test whether the gateway binds a session to the
  client's IP or device, and how long an idle session lives. That's what decides whether a leak like
  this is a full takeover ([web deep dives](../../30-red-team/web-deep-dives.md)).
- **Where MFA ends.** MFA protects the login, not the cookie issued afterwards. Report the session
  lifetime and re-authentication rules alongside the MFA finding ([password attacks](../../30-red-team/password-attacks.md)).
- **What's behind the gateway.** Flat access from VPN to domain controllers and file shares is what
  turned a session hijack into ransomware ([AD attack paths](../../30-red-team/ad-attack-paths.md)).

## Use case: defender side
- **Signals:**
  - upstream WAF or proxy logs: `GET /oauth/idp/.well-known/openid-configuration` with a very long
    `Host` header or an unusually large response; a 200 from that path to an unknown source;
  - NetScaler `ns.log`: VPN sessions whose `Client_ip` (where the session was created) differs from
    `Source` (where it's being used); one source IP using several accounts within hours;
  - Citrix VDA hosts: the connecting client's name and IP in the registry, with Windows logons
    (event IDs 4624, and 21, 23, 24, 25 in the TerminalServices logs) to tie sessions to hosts;
  - after access: `net group "domain admins" /domain`, network scanners, LSASS dumping, new
    AnyDesk/Atera/Splashtop services, scheduled tasks you didn't create.
- **Ready-made content:** SigmaHQ `rules-emerging-threats/2023/Exploits/CVE-2023-4966/` has webserver
  and proxy rules for the discovery path, with a stricter pair that also requires a 150+ character
  `Host`; CISA's AA23-325A ships IOCs and YARA for the LockBit stage.
- **Mitigation:**
  - upgrade to the fixed builds and replace end-of-life 12.1;
  - **then kill every session**, because stolen tokens outlive the patch. Citrix's list is
    `kill icaconnection -all`, `kill rdp connection -all`, `kill pcoipConnection -all`,
    `kill aaa session -all` and `clear lb persistentSessions` (Mandiant's guide gives the last with a
    `<vServer>` argument); CISA's KEV entry makes killing sessions part of the required action;
  - rotate credentials for accounts reachable through the gateway, and look for backdoors added
    before the patch;
  - forward `ns.log` to your SIEM (on-box rotation keeps very little), and put a WAF or proxy that
    logs the `Host` header in front of the appliance;
  - shorter session lifetimes and device-posture checks limit what a stolen cookie buys.
- **On Windows:** the attacker lands on Windows behind the gateway, so the Windows logs are where the
  rest of the intrusion shows. Mandiant's VDA registry hunt is in the next section; see
  [event logs](../../20-windows/event-logs.md) and [lateral movement](../../20-windows/lateral-movement.md).

### Detection in practice
The appliance won't log the exploit request, but it does log each VPN connection, including both the
IP that created the session and the IP using it. This script reads `ns.log` (plain or `.gz`):

```python
"""nslog_session_hunt.py - look for reused NetScaler VPN sessions in ns.log (Citrix Bleed hunting).
Each SSLVPN TCPCONNSTAT line records the IP that created the session (Client_ip) and the IP of the
connection being logged (Source). A stolen session token replayed from elsewhere shows up as a
mismatch. Wi-Fi/mobile changes do too, so the script also lists source IPs that touched several
users, which a roaming laptop doesn't do. IPv4 only. Usage: python3 nslog_session_hunt.py ns.log*"""
import gzip
import re
import sys
from collections import defaultdict

FIELD = re.compile(r"\b(User|Client_ip|Source)\s+([^\s:-][^\s:]*)")

def lines(path):
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as f:
        yield from f

mismatch = defaultdict(set)            # (user, client_ip) -> {source ips}
users_per_source = defaultdict(set)    # source ip -> {users}
for path in sys.argv[1:]:
    for line in lines(path):
        if "SSLVPN TCPCONNSTAT" not in line:
            continue
        f = dict(FIELD.findall(line))
        if not {"User", "Client_ip", "Source"} <= f.keys():
            continue
        users_per_source[f["Source"]].add(f["User"])
        if f["Client_ip"] != f["Source"]:
            mismatch[(f["User"], f["Client_ip"])].add(f["Source"])

for (user, client), sources in sorted(mismatch.items()):
    print(f"MISMATCH  user={user:<10} session_from={client:<15} used_from={','.join(sorted(sources))}")
for src, users in sorted(users_per_source.items()):
    if len(users) > 1:
        print(f"MULTIUSER source={src:<15} users={','.join(sorted(users))}")
sys.exit(1 if mismatch else 0)
```

A single mismatch is often someone moving from office Wi-Fi to a phone hotspot; check the ASN and
country of both IPs. One `Source` holding sessions for several users is the stronger sign. If your
WAF or proxy logs the `Host` header, this Sigma rule catches the probe itself:

```yaml
title: Citrix Bleed (CVE-2023-4966) Probe - Oversized Host Header on OpenID Discovery Path
id: 0cfca331-a827-4b6b-a1a6-e69a6b99fb27
status: experimental
description: |
    A GET to NetScaler's OpenID Connect discovery document with a Host header of 150 or more
    characters. Normal clients send a short host name; a very long one is how the CVE-2023-4966
    memory over-read is triggered. Needs web or WAF logs that record the Host header in front
    of the appliance, because NetScaler does not log this request itself.
references:
    - https://www.slcyber.io/research/citrix-bleed-leaking-session-tokens-with-cve-2023-4966
    - https://cloud.google.com/blog/topics/threat-intelligence/session-hijacking-citrix-cve-2023-4966
author: cyber-cookbook
date: 2026-12-04
tags:
    - attack.initial-access
    - attack.t1190
    - cve.2023-4966
logsource:
    category: webserver
detection:
    selection:
        cs-method: 'GET'
        cs-uri-stem|contains: '/oauth/idp/.well-known/openid-configuration'
        cs-host|re: '.{150}'
    condition: selection
falsepositives:
    - Vulnerability scanners checking for the flaw (still worth knowing about)
level: high
```

On the Citrix desktops behind the gateway, each brokered session leaves the client's host name and
IP in the registry. A read-only listing:

```powershell
# vda_session_evidence.ps1 - read-only: list the client each Citrix VDA session was brokered for.
# A Citrix VDA records the connecting client's host name, local IP and the user's SID under
# HKLM\SOFTWARE\Policies\Citrix\<session #>\Evidence (Mandiant, Citrix Bleed hunting). Compare
# them with suspect ns.log sessions; a default "DESKTOP-xxxxxxx" name your fleet doesn't use is a lead.
param(
  [string[]]$Roots = @('HKLM:\SOFTWARE\Policies\Citrix', 'HKLM:\SOFTWARE\WOW6432Node\Policies\Citrix'),
  [string]$DefaultNamePattern = '^DESKTOP-[A-Z0-9]{7,8}$'
)
foreach ($root in $Roots) {
  foreach ($ev in Get-ChildItem -Path $root -ErrorAction SilentlyContinue |
                  ForEach-Object { Join-Path $_.PSPath 'Evidence' } | Where-Object { Test-Path $_ }) {
    $p = Get-ItemProperty -Path $ev
    $flag = if ($p.ClientName -match $DefaultNamePattern) { 'DEFAULT-NAME' } else { 'ok' }
    $sid = $p.BrokeringUserSid
    $user = try { (New-Object Security.Principal.SecurityIdentifier $sid).Translate([Security.Principal.NTAccount]).Value } catch { $sid }
    '{0,-12} session={1,-4} client={2,-18} client_ip={3,-15} user={4}' -f $flag, (Split-Path (Split-Path $ev) -Leaf), $p.ClientName, $p.ClientIP, $user
  }
}
```

## Lab it
There's no safe, free lab for the bug itself: NetScaler is a commercial appliance and there's no
Vulhub image. A public proof of concept exists; don't run it against anything you don't own. Practise
the detection side instead.

1. **Scope check.** From Citrix's bulletin, write down the three things that decide exposure: build
   number, whether Gateway or AAA is configured, and whether the build is end-of-life.
2. **Session hunt.** Write a small `ns.log` with `SSLVPN TCPCONNSTAT` lines in the format from
   Mandiant's post: two normal sessions, one user whose `Source` differs slightly (a hotspot), and one
   outside IP used by two users. Run `python3 nslog_session_hunt.py ns.log`.
3. **Probe rule.** Save the Sigma rule and run `uvx --from sigma-cli sigma check` on it. Then write two
   WAF log lines for the discovery path, one with a normal host and one with 200 `a` characters, and
   check which one the `.{150}` regex matches.
4. **VDA evidence.** On a Windows VM, create `HKCU:\Software\LabCitrix\Policies\Citrix\1\Evidence` and
   `...\2\Evidence` with `ClientName`, `ClientIP` and `BrokeringUserSid` values (one named
   `DESKTOP-1ABC2DE`), then run `vda_session_evidence.ps1 -Roots 'HKCU:\Software\LabCitrix\Policies\Citrix'`.
5. **Tabletop the fix.** Write the change plan: upgrade, kill sessions, rotate credentials, hunt.
   Decide what you'd collect first (ns.log, core dumps) before anything is rebooted.
6. **Expected output** (illustrative, from the synthetic data):

    ```text
    MISMATCH  user=alice      session_from=198.51.100.10   used_from=192.0.2.66
    MISMATCH  user=bob        session_from=203.0.113.20    used_from=192.0.2.66
    MISMATCH  user=carol      session_from=198.51.100.77   used_from=198.51.100.78
    MULTIUSER source=192.0.2.66      users=alice,bob
    DEFAULT-NAME session=2    client=DESKTOP-1ABC2DE    client_ip=10.0.2.15       user=LAB\student
    ```

## Lessons
- MFA protects the login, not the session; a stolen token skips it. Bind sessions to the device, keep
  them short, and watch for reuse ([identity attacks](../../20-windows/ad-attacks.md)).
- A patch closes the hole but doesn't evict anyone already inside: kill sessions and rotate
  credentials as part of the fix ([incident response](../../40-blue-team/incident-response-lifecycle.md)).
- Edge appliances log too little by default; forward their logs and put something that logs requests
  in front of them ([log sources](../../40-blue-team/log-sources.md)).
- Memory leaks in the same appliance kept coming back — [Citrix Bleed 2 (CVE-2025-5777)](citrix-bleed-2.md)
  in 2025 — each through a different bug; hunt for the behaviour (session reuse), not just one CVE's
  indicator ([threat hunting](../../40-blue-team/threat-hunting.md)).
- Compare [Ivanti Connect Secure](ivanti-connect-secure.md), another VPN appliance exploited before a patch existed,
  and [Snowflake](../identity-cloud/snowflake.md), where valid credentials rather than a bug opened the door.

## Sources
- [Citrix CTX579459: NetScaler security bulletin for CVE-2023-4966 and CVE-2023-4967](https://support.citrix.com/external/article?articleUrl=CTX579459-netscaler-adc-and-netscaler-gateway-security-bulletin-for-cve20234966-and-cve20234967&language=en_US) (2023-10-10, revised 2023-10-17): affected builds, configurations
- [NetScaler blog: CVE-2023-4966 security update](https://www.netscaler.com/blog/news/cve-2023-4966-critical-security-update-now-available-for-netscaler-adc-and-netscaler-gateway/) (2023-10-23): late-August zero-day, session-kill commands
- [NetScaler blog: investigation recommendations](https://www.netscaler.com/blog/news/netscaler-investigation-recommendations-for-cve-2023-4966/) (2023-11-20): TCPCONNSTAT hunting, core dumps, exploitation surge
- [Mandiant: remediation for CVE-2023-4966](https://cloud.google.com/blog/topics/threat-intelligence/remediation-netscaler-adc-gateway-cve-2023-4966) (2023-10-17): late-August zero-day, sessions persist after patching
- [Mandiant: session hijacking via CVE-2023-4966](https://cloud.google.com/blog/topics/threat-intelligence/session-hijacking-citrix-cve-2023-4966) (2023-10-31): ns.log and VDA hunting, post-exploitation tools
- [Mandiant remediation guide (PDF)](https://services.google.com/fh/files/misc/citrix-netscaler-adc-gateway-cve-2023-4966-remediation.pdf): session-kill commands, credential rotation
- [Searchlight Cyber (Assetnote): Citrix Bleed root cause](https://www.slcyber.io/research/citrix-bleed-leaking-session-tokens-with-cve-2023-4966) (2023-10-24): the `snprintf` bug, token replay
- [CISA/FBI AA23-325A: LockBit 3.0 exploits Citrix Bleed](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-325a) (2023-11-21): affiliate TTPs, IOCs, Boeing
- [Rapid7: exploitation of CVE-2023-4966](https://www.rapid7.com/blog/post/2023/10/25/etr-cve-2023-4966-exploitation-of-citrix-netscaler-information-disclosure-vulnerability/) (2023-10-25): timeline, session-kill advice
- [Citrix CTX693420: bulletin for CVE-2025-5777 and CVE-2025-5349](https://support.citrix.com/external/article/CTX693420) (2025-06-17): Citrix Bleed 2 fixed builds
- [watchTowr: CitrixBleed 2 analysis](https://labs.watchtowr.com/how-much-more-must-we-bleed-citrix-netscaler-memory-disclosure-citrixbleed-2-cve-2025-5777/) (2025-07-04): the 2025 root cause
- [AWS: APT exploiting Cisco and Citrix zero-days](https://aws.amazon.com/blogs/security/amazon-discovers-apt-exploiting-cisco-and-citrix-zero-days/) (2025-11-12): CVE-2025-5777 exploited before disclosure
- [NVD: CVE-2025-5777](https://nvd.nist.gov/vuln/detail/CVE-2025-5777): Citrix Bleed 2 scores
- [SigmaHQ CVE-2023-4966 rules](https://github.com/SigmaHQ/sigma/tree/master/rules-emerging-threats/2023/Exploits/CVE-2023-4966): ready-made detections
