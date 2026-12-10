# Citrix Bleed 2: the memory over-read comes back (CVE-2025-5777, 2025)

| | |
|---|---|
| **Date** | fixed builds and advisory CTX693420 on 2025-06-17; exploitation attempts seen by GreyNoise from 2025-06-23; public PoC 2025-07-04 (watchTowr); CISA KEV 2025-07-10. Amazon says its MadPot honeypots saw attempts **before** disclosure |
| **CVE / CVSS** | [CVE-2025-5777](https://nvd.nist.gov/vuln/detail/CVE-2025-5777): Citrix (CNA) scores it CVSS 4.0 **9.3** (`AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:L/SI:L/SA:L`); NIST scores it CVSS 3.1 **7.5** (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`). Out-of-bounds read of uninitialised memory (CNA: CWE-125; NIST: CWE-908). The same bulletin also covers CVE-2025-5349 (management-interface access control); CVE-2025-6543 is a separate zero-day (CTX694788) that Citrix says is **not** chained with this one |
| **CISA KEV** | CVE-2025-5777 added 2025-07-10 (due 2025-07-11), as "Citrix NetScaler ADC and Gateway Out-of-Bounds Read Vulnerability"; later flagged for known ransomware use |
| **Affected** | NetScaler ADC and Gateway 14.1 before 14.1-43.56, 13.1 before 13.1-58.32, 13.1-FIPS/NDcPP before 13.1-37.235, 12.1-FIPS before 12.1-55.328; 12.1 and 13.0 are end-of-life and stay vulnerable; Secure Private Access on-prem/hybrid is affected. **Only** appliances set up as a Gateway (VPN, ICA Proxy, CVPN, RDP Proxy) or an AAA virtual server. Citrix-managed cloud was patched by Citrix |
| **Bug class** | unauthenticated out-of-bounds read: a login request that omits the username value leaves a buffer uninitialised, and the response reflects whatever stale memory sat there. Citrix describes it only as "insufficient input validation leading to memory overread" |
| **Impact** | leaked bytes carry valid session tokens and sometimes credentials, so attackers replay an already-MFA-validated session **without a password or MFA** — the same outcome as the 2023 [Citrix Bleed](citrix-bleed.md), through a different bug |

## Timeline
- **2025-06-06**: the CVE is reserved.
- **2025-06-17**: Citrix publishes bulletin CTX693420 with fixed builds; the CVE and NVD records go
  live. Citrix's FAQ states there are no workarounds — only upgrading.
- **2025-06-23**: GreyNoise records the first exploitation attempts, from China-geolocated IPs. (A
  rival "July 1" date in one vendor blog contradicts GreyNoise's own post.)
- **2025-06-26**: ReliaQuest assesses with medium confidence that exploitation is under way, with
  session hijacking and MFA bypass observed. Citrix's blog the same day says it is "not aware of any
  evidence of exploitation".
- **2025-07-04**: watchTowr publishes the root cause from a patch diff, with a proof of concept.
- **2025-07-07**: Horizon3 publishes its write-up, recovering session tokens in a lab.
- **2025-07-10**: CISA adds the CVE to KEV (due 2025-07-11) after confirming exploitation with
  GreyNoise; Citrix updates its blog to acknowledge the listing on 2025-07-11.
- **2025-07-15**: Citrix publishes guidance on evaluating NetScaler logs for signs of exploitation.
- **2025-11-12**: Amazon reports an advanced actor it tracked chaining CVE-2025-5777 with a Cisco ISE
  flaw (CVE-2025-20337), and says the Citrix attempts pre-dated public disclosure.

## How it works
NetScaler's authentication endpoint parses the login form before anyone is signed in. The over-read
is in how it handles a malformed request.

1. **Send a login with no username value.** The attacker POSTs to the pre-auth endpoint
   `/p/u/doAuthentication.do` with the `login` field present as a bare key — no `=`, no value.
   watchTowr found that an *empty* value (`login=`) does not leak; the key must be valueless.
2. **A flag is set, a buffer is not.** The parser treats the key's mere presence as "a username was
   supplied" and sets a flag, but never initialises the username buffer. Horizon3 and Imperva describe
   adjacent, uncleared request memory; watchTowr diffed the `nsppe` binary and found the fix adds a
   single bit check.
3. **Stale memory is reflected back.** The response builds an `<InitialValue>` element from that
   uninitialised buffer with a `%.*s` format, so whatever bytes were there — up to the first null —
   are echoed to the unauthenticated caller. Reports put the leak at roughly 127 bytes per request
   (Horizon3, Imperva) or a variable amount (watchTowr).
4. **Repeat to harvest.** Each request leaks a little; thousands of requests sweep memory for session
   cookies, an `nsroot` token, or plaintext credentials. (Horizon3 extracted tokens in a lab;
   watchTowr did not find cookies in its own tests — see [what couldn't be verified](../verification-notes.md).)
5. **Replay the session.** A stolen token was already through MFA, so the attacker attaches it and
   is inside — then does AD recon (ReliaQuest saw LDAP queries and `ADExplorer64.exe`) and moves on.

```mermaid
flowchart LR
  A[POST /p/u/doAuthentication.do<br/>bare 'login' key, no value] --> B[flag set, username<br/>buffer left uninitialised]
  B --> C["response &lt;InitialValue&gt; reflects<br/>stale memory (%.*s)"]
  C --> D[repeat: harvest session<br/>tokens / nsroot / creds]
  D --> E[replay MFA-valid token<br/>from attacker IP]
  E --> F[AD recon: LDAP,<br/>ADExplorer64.exe]
```

This is the same family of bug as the 2023 Citrix Bleed (CVE-2023-4966), where an oversized `Host`
header on an OpenID endpoint leaked a post-MFA AAA cookie. The 2025 bug uses a different endpoint and
trigger and leaks less per request, but the payoff — a stolen, MFA-validated session — is identical.
Citrix says it "has not found evidence to support a connection"; the researcher Kevin Beaumont coined
the "Citrix Bleed 2" name for the resemblance.

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Find targets | Scan for exposed Gateway/AAA virtual servers | [T1595.002 Vulnerability Scanning](https://attack.mitre.org/techniques/T1595/002/) |
| Exploit | Repeated malformed login POSTs leak memory | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |
| Harvest | Session tokens and credentials recovered from the leaked bytes | [T1212 Exploitation for Credential Access](https://attack.mitre.org/techniques/T1212/), [T1539 Steal Web Session Cookie](https://attack.mitre.org/techniques/T1539/) |
| Use the session | Replay the MFA-validated token from the attacker's host | [T1550.004 Web Session Cookie](https://attack.mitre.org/techniques/T1550/004/), [T1133 External Remote Services](https://attack.mitre.org/techniques/T1133/) |
| Discover | LDAP queries and `ADExplorer64.exe` against domain controllers | [T1087.002 Domain Account Discovery](https://attack.mitre.org/techniques/T1087/002/) |

No primary source maps this CVE to ATT&CK; the mapping above is the cookbook's. The post-exploitation
steps are from ReliaQuest's incident reporting.

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). Attacking someone else's gateway is a crime; an
authorised assessment checks exposure and configuration, never runs a memory-leak exploit at a live
appliance.

- **Is the appliance a Gateway or AAA vserver, and is it reachable from the internet?** That is the
  whole precondition. ADC used only for load-balancing is not affected ([scanning](../../30-red-team/scanning-enumeration.md)).
- **Which build is it?** Compare against the fixed builds on the card; treat 12.1 and 13.0 as EOL.
- **Memory-disclosure bugs are a class, not one CVE.** The same appliance leaked through a different
  bug in 2023 and again in 2025; the question is what secrets live in that process's memory
  ([web deep dives](../../30-red-team/web-deep-dives.md)).
- **Sessions are credentials.** A token that skips MFA is as valuable as a password, and it is only
  as safe as the appliance holding it ([password attacks](../../30-red-team/password-attacks.md)).

## Use case: defender side
- **Signals:**
  - `ns.log`/syslog: "Authentication is rejected for" lines whose rejected user name carries
    non-printable bytes (`0x80`–`0xFF`) — the over-read reflecting binary memory (Citrix);
  - `SSLVPN TCPCONNSTAT` events where `Client_ip` differs from the TCP `Source` — a session serviced
    for a different client than it was issued to (Citrix calls theft "plausible but not guaranteed");
  - one user name or session active from several source IPs or hosting ASNs over a short window
    (ReliaQuest saw reuse across providers such as DataCamp);
  - a single IP sending many auth POSTs, or AD recon (`ADExplorer64.exe`, bursts of LDAP) soon after.
- **Ready-made content:** Citrix's log-indicators blog has an `awk` one-liner for the leak lines;
  GreyNoise, Splunk, Horizon3 and ReliaQuest publish request and behaviour indicators. No public
  Sigma or YARA rule existed at the time of writing; the IPs in these sources were short-lived, so use
  them to look back, not to block.
- **Mitigation:**
  - upgrade to a fixed build — there are **no** workarounds, and Citrix says WAF signatures cannot fix
    the bug;
  - after **every** appliance in the HA pair or cluster is upgraded, terminate live sessions so stolen
    tokens die: `kill icaconnection -all` and `kill pcoipConnection -all` (run on every cluster node;
    on an HA pair the primary active node is enough). Citrix says not to reboot instead;
  - keep syslog **off-box** — appliance logs may only cover days;
  - if the appliance was exposed and unpatched between June and July 2025, assume session theft: hunt,
    rotate the credentials those sessions could reach, and treat it as an incident.
- **On Windows:** the leak is on the appliance, but the payoff lands in AD. Domain controller security
  event 4662 and directory-service logs catch the `ADExplorer64.exe`/LDAP recon that followed, and
  4624 logons from the gateway's service context from new hosts ([event logs](../../20-windows/event-logs.md)).

### Detection in practice
The appliance logs answer two questions: did someone probe the leak, and is a session being used from
somewhere it was not issued? This hunt groups both signs, plus session reuse, per user and per IP:

```python
"""cb2_nslog_hunt.py - hunt NetScaler ns.log/syslog for Citrix Bleed 2 (CVE-2025-5777) signs.
Three signals, all from Citrix's and researchers' public guidance (no exploit):
  memory_leak   an "Authentication is rejected for" line whose rejected username carries
                non-printable bytes 0x80-0xFF - the over-read reflecting stale memory
                (Citrix log-indicators blog, 2025-07-15).
  ip_mismatch   an "SSLVPN TCPCONNSTAT" line whose Client_ip differs from the TCP Source IP -
                a session serviced for a different client than it was issued to (Citrix).
  session_reuse one user name seen active from more than one Client_ip - a stolen, already
                MFA-validated token replayed from several hosts (ReliaQuest).
Results are grouped per user and per source IP. Usage: python3 cb2_nslog_hunt.py ns.log ...
Exit status 1 if any sign is found (handy in a pipeline)."""
import re
import sys
from collections import defaultdict

USER = re.compile(r"\b[Uu]ser(?:name)?\s+([^\s,]+)")
CLIENT_IP = re.compile(r"Client_ip\s+(\d{1,3}(?:\.\d{1,3}){3})")
SOURCE_IP = re.compile(r"Source\s+(\d{1,3}(?:\.\d{1,3}){3})")
REJECT = "Authentication is rejected for"

def high_bytes(s):
    return any(0x80 <= b <= 0xFF for b in s.encode("utf-8", "surrogateescape"))

user_ips = defaultdict(set)      # user -> {client_ip, ...}
hits = defaultdict(list)         # (kind, key) -> [evidence, ...]

for path in sys.argv[1:]:
    with open(path, encoding="utf-8", errors="surrogateescape") as f:
        for ln, line in enumerate(f, 1):
            cip = CLIENT_IP.search(line)
            user = USER.search(line)
            if user and cip:
                user_ips[user.group(1)].add(cip.group(1))
            if REJECT in line and high_bytes(line.split(REJECT, 1)[1]):
                hits[("memory_leak", cip.group(1) if cip else "?")].append(f"{path}:{ln}")
            if "TCPCONNSTAT" in line:
                src = SOURCE_IP.search(line)
                if src and cip and src.group(1) != cip.group(1):
                    hits[("ip_mismatch", cip.group(1))].append(
                        f"{path}:{ln} source={src.group(1)} client={cip.group(1)}")

for user, ips in user_ips.items():
    if len(ips) > 1:
        hits[("session_reuse", user)].append("ips=" + ",".join(sorted(ips)))

for (kind, key), ev in sorted(hits.items()):
    print(f"[{kind:13}] {key:16} x{len(ev)}  {ev[0]}")
sys.exit(1 if hits else 0)
```

`memory_leak` on its own means someone probed the bug; pair it with `ip_mismatch` or `session_reuse`
and you are likely looking at a used session. Tune `session_reuse` for users who roam between offices
on their own ([threat hunting](../../40-blue-team/threat-hunting.md)).

## Lab it
There is no safe vulnerable NetScaler build to practise the exploit on, and you should not look for
one. Practise the hunt and the session-kill on synthetic logs.

1. **Make an `ns.log`.** Write normal lines first: `SSLVPN LOGIN` and `TCPCONNSTAT` for a user
   `alice` all from one `Client_ip`, and a second user `bob` from his own IP.
2. **Plant the three signs.** Add an "Authentication is rejected for" line with some bytes in the
   `0x80`–`0xFF` range (the leak); a `TCPCONNSTAT` line where `Source` and `Client_ip` differ; and
   two more `alice` lines from two new IPs (one a Tor-range address) so her session spans three IPs.
3. **Hunt.** `python3 cb2_nslog_hunt.py ns.log`. `bob`, who never roams, must not appear.
4. **Read the result.** Confirm `memory_leak`, `ip_mismatch` and `session_reuse` each fire, and that
   the reuse line lists all three of `alice`'s IPs.
5. **Rehearse the kill.** On paper or a lab appliance, write the exact post-upgrade commands —
   `kill icaconnection -all` then `kill pcoipConnection -all` — and note they run on every cluster
   node, after all nodes are patched.
6. **Expected output** (illustrative, from the synthetic log in step 2):

    ```text
    [ip_mismatch  ] 203.0.113.9      x1  ns.log:5 source=45.134.26.2 client=203.0.113.9
    [memory_leak  ] ?                x1  ns.log:4
    [session_reuse] alice            x1  ips=185.220.101.5,203.0.113.9,45.134.26.2
    ```

## Lessons
- MFA guards the login, not the session — a leaked token skips it. Keep sessions short, bind them to
  the client where you can, and watch for reuse ([identity attacks](../../20-windows/ad-attacks.md)).
- Patching closes the hole but evicts no one already holding a token; killing sessions and rotating
  reachable credentials is part of the fix ([incident response](../../40-blue-team/incident-response-lifecycle.md)).
- The same appliance leaked memory in 2023 and again in 2025 through different bugs; hunt for the
  behaviour (a session used from the wrong place), not one CVE's indicator ([threat hunting](../../40-blue-team/threat-hunting.md)).
- Edge appliances log little and keep it briefly; forward their syslog off-box so a June probe is
  still visible in July ([log sources](../../40-blue-team/log-sources.md)).
- This is the direct sequel to [Citrix Bleed (CVE-2023-4966)](citrix-bleed.md); compare
  [Ivanti Connect Secure](ivanti-connect-secure.md), another VPN appliance hit before a patch
  ([threat intelligence](../../40-blue-team/threat-intelligence.md)).

## Sources
- [Citrix CTX693420: bulletin for CVE-2025-5777 and CVE-2025-5349](https://support.citrix.com/external/article/CTX693420) (2025-06-17, revised): affected builds, required config, session-kill commands, "no workarounds"
- [NetScaler blog: critical security updates (original)](https://www.netscaler.com/blog/news/critical-security-updates-for-netscaler-netscaler-gateway-and-netscaler-console/) (2025-06-17): fixed builds, kill commands
- [NetScaler blog: CVE-2025-6543 and CVE-2025-5777 FAQ](https://www.netscaler.com/blog/news/netscaler-critical-security-updates-for-cve-2025-6543-and-cve-2025-5777/): no workarounds, not chained, KEV acknowledgement
- [NetScaler blog: evaluating logs for exploitation indicators](https://www.netscaler.com/blog/news/evaluating-netscaler-logs-for-indicators-of-attempted-exploitation-of-cve-2025-5777/) (2025-07-15): the leak-line `awk` filter, TCPCONNSTAT mismatch
- [NVD: CVE-2025-5777](https://nvd.nist.gov/vuln/detail/CVE-2025-5777): CVSS 3.1 7.5, CWE-908, references
- [CVE record (MITRE/CNA): CVE-2025-5777](https://www.cve.org/CVERecord?id=CVE-2025-5777): CVSS 4.0 9.3, CWE-125
- [CISA: adds one KEV (2025-07-10)](https://www.cisa.gov/news-events/alerts/2025/07/10/cisa-adds-one-known-exploited-vulnerability-catalog): KEV add date and due date
- [watchTowr: CitrixBleed 2 memory disclosure](https://labs.watchtowr.com/how-much-more-must-we-bleed-citrix-netscaler-memory-disclosure-citrixbleed-2-cve-2025-5777/) (2025-07-04): the bare-`login`-key trigger, `<InitialValue>` reflection, patch diff
- [Horizon3: CVE-2025-5777 write-up](https://horizon3.ai/attack-research/attack-blogs/cve-2025-5777-citrixbleed-2-write-up-maybe/) (2025-07-07): token extraction in a lab, ~127-byte leak
- [Imperva: CVE-2025-5777 memory-leak analysis](https://www.imperva.com/blog/cve-2025-5777-exposes-citrix-netscaler-to-dangerous-memory-leak-attacks/): uninitialised-stack description, attack volumes
- [ReliaQuest: Citrix Bleed 2 threat report](https://reliaquest.com/threat-research/threat-report/citrix-bleed-2-vulnerability-in-netscaler-adc-gateway-devices/): session hijack, MFA bypass, AD recon, reuse across ASNs
- [GreyNoise: exploitation before public PoC](https://www.greynoise.io/blog/exploitation-citrixbleed-2-cve-2025-5777-before-public-poc) (2025-07-16): first attempts 2025-06-23, CISA contact
- [AWS Security: APT exploiting Cisco and Citrix zero-days](https://aws.amazon.com/blogs/security/amazon-discovers-apt-exploiting-cisco-and-citrix-zero-days/) (2025-11-12): pre-disclosure exploitation, chaining with Cisco ISE
- [CERT-EU advisory 2025-022](https://www.cert.europa.eu/publications/security-advisories/2025-022/) (2025-06-18): affected versions
