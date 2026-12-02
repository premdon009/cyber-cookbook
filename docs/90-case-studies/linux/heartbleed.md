# Heartbleed (2014)

| | |
|---|---|
| **Date** | bug shipped in OpenSSL 1.0.1 on 14 March 2012; disclosed and fixed (1.0.1g) on 7 April 2014 |
| **CVE / CVSS** | CVE-2014-0160 · CVSS 3.1 **7.5** (NVD); CVSS 2.0 5.0 |
| **CISA KEV** | yes, added 2022-05-04 |
| **Affected** | OpenSSL 1.0.1 through 1.0.1f and 1.0.2-beta1, plus every web, mail and VPN server and appliance built on them |
| **Bug class** | buffer over-read: a missing bounds check (CWE-125) |
| **Impact** | anyone could read up to 64 KB of server (or client) memory per request, again and again, with no log entry: session cookies, passwords and private keys |

## Timeline
- **2011-12**: the TLS heartbeat feature is committed to OpenSSL. The commit carries the bug.
- **2012-02**: RFC 6520 standardises the TLS/DTLS heartbeat extension.
- **2012-03-14**: OpenSSL 1.0.1 ships with heartbeats turned on by default.
- **2014-04 (early)**: Neel Mehta of Google Security reports the bug to OpenSSL. A team at
  Codenomicon finds it independently while testing their own product.
- **2014-04-07**: OpenSSL publishes its advisory and 1.0.1g. The same day, Codenomicon's
  heartbleed.com site gives the bug its name and logo, and the mass patching starts.
- **2014-04-08**: during a six-hour window before it took its services offline, the Canada Revenue
  Agency loses about 900 social insurance numbers to someone using Heartbleed. The agency
  announces it on **04-14**.
- **2014-04-11**: Cloudflare's "Heartbleed Challenge" shows that a server's TLS private key really
  can be pulled out: two people recover it on the same day.
- **2014-04-24**: the Linux Foundation launches the Core Infrastructure Initiative to fund
  critical open-source projects, starting with OpenSSL.

## How it works
A TLS heartbeat is a keep-alive. The client sends a message saying "here are N bytes of payload,
send them back", and the server echoes them. The message has two lengths: the record length
(how many bytes actually arrived) and the payload length (how many bytes the sender *claims* to
have sent).

The vulnerable code trusted the claimed payload length. It allocated a reply of that size and
copied that many bytes, starting at the payload, without checking that the record was really
that long. A request that claimed 16 KB (or up to 64 KB) but carried only a few bytes made the
server copy the bytes that happened to sit next to the request in memory, and send them back.

The fix is a single comparison: drop the message if the claimed payload plus the header and
padding is longer than the record.

Why it was so bad:

- **No authentication needed.** Heartbeats could be sent right after the hello messages, before
  any login or even before the handshake had finished.
- **Repeatable and silent.** Each request leaks a fresh piece of memory. Servers didn't log
  heartbeats, so there was no trace on the host.
- **What sits in memory:** other users' requests (cookies, passwords in POST bodies) and, with
  enough tries, the server's private key. With the key, recorded traffic can be decrypted unless
  forward secrecy was used, and the server can be impersonated.
- **Everywhere.** OpenSSL was in web servers, mail servers, VPNs, routers and embedded devices,
  many of which took years to patch.

```mermaid
sequenceDiagram
  participant C as Client (attacker)
  participant S as Server (OpenSSL 1.0.1f)
  C->>S: ClientHello (heartbeat extension)
  S->>C: ServerHello ... ServerHelloDone
  C->>S: Heartbeat request: record = 3 bytes, claims payload = 16,384
  Note over S: memcpy(16,384 bytes) from the payload pointer,<br/>no check against the record length
  S->>C: Heartbeat response: 16 KB of adjacent heap memory
  C->>S: repeat thousands of times, no log entry
```

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Recon | Internet-wide scans for TLS services that answer an oversized heartbeat | [T1595.002 Vulnerability Scanning](https://attack.mitre.org/techniques/T1595/002/) |
| Exploit | Malformed heartbeat against a public TLS service | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |
| Credential access | Passwords, session cookies and key material read from leaked memory | [T1212 Exploitation for Credential Access](https://attack.mitre.org/techniques/T1212/), [T1539 Steal Web Session Cookie](https://attack.mitre.org/techniques/T1539/) |
| Session hijack | Stolen cookies replayed to take over logged-in sessions | [T1550.004 Web Session Cookie](https://attack.mitre.org/techniques/T1550/004/) |
| Key theft and interception | A stolen TLS private key lets the attacker impersonate the server or decrypt recorded traffic | [T1552.004 Private Keys](https://attack.mitre.org/techniques/T1552/004/), [T1557 Adversary-in-the-Middle](https://attack.mitre.org/techniques/T1557/) |

## Use case: attacker side
Scan and test only systems you own or are authorised to test; see
[ethics & legal](../../ethics-and-legal.md). For a pentester, Heartbleed is now a finding on old
appliances, not on modern servers. It teaches:

- **Check before you exploit.** Scanners such as Nmap's `ssl-heartbleed` script confirm the bug
  with a single request and report it. That is enough for a finding; there's no need to dump memory.
- **Treat leaked data as evidence, not loot.** If a test does return memory, it may hold other
  people's passwords. Record that the leak happened, don't keep the data, and tell the client.
- **Look past port 443.** SMTP with STARTTLS, IMAP, VPN portals, management interfaces and
  embedded web servers carried the same library and were patched last.

## Use case: defender side
- **Signals:** heartbeat records sent before the handshake finishes; heartbeat responses much
  larger than the requests; one client sending thousands of heartbeats. The server itself logs
  nothing, so this is a network detection.
- **Response in 2014, and the order mattered:**
  1. Patch to 1.0.1g, or rebuild with `-DOPENSSL_NO_HEARTBEATS`, and restart every service that
     loaded the library.
  2. *Then* generate new private keys, get new certificates and revoke the old ones. Doing this
     before patching just leaks the new key.
  3. Invalidate sessions and ask users to change passwords.
- **Mitigation today:** keep an inventory of crypto libraries, including copies bundled inside
  applications and appliances; prefer cipher suites with forward secrecy (TLS 1.3 requires it),
  so a stolen key can't decrypt recorded traffic; and fuzz parsers that handle network input.
- **Inventory on Linux:** `openssl version`, `dpkg -l 'libssl*'` or `rpm -qa 'openssl*'`, and
  `find / -xdev -name 'libssl.so*'` for copies that the package manager doesn't track.
- **Inventory on Windows:** apps ship their own OpenSSL DLLs. Find them with PowerShell:
  `Get-ChildItem C:\ -Recurse -Include libeay32.dll,ssleay32.dll,libssl*.dll -ErrorAction SilentlyContinue | Select-Object FullName, @{n='Version';e={$_.VersionInfo.ProductVersion}}`.

### Detection in practice
Suricata already decodes heartbeats. These rules ship in its `tls-events.rules`; make sure that
file is loaded:

```text
alert tls any any -> any any (msg:"SURICATA TLS overflow heartbeat encountered, possible exploit attempt (heartbleed)"; flow:established; app-layer-event:tls.overflow_heartbeat_message; flowint:tls.anomaly.count,+,1; classtype:protocol-command-decode; reference:cve,2014-0160; sid:2230012; rev:1;)
alert tls any any -> any any (msg:"SURICATA TLS invalid heartbeat encountered, possible exploit attempt (heartbleed)"; flow:established; app-layer-event:tls.invalid_heartbeat_message; flowint:tls.anomaly.count,+,1; classtype:protocol-command-decode; reference:cve,2014-0160; sid:2230013; rev:1;)
```

For a capture you already have, this script applies the same check as the patch. It flags any
plaintext heartbeat whose claimed payload doesn't fit in its record, and any large heartbeat
response:

```python
"""hb_hunt.py capture.pcap - flag TLS heartbeat records that look like Heartbleed.
A heartbeat request's declared payload length must fit inside its record (RFC 6520).
Run: uvx --with dpkt python -I hb_hunt.py capture.pcap"""
import socket, struct, sys
import dpkt

def ip(b): return socket.inet_ntop(socket.AF_INET6 if len(b) == 16 else socket.AF_INET, b)

with open(sys.argv[1], "rb") as f:
    for ts, buf in dpkt.pcap.Reader(f):
        pkt = dpkt.ethernet.Ethernet(buf).data
        if not isinstance(pkt, (dpkt.ip.IP, dpkt.ip6.IP6)) or not isinstance(pkt.data, dpkt.tcp.TCP):
            continue
        tcp, data, off = pkt.data, pkt.data.data, 0
        while off + 5 <= len(data):
            ctype, major, rlen = data[off], data[off + 1], struct.unpack(">H", data[off + 3:off + 5])[0]
            if major != 3 or ctype not in (20, 21, 22, 23, 24):
                break                                   # not at a TLS record boundary
            if ctype == 24 and off + 8 <= len(data):    # heartbeat, header visible (not encrypted)
                mtype, plen = data[off + 5], struct.unpack(">H", data[off + 6:off + 8])[0]
                kind = {1: "request", 2: "response"}.get(mtype, f"type{mtype}")
                verdict = "OVERFLOW" if plen + 3 + 16 > rlen else "ok"
                if mtype == 2 and rlen > 1024:
                    verdict = "LARGE-RESPONSE"
                print(f"{ts:.0f} {ip(pkt.src)}:{tcp.sport} -> {ip(pkt.dst)}:{tcp.dport} "
                      f"heartbeat {kind} record={rlen} declared={plen} {verdict}")
            off += 5 + rlen
```

## Lab it
Vulhub has a ready-made vulnerable server: nginx on OpenSSL 1.0.1c. Run it only on the isolated
[home lab](../../lab/index.md) network, never on a host that the internet can reach.

1. **Start the target** on a lab Linux VM with Docker: from a clone of
   [Vulhub](https://github.com/vulhub/vulhub), `cd openssl/CVE-2014-0160 && docker compose up -d`.
   It listens on `8443`.
2. **Capture** on the same VM: `sudo tcpdump -i any -w hb.pcap port 8443`.
3. **Check it** from Kali with Nmap's detection script. It sends one test heartbeat and reports
   the result without dumping memory: `nmap -p 8443 --script ssl-heartbleed <lab-vm-ip>`.
4. **Detect:** stop `tcpdump` and run `uvx --with dpkt python -I hb_hunt.py hb.pcap`. If Suricata
   is running on the lab bridge ([NSM with Zeek & Suricata](../../40-blue-team/nsm-zeek-suricata.md)),
   look for sid 2230012/2230013 in `eve.json`.
5. **Fix and re-test:** `docker compose down`. Then confirm a current server with
   `openssl version` and the same Nmap command; the script should print nothing for it.
6. **Expected output** (illustrative): Nmap reports `State: VULNERABLE` under `ssl-heartbleed`,
   and the hunt shows the oversized request and its large answer:

    ```text
    1733130060 10.10.10.66:50001 -> 10.10.10.30:8443 heartbeat request record=3 declared=16384 OVERFLOW
    1733130060 10.10.10.30:8443 -> 10.10.10.66:50001 heartbeat response record=16403 declared=16384 LARGE-RESPONSE
    ```

## Lessons
- A length field in a message is input like anything else. Check it against what actually
  arrived; this is the bounds check that memory-safe languages do for you
  ([binary exploitation intro](../../30-red-team/binary-exploitation-intro.md)).
- Forward secrecy limits the damage of a stolen key: recorded traffic stays private
  ([HTTP, TLS & sessions](../../00-foundations/http-tls-sessions.md),
  [applied crypto attacks](../../70-specialties/applied-crypto-attacks.md)).
- Patch first, then rotate keys and sessions. Revocation and new certificates are part of
  incident response, not an afterthought
  ([incident response lifecycle](../../40-blue-team/incident-response-lifecycle.md)).
- When the host logs nothing, the network has to see it. Keep packet or protocol logs at the
  edge ([NSM with Zeek & Suricata](../../40-blue-team/nsm-zeek-suricata.md)).
- Critical infrastructure can rest on a few unpaid maintainers. Inventory the libraries you
  depend on, including bundled copies
  ([Linux hardening](../../10-linux/hardening-cis-lynis.md)).

## Sources
- [OpenSSL Security Advisory, 7 April 2014](https://openssl-library.org/news/secadv/20140407.txt): affected versions, the fix and the `-DOPENSSL_NO_HEARTBEATS` workaround
- [heartbleed.com](https://heartbleed.com/) (Codenomicon): discovery, when the bug was introduced and the affected branches
- [NVD: CVE-2014-0160](https://nvd.nist.gov/vuln/detail/CVE-2014-0160) and the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [RFC 6520: TLS and DTLS Heartbeat Extension](https://www.rfc-editor.org/rfc/rfc6520): the length rule the code broke
- [The Results of the CloudFlare Challenge](https://blog.cloudflare.com/the-results-of-the-cloudflare-challenge/) (Cloudflare, 11 April 2014): private keys recovered in practice
- [Canadian taxman says hundreds pierced by Heartbleed](https://www.theregister.com/2014/04/14/heartbleed_draws_blood_at_canadian_revenue/) (The Register, 14 April 2014) and [CTV News](https://www.ctvnews.ca/canada/cra-says-900-social-insurance-numbers-taken-in-heartbleed-exploit-1.1774708): the Canada Revenue Agency breach
- [SANS ISC: New Project by Linux Foundation, Core Infrastructure Initiative](https://isc.sans.edu/diary/18031) (April 2014)
- [Suricata `tls-events.rules`](https://github.com/OISF/suricata/blob/master/rules/tls-events.rules): the heartbeat rules quoted above
