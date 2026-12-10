# Network security monitoring: Zeek & Suricata

**Level:** L3 · **Platforms:** Linux / Windows · **ATT&CK:** network [data sources](https://attack.mitre.org/datasources/) for C2, exfil, lateral movement · **Lab:** [Zeek](https://docs.zeek.org/en/master/), [Suricata](https://suricata.io/), [Malware-Traffic-Analysis.net](https://www.malware-traffic-analysis.net/training-exercises.html)

## What & why
Network security monitoring (NSM) watches traffic at a choke point to see what endpoints can hide.
Two complementary open tools dominate: **Suricata** is a signature IDS/IPS — it matches packets
against rules and alerts (or blocks) on known-bad patterns. **Zeek** is a protocol analyser — it
does not alert on signatures; it produces rich, structured **logs** of every connection, DNS query,
TLS handshake, HTTP request and file transfer, which you then hunt and correlate. You want both:
Suricata for "this is known-bad", Zeek for "here is everything that happened, now reason about it."
NSM is the network layer of [log sources](log-sources.md); L3.

## How it works
A sensor sees a copy of the traffic (SPAN/mirror port, TAP, or inline), and the two engines process
it differently:

```mermaid
flowchart LR
  T[TAP / SPAN of a choke point] --> SU[Suricata: rules]
  T --> ZK[Zeek: protocol analysis]
  SU --> AL[Alerts: eve.json]
  ZK --> LOG[conn / dns / http / ssl / files logs]
  AL --> SIEM
  LOG --> SIEM
```

| | Suricata | Zeek |
|---|---|---|
| Model | signature match (+ some anomaly) | protocol parsing → logs + scripts |
| Output | alerts (`eve.json`), can block inline | `conn.log`, `dns.log`, `http.log`, `ssl.log`, `files.log`, … |
| Strength | catches known IOCs/exploits fast | visibility, hunting, baselining, file extraction |
| Rules | ET Open, your own | event-driven Zeek scripts |

**What the network sees that the host cannot:** C2 beaconing rhythm, data exfiltration volume, DNS
tunnelling, lateral movement between hosts, and connections from a host whose agent was disabled.
Even with TLS everywhere, the **metadata** is gold — JA3/JA4 fingerprints of the client,
certificate details, SNI, connection timing and byte counts. Zeek's `ssl.log` and `x509.log` plus
[JA4+](https://github.com/FoxIO-LLC/ja4) fingerprints let you spot an odd client without decrypting
anything.

**Encrypted-traffic reality.** You rarely decrypt. Instead you hunt the shape: long-lived
connections at regular intervals (beaconing), large asymmetric uploads (exfil), DNS with
high-entropy or high-volume subdomains (tunnelling). This overlaps with
[threat hunting](threat-hunting.md) and C2 detection in the
[C2 concepts](../30-red-team/c2-concepts.md) note.

## Linux / Windows

=== "Linux"

    ```bash
    # Suricata against a PCAP (lab) or a live interface; read the alerts
    suricata -r capture.pcap -S /etc/suricata/rules/suricata.rules -l ./out
    jq -c 'select(.event_type=="alert") | {sig:.alert.signature, src:.src_ip, dst:.dest_ip}' out/eve.json

    # Zeek against the same PCAP -> structured logs, then hunt them
    zeek -r capture.pcap
    zeek-cut id.orig_h id.resp_h id.resp_p service < conn.log | sort | uniq -c | sort -n
    cat dns.log | zeek-cut query | awk '{print length, $0}' | sort -rn | head   # long/odd DNS

    # Full-capture indexing for later search
    # (Arkime stores + indexes PCAP so you can pivot from a Zeek/Suricata hit to the packets)
    ```

=== "Windows"

    ```powershell
    # NSM sensors run on Linux; from Windows you capture and analyse PCAP
    # Wireshark / tshark for packet detail; send captures to the Linux sensor or Arkime
    tshark -r capture.pcapng -Y "dns" -T fields -e dns.qry.name | Sort-Object | Get-Unique
    # NetworkMiner (free edition) carves files, creds and sessions from a PCAP on Windows
    ```

    Packet-analysis fundamentals are in [packet analysis with Wireshark](../00-foundations/packet-analysis.md);
    [NetworkMiner](https://www.netresec.com/?page=NetworkMiner) and
    [Arkime](https://arkime.com/) extend PCAP work.

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first.

- **C2 over the network** is detectable by rhythm even when encrypted; jitter and domain-fronting
  raise the cost but Zeek metadata + beacon analysis still find regularity. Concepts and detection
  are in [C2 concepts](../30-red-team/c2-concepts.md).
- **Exfiltration** ([T1041](https://attack.mitre.org/techniques/T1041/)) and **DNS tunnelling**
  ([T1071.004](https://attack.mitre.org/techniques/T1071/004/)) leave volume and entropy signatures
  in `conn.log` / `dns.log`.
- Attackers **avoid the choke point** (peer-to-peer lateral movement that never crosses the sensor)
  or blend into allowed services (HTTPS to a CDN). The answer is sensor placement at every trust
  boundary and host telemetry to cover the internal hops the network misses.

## Blue view
- **Artifacts:** Zeek logs, Suricata `eve.json` alerts, extracted files (`files.log` + file store),
  and indexed PCAP in [Arkime](https://arkime.com/).
- **Detection:** Suricata rules (ET Open) for known-bad; Zeek-log hunts and
  [Sigma](detection-engineering-sigma.md) rules with a network logsource for behaviour (beaconing,
  rare destinations, long DNS). [JA4+](https://github.com/FoxIO-LLC/ja4) fingerprints flag odd TLS
  clients.
- **Prevention / hardening:** sensor at each trust boundary, egress filtering so only approved
  destinations are reachable, internal segmentation so lateral movement must cross a sensor, and DNS
  logging everywhere.
- **D3FEND:** maps to [Network Traffic Analysis](https://d3fend.mitre.org/technique/d3f:NetworkTrafficAnalysis/)
  and related network countermeasures.

### Detection in practice
One Suricata rule for a known pattern and one Zeek script for a behaviour, both safe to trigger
yourself in the lab.

```text
# /etc/suricata/rules/local.rules (add "local.rules" to rule-files in suricata.yaml)
# 1) DNS lookup of your lab "exfil" test domain
alert dns $HOME_NET any -> any any (msg:"LAB DNS query for exfil test domain"; \
    dns.query; content:"exfil-test.lab"; nocase; endswith; \
    classtype:policy-violation; sid:1000001; rev:1;)

# 2) A command-line HTTP client talking to the outside (tune for your build servers)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LAB curl user-agent to external host"; \
    flow:established,to_server; http.user_agent; content:"curl/"; startswith; \
    classtype:policy-violation; sid:1000002; rev:1;)
```

```zeek
# long-dns.zeek: raise a notice for unusually long DNS names (tunnelling / exfil, T1071.004)
@load base/frameworks/notice

module LabDNS;

export {
    redef enum Notice::Type += { Long_Query };
    const max_len = 60 &redef;
}

event DNS::log_dns(rec: DNS::Info)
    {
    if ( rec?$query && |rec$query| > max_len )
        NOTICE([$note=Long_Query, $uid=rec$uid, $id=rec$id,
                $msg=fmt("Long DNS query (%d chars): %s", |rec$query|, rec$query)]);
    }
```

Test both offline before deploying: `suricata -T -S local.rules` checks the syntax, and
`zeek -r capture.pcap long-dns.zeek` writes any hits to `notice.log`. Local rules use SIDs from
1000000 upward, so they never clash with ET Open.

## Lab it
1. **Lab:** a PCAP from [Malware-Traffic-Analysis.net](https://www.malware-traffic-analysis.net/training-exercises.html).
   It is real, documented malicious traffic and safe to analyse, because it is a capture, not live
   malware.
2. **Analyse:** run both [Zeek](https://docs.zeek.org/en/master/) and [Suricata](https://suricata.io/) over it.
   From Suricata's alert, pivot into Zeek's `conn.log`, `http.log` and `dns.log` to tell the full
   story: which host, which C2, what was retrieved.
3. **Your own rules:** add `local.rules` and `long-dns.zeek` above. Capture traffic on your lab
   network while you run `dig $(head -c 40 /dev/urandom | base32 | tr -d '=').exfil-test.lab` and
   `curl http://<lab web server>`.
4. **Replay:** run Suricata and Zeek over that capture.
5. **Expected evidence** (illustrative):

    ```text
    eve.json   {"event_type":"alert","alert":{"signature":"LAB DNS query for exfil test domain","signature_id":1000001},"src_ip":"10.10.10.21",...}
    notice.log LabDNS::Long_Query  Long DNS query (77 chars): MFRGG...ZDF.exfil-test.lab
    ```

## Check yourself
1. What does Zeek give you that Suricata does not, and vice versa?
2. With TLS everywhere, name three things the network still reveals about a C2 channel.
3. Why can internal, peer-to-peer lateral movement evade a single perimeter sensor?
4. Rule 2 will fire on your own build server. Name two ways to tune it without deleting it.
5. Why is a length threshold on DNS names a behaviour detection rather than an IOC, and what
   would an attacker change to get under it?

## Go deeper
- [Zeek documentation](https://docs.zeek.org/en/master/) — the log reference and scripting model.
- [Suricata](https://suricata.io/) + ET Open ruleset — signature IDS/IPS.
- [Malware-Traffic-Analysis.net](https://www.malware-traffic-analysis.net/training-exercises.html) —
  guided PCAP exercises with answers.
- Case study: [FortiJump: FortiManager (CVE-2024-47575)](../90-case-studies/web-edge/fortijump-fortimanager.md) — a config theft with no malware, found with a Zeek conn.log hunt in DuckDB
