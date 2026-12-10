# Corporate egress controls: DNS & web filtering

**Level:** L3 · **Platforms:** network / Linux / Windows · **ATT&CK:** defends against [T1071](https://attack.mitre.org/techniques/T1071/), [T1071.004](https://attack.mitre.org/techniques/T1071/004/), [T1572](https://attack.mitre.org/techniques/T1572/), [T1568](https://attack.mitre.org/techniques/T1568/) · **Lab:** [Zeek/Suricata](nsm-zeek-suricata.md), Pi-hole/Unbound, a squid proxy

## What & why
Most intrusions need to reach the internet — to resolve a domain, pull a stage, or beacon to
[C2](../30-red-team/c2-concepts.md). **Egress control** is the defender's chokepoint: decide what may
leave, inspect it, and log the rest. Enterprises buy this as DNS security (Cisco Umbrella), SSL-
inspecting proxies and URL filtering (Forcepoint, Palo Alto), but the **concepts** are what matter and
you can build every one of them free in a lab (Pi-hole/Unbound for DNS policy, Squid or a transparent
proxy for web, Zeek/Suricata for inspection). This note is the defensive half of the C2 story: the Red
view just points back to [C2 concepts](../30-red-team/c2-concepts.md). L3.

## How it works
Egress control is layered: name resolution first, then the connection, then content.

```mermaid
flowchart LR
  H[Host] -->|1 DNS query| DNS[Policy resolver<br/>sinkhole / filter]
  H -->|2 connection| FW[Egress firewall<br/>default-deny]
  FW --> PX[Inspecting proxy<br/>TLS + URL filter]
  PX -->|allowed| NET[(Internet)]
  DNS -.blocked.-> SINK[Sinkhole IP + log]
  FW -.blocked.-> DROP[Drop + log]
```

| Control | What it does | Stops / catches |
|---|---|---|
| **DNS filtering / sinkhole** | resolve only via policy resolver; block bad/NRD categories, redirect to a sinkhole | DNS C2, DGA, known-bad domains |
| **Egress firewall (default-deny)** | servers can't make arbitrary outbound; only approved dst/ports | reverse shells, tunnelling, non-standard ports |
| **Inspecting proxy + URL filter** | force web through a proxy; TLS-inspect where policy allows; log SNI + cert | HTTPS C2, newly registered domains, bad categories |
| **NRD blocking** | block/flag **newly registered domains** (first-seen < N days) | aged-domain and just-registered C2 |

**The point of the sinkhole:** blocking isn't enough — redirect the blocked lookup to an IP you own and
**log the client**. The host that keeps trying to reach a sinkholed domain is your infected lead.

## Linux / Windows

=== "Linux"

    ```bash
    # Policy resolver: refuse direct :53 out, force clients through the filtering resolver
    nft add rule inet filter forward ip daddr != 10.0.0.53 udp dport 53 drop
    # Pi-hole / Unbound: block a category or a newly registered domain list
    echo 'local-zone: "badexample.com" always_nxdomain' >> /etc/unbound/unbound.conf.d/block.conf

    # Find hosts ignoring the policy resolver (talking to external :53 directly) in Zeek
    zeek-cut id.orig_h id.resp_h id.resp_p < conn.log | awk '$3==53 && $2!="10.0.0.53"'
    ```

=== "Windows"

    ```powershell
    # Enforce the approved resolver and block direct outbound DNS from clients
    Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses 10.0.0.53
    New-NetFirewallRule -DisplayName "Block direct DNS" -Direction Outbound -Protocol UDP `
      -RemotePort 53 -RemoteAddress 10.0.0.53 -Action Allow
    New-NetFirewallRule -DisplayName "Block other DNS" -Direction Outbound -Protocol UDP `
      -RemotePort 53 -Action Block
    # Windows DNS client debug log shows every query for later hunting
    ```

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first.

This is the defensive mirror of [C2 concepts & infrastructure](../30-red-team/c2-concepts.md) — see that
note for how attackers choose channels (HTTPS vs DNS), use redirectors/CDN fronting
([T1090](https://attack.mitre.org/techniques/T1090/)), domain categorisation
([T1583.001](https://attack.mitre.org/techniques/T1583/001/)) and DNS tunnelling
([T1071.004](https://attack.mitre.org/techniques/T1071/004/)) to get past exactly the controls here. The
takeaway both ways: **behaviour beats cosmetics** — egress policy and beacon analysis defeat more C2
than signatures do.

## Blue view
- **Artifacts:** resolver query logs (incl. sinkhole hits), proxy access logs (SNI, URL, cert, bytes
  up/down), firewall drop logs, Zeek `dns.log` / `conn.log` / `ssl.log`.
- **Detection:** flag DNS tunnelling (long, high-entropy labels; high `TXT`/`NULL` volume to one parent),
  NXDOMAIN bursts (DGA — [T1568.002](https://attack.mitre.org/techniques/T1568/002/)), and SNI that
  doesn't match the HTTP Host (fronting). Hunt "first-seen" destinations per host.
- **Prevention / hardening:** default-deny egress for servers, single approved resolver with filtering,
  inspecting proxy for web, NRD blocking, and alert on policy *bypass* (host talking to external :53).
- **D3FEND:** [DNS Traffic Analysis](https://d3fend.mitre.org/technique/d3f:DNSTrafficAnalysis/),
  [Outbound Traffic Filtering](https://d3fend.mitre.org/technique/d3f:OutboundTrafficFiltering/),
  [Network Traffic Analysis](https://d3fend.mitre.org/technique/d3f:NetworkTrafficAnalysis/).

### Detection in practice
A Sigma rule over DNS query logs for the DNS-tunnelling tell — abnormally long query names to a single
parent domain (data smuggled in the subdomain labels). Tune `FieldLength` to your estate; tested with
`sigma check`:

```yaml
title: Possible DNS tunnelling - abnormally long query names
id: 2d9c7e14-6b83-4f1a-9a2e-1c8f0b5d7e62
status: experimental
logsource:
  category: dns_query
  product: windows
detection:
  selection:
    QueryName|re: '.{52,}'          # 52+ char query name (very long)
  filter_known:
    QueryName|contains:
      - '.in-addr.arpa'
      - '._msdcs.'
  condition: selection and not filter_known
level: medium
tags:
  - attack.command-and-control
  - attack.t1071.004
falsepositives:
  - CDN and cloud telemetry hostnames can be long; baseline per environment.
```

## Lab it
1. **Lab:** on the [SIEM stack](../lab/siem-stack.md) link, run Zeek/Suricata; stand up Pi-hole/Unbound
   as the only resolver and a default-deny egress firewall.
2. **Simulate:** from a victim VM, generate a benign "DNS tunnel" by resolving many long random
   subdomains under one domain you own (e.g. a loop of `dig <random40>.lab.example`).
3. **Detect:** load the Sigma rule / Zeek `dns.log` query; confirm the long-name queries surface and the
   sinkhole logs the client.
4. **Harden:** block direct outbound :53 and re-run; confirm the host can no longer bypass the resolver.
5. **Expected result** (illustrative):

    ```text
    ts        id.orig_h    query
    …:14:02   10.10.3.21   7f3a9c…e2b1.lab.example   (len 48)  <- flagged
    sinkhole: 10.10.3.21 -> badexample.com  (blocked, logged)
    ```

## Check yourself
1. Why is redirecting a blocked domain to a sinkhole more useful than simply dropping the query?
2. What does a host talking to an *external* resolver on :53 tell you in a policy-resolver estate?
3. Which signals catch DNS tunnelling even though the traffic is "just DNS"?
4. How does SNI-vs-Host mismatch reveal domain fronting without decrypting payload?
5. Why does default-deny egress for servers stop more C2 than URL blocklists alone?

## Go deeper
- [C2 concepts & infrastructure](../30-red-team/c2-concepts.md) — the attacker's side of this chokepoint.
- [Network security monitoring: Zeek & Suricata](nsm-zeek-suricata.md) — where these detections run.
- [SANS — Detecting DNS tunnelling](https://www.sans.org/white-papers/34152/) — the classic method write-up.
- Case study: [Bing SEO poisoning → Bumblebee → Akira](../90-case-studies/ransomware-worms/bing-seo-bumblebee-akira.md) — a lookalike download site, DGA C2, a reverse SSH tunnel and 75+ GB out over SFTP
