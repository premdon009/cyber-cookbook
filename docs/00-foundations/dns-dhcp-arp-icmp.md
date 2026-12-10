# DNS, DHCP, ARP, ICMP in practice

**Level:** L0 · **Platforms:** Linux / Windows · **ATT&CK:** [T1557.002](https://attack.mitre.org/techniques/T1557/002/), [T1557.003](https://attack.mitre.org/techniques/T1557/003/), [T1071.004](https://attack.mitre.org/techniques/T1071/004/) · **Lab:** home lab network + Wireshark

## What & why
These four protocols are the plumbing that makes a network work. A host needs DHCP to get an
address, ARP to find the MAC address of its neighbours and gateway, DNS to turn names into IPs, and
ICMP to report errors and answer pings. None of them were designed with authentication, so an
attacker on the same segment can lie in them (spoofing, man-in-the-middle). Because they are
"always allowed" through firewalls, they also get abused as covert channels. For a defender, DNS logs
are one of the richest and cheapest data sources there is. This note follows
[OSI & TCP/IP](networking-osi-tcpip.md).

## How it works

### DHCP: getting an address (UDP 67 server / 68 client)
The **DORA** exchange: the client broadcasts **D**iscover, servers reply with an **O**ffer, the
client broadcasts a **R**equest for one offer, and the server confirms with an **A**ck. The Ack hands
out the IP, mask, **default gateway**, **DNS servers**, lease time and more. Whoever answers first
wins, which is why a rogue DHCP server can quietly become everyone's gateway or DNS.

### ARP: IP to MAC on the local segment
To send to `10.10.10.1`, a host broadcasts *"who has 10.10.10.1? tell 10.10.10.5"*. The owner
replies *"10.10.10.1 is at 52:54:00:aa:bb:cc"*, and the answer goes into the **ARP cache** for a few
minutes. Hosts also accept unsolicited ("gratuitous") ARP replies. Nothing proves the reply is
true, and that is the whole ARP spoofing problem. IPv6 uses NDP (ICMPv6 neighbour solicitation and
advertisement) instead, and has the same trust issue.

### DNS: names to records (UDP/TCP 53)
```mermaid
sequenceDiagram
  participant H as Host (stub resolver)
  participant R as Recursive resolver
  participant Root as Root server
  participant TLD as .org TLD server
  participant A as Authoritative ns for example.org
  H->>R: A? www.example.org
  R->>Root: A? www.example.org
  Root-->>R: referral to .org servers
  R->>TLD: A? www.example.org
  TLD-->>R: referral to example.org servers
  R->>A: A? www.example.org
  A-->>R: A 93.184.215.14 (TTL 300)
  R-->>H: answer (cached for TTL)
```

| Record | Holds | Security relevance |
|---|---|---|
| A / AAAA | IPv4 / IPv6 address | the basic lookup; also what C2 beacons resolve |
| CNAME | alias to another name | dangling CNAMEs enable subdomain takeover |
| MX | mail servers | phishing infrastructure, recon |
| TXT | free text | SPF, DKIM, DMARC; also abused to carry C2 data |
| NS / SOA | delegation and zone info | zone transfer (AXFR) misconfiguration |
| PTR | reverse lookup (IP to name) | recon, log enrichment |
| SRV | service location | Active Directory finds DCs with `_ldap._tcp.dc._msdcs.<domain>` |

Responses are cached for their **TTL**. Plain DNS is unencrypted and unauthenticated. DNSSEC signs
records, and DoH/DoT encrypt the client-to-resolver leg, which protects privacy but also hides
queries from network monitoring.

Windows also falls back to **LLMNR** and **NBT-NS** (multicast and broadcast name lookups) when DNS
fails. Any host on the segment can answer those, and that is a classic credential-capture vector
covered in the Windows/AD section.

### ICMP: errors and diagnostics
| Type | Meaning | Used by |
|---|---|---|
| 8 / 0 | Echo request / reply | `ping` |
| 3 | Destination unreachable (code 3 = port unreachable, 13 = administratively prohibited) | UDP scanning, firewall replies |
| 11 | Time exceeded (TTL hit 0) | `traceroute` / `tracert` |
| 5 | Redirect | can re-route a host, so it should be ignored on hosts |

Blocking all ICMP breaks path-MTU discovery. Allow the error types you need and rate-limit echo.

## Linux / Windows

=== "Linux"

    ```bash
    # DNS
    resolvectl status                    # which DNS servers each link uses (systemd-resolved)
    cat /etc/resolv.conf
    dig www.example.org A +short
    dig example.org MX
    dig +trace www.example.org           # walk root -> TLD -> authoritative yourself
    dig -x 10.10.10.20                   # reverse (PTR)
    # ARP / neighbours
    ip neigh                             # ARP + NDP cache
    sudo ip neigh flush dev eth0
    # DHCP lease details
    nmcli device show eth0 | grep -Ei 'IP4|DHCP'
    journalctl -u NetworkManager | grep -i dhcp | tail
    # ICMP
    ping -c 2 -s 1472 -M do 10.10.10.1   # test MTU without fragmentation
    ```

=== "Windows"

    ```powershell
    # DNS
    Get-DnsClientServerAddress -AddressFamily IPv4
    Resolve-DnsName www.example.org -Type A
    Resolve-DnsName example.org -Type MX
    Resolve-DnsName 10.10.10.20                 # reverse lookup
    Get-DnsClientCache                          # what this host recently resolved
    ipconfig /flushdns
    # ARP / neighbours
    Get-NetNeighbor -AddressFamily IPv4 | Where State -ne 'Unreachable'
    arp -a
    # DHCP
    ipconfig /all          # lease obtained/expires, DHCP server, gateway
    ipconfig /release; ipconfig /renew
    # ICMP
    ping -n 2 -l 1472 -f 10.10.10.1             # -f = don't fragment
    ```

## Red view
Use these only in your own lab or with written permission. See [ethics and legal](../ethics-and-legal.md).

- **ARP cache poisoning** ([T1557.002](https://attack.mitre.org/techniques/T1557/002/)): the
  attacker sends forged ARP replies claiming to be the gateway (and claiming to be the victim
  towards the gateway), so the traffic flows through them. They need to be on the same layer 2
  segment. The result is adversary-in-the-middle
  ([T1557](https://attack.mitre.org/techniques/T1557/)): sniffing and tampering with anything that
  isn't encrypted and authenticated.
- **DHCP spoofing** ([T1557.003](https://attack.mitre.org/techniques/T1557/003/)): a rogue DHCP
  server hands out its own IP as the gateway or DNS server. "DHCP starvation" first exhausts the
  real server's pool.
- **LLMNR/NBT-NS poisoning** ([T1557.001](https://attack.mitre.org/techniques/T1557/001/)): the
  attacker answers failed Windows name lookups to capture authentication attempts. This is covered
  in depth in [Windows & AD](../20-windows/index.md).
- **DNS as a C2 or exfiltration channel** ([T1071.004](https://attack.mitre.org/techniques/T1071/004/),
  [T1572](https://attack.mitre.org/techniques/T1572/) Protocol Tunneling): data encoded in
  subdomain labels (`<base32-chunk>.evil.example`) and answers carried in TXT or other records. It
  works because internal resolvers forward queries to the attacker's authoritative server.
  Malware may also use generated domains
  ([T1568.002](https://attack.mitre.org/techniques/T1568/002/) Domain Generation Algorithms).
- **ICMP as a channel** ([T1095](https://attack.mitre.org/techniques/T1095/) Non-Application
  Layer Protocol): data hidden in echo payloads.
- **Recon:** an open zone transfer (AXFR) leaks the whole zone
  ([T1590.002](https://attack.mitre.org/techniques/T1590/002/) Gather Victim Network Information:
  DNS), and ping sweeps find live hosts ([T1018](https://attack.mitre.org/techniques/T1018/)).

## Blue view
- **Artifacts:**
    - **DNS:** resolver query logs (BIND query log, Windows DNS Server analytical/debug logging,
      Unbound/Pi-hole logs), Zeek `dns.log`, Sysmon **Event ID 22** (DNSEvent: which *process*
      queried which name), and the `Microsoft-Windows-DNS-Client/Operational` log (off by default).
    - **ARP:** a gateway IP whose MAC changes in `ip neigh` / `arp -a`, the same MAC claiming two
      IPs, `arpwatch` "flip flop" alerts in syslog, and switch logs.
    - **DHCP:** server logs (`/var/log/syslog` or journald for ISC/Kea, and
      `%windir%\System32\dhcp\DhcpSrvLog-*.log` on Windows DHCP), plus Offers coming from an IP
      that isn't your DHCP server.
    - **ICMP:** echo packets with large or high-entropy payloads, and sustained echo between two
      hosts.
- **Detection ideas:**
    - DNS tunnelling: very long query names (more than 50–60 characters), many unique subdomains
      under one parent domain, a high ratio of TXT/NULL queries, and high-entropy labels.
    - DGA: bursts of NXDOMAIN responses from a single host.
    - Any client that sends DNS directly to the internet instead of to your resolver.
    - A Sigma sketch for Sysmon Event 22, flagging a known-bad lab domain (SigmaHQ has many real
      `dns_query` rules to learn from):

    ```yaml
    title: Lab - DNS query for the lab C2 domain
    status: experimental
    logsource:
      product: windows
      category: dns_query
    detection:
      selection:
        QueryName|endswith: '.c2.lab.test'
      condition: selection
    level: high
    ```

- **Prevention / hardening:**
    - Switch features: DHCP snooping, Dynamic ARP Inspection and port security. Static ARP entries
      for critical hosts are a small-scale fallback.
    - Force all DNS through internal resolvers by blocking outbound 53/853 from clients, and use
      DNS filtering or response policy zones.
    - Restrict AXFR to the secondary servers. Disable LLMNR and NBT-NS through Group Policy.
    - Ignore ICMP redirects (`net.ipv4.conf.all.accept_redirects=0`).
- **D3FEND:** DNS Denylisting (D3-DNSDL), Network Traffic Analysis (D3-NTA), Outbound Traffic
  Filtering (D3-OTF). See [D3FEND](https://d3fend.mitre.org/).

## Lab it
1. **Lab:** the isolated home-lab network ([Hypervisor & network](../lab/hypervisor-and-network.md))
   with Kali, a Linux VM and a Windows VM. Capture with [Wireshark](https://www.wireshark.org/) or
   `tcpdump`.
2. **Watch the plumbing:** on the Linux VM, run `sudo tcpdump -nn -i eth0 'arp or port 67 or port
   68 or port 53 or icmp' -w plumbing.pcap`, then renew the DHCP lease, flush the ARP cache, ping
   the gateway and resolve a name. Open the PCAP and label each DORA step, each ARP who-has/is-at
   and each DNS query/answer.
3. **Attack side:** from Kali, use an ARP spoofing tool in its documented lab mode (for example the
   ARP spoofer module in bettercap) to sit between the Windows VM and the gateway. Do this only
   inside the isolated network.
4. **Detection side:** show the gateway's MAC changing in `arp -a` on Windows, and run `arpwatch`
   (or a cron job that diffs `ip neigh`) on the Linux VM to catch it. Then install Sysmon (see
   [SIEM stack](../lab/siem-stack.md)), resolve a fake `beacon.c2.lab.test` name, and find
   Event 22 with the process that made the query.

## Check yourself
1. Why can any host on a segment answer an ARP request, and which switch feature stops that?
2. What are the four DHCP messages, in order, and which ones are broadcast?
3. Give three features of DNS traffic that suggest tunnelling.
4. What does Sysmon Event ID 22 tell you that a resolver log can't?
5. Why is "block all ICMP" a bad firewall policy?

??? success "Answers"
    1. ARP has no authentication, and hosts accept replies (even unsolicited ones). Dynamic ARP
       Inspection, backed by DHCP snooping bindings, drops forged replies.
    2. Discover, Offer, Request, Ack. The client's Discover and Request are broadcast because it
       has no address yet. The Offer and Ack may be unicast or broadcast depending on the client's
       flags.
    3. Long query names, many unique subdomains under one domain, high-entropy labels, a high
       share of TXT/NULL record types, and a steady query rate (beaconing).
    4. The **process** on the host that made the query (image path and PID). A resolver only sees
       the client IP.
    5. It breaks path-MTU discovery and useful error reporting (unreachable, time exceeded). Allow
       the needed types and rate-limit echo instead.

## Go deeper
- [Practical Networking](https://www.practicalnetworking.net/) - its ARP and packet-traversal
  series is excellent.
- [Zeek](https://docs.zeek.org/en/master/) - `dns.log` is the standard network DNS telemetry source.
- [SigmaHQ rules](https://sigmahq.io/) - browse the `dns_query` and network rule categories.
- [Packet analysis with Wireshark & tcpdump](packet-analysis.md) - the next step: reading these
  protocols in real captures.
