# Networking: OSI & TCP/IP, subnetting, ports

**Level:** L0 · **Platforms:** Linux / Windows · **ATT&CK:** [T1046](https://attack.mitre.org/techniques/T1046/), [T1595](https://attack.mitre.org/techniques/T1595/) · **Lab:** home lab network, Practical Networking

## What & why
Every attack and every detection eventually comes down to packets moving between addresses and
ports. An attacker maps a network by asking "which hosts are up, which ports answer, what is behind
them". A defender asks the reverse: "what *should* be listening, who talked to whom, and what was
unusual". To answer either question you need the layered model, IP addressing and subnetting, and
the difference between TCP and UDP. This is L0 material, and every later note (DNS, HTTP, firewalls,
packet analysis, lateral movement) builds on it.

## How it works

### The two models
| OSI layer | TCP/IP layer | What lives there | Example | You see it as |
|---|---|---|---|---|
| 7 Application | Application | The protocol the app speaks | HTTP, DNS, SSH, SMB | URLs, queries, commands |
| 6 Presentation | Application | Encoding, encryption | TLS, character sets | certificates, ciphers |
| 5 Session | Application | Dialogue control | RPC sessions, TLS sessions | session IDs |
| 4 Transport | Transport | Ports, reliability | TCP, UDP | `src:port → dst:port` |
| 3 Network | Internet | Logical addressing, routing | IPv4, IPv6, ICMP | IP addresses, TTL |
| 2 Data link | Link | Local delivery on one segment | Ethernet, Wi-Fi, ARP | MAC addresses, VLAN tags |
| 1 Physical | Link | Signals on the wire or in the air | copper, fibre, radio | link lights |

Each layer **encapsulates** the one above it: an HTTP request goes inside a TCP segment, which goes
inside an IP packet, which goes inside an Ethernet frame. A firewall that filters "port 443" works
at layer 4. A web application firewall reads layer 7. ARP spoofing (see
[DNS, DHCP, ARP, ICMP](dns-dhcp-arp-icmp.md)) is a layer 2 attack.

```mermaid
flowchart LR
  A[HTTP request<br/>L7] --> B[TCP header + data<br/>L4 segment]
  B --> C[IP header + segment<br/>L3 packet]
  C --> D[Ethernet header + packet + FCS<br/>L2 frame]
```

### IPv4 addressing and subnetting
An IPv4 address is 32 bits, written as four octets (`10.10.10.25`). The **prefix length** (`/24`)
says how many leading bits are the network part. The rest identify the host.

| CIDR | Mask | Addresses | Usable hosts |
|---|---|---|---|
| /24 | 255.255.255.0 | 256 | 254 |
| /25 | 255.255.255.128 | 128 | 126 |
| /26 | 255.255.255.192 | 64 | 62 |
| /27 | 255.255.255.224 | 32 | 30 |
| /30 | 255.255.255.252 | 4 | 2 |
| /32 | 255.255.255.255 | 1 | one host route |

Worked example: `192.168.10.0/26` splits a /24 into four blocks: `.0–.63`, `.64–.127`,
`.128–.191` and `.192–.255`. In each block the first address is the network ID and the last is the
broadcast address. So `192.168.10.70/26` sits in the `.64` network, its broadcast is `.127`, and its
usable hosts are `.65–.126`.

Ranges worth knowing:

- **Private (RFC 1918):** `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`. The home lab uses
  `10.10.10.0/24`.
- **Loopback:** `127.0.0.0/8`. **Link-local:** `169.254.0.0/16`, which a host gives itself when
  DHCP fails. **CGNAT:** `100.64.0.0/10`.
- **IPv6:** 128-bit addresses. `fe80::/10` is link-local, `::1` is loopback, and `fc00::/7` is unique local.
  IPv6 is often enabled and unmonitored, which makes it a classic blind spot.

### TCP vs UDP
**TCP** is connection-oriented. It starts with a three-way handshake, numbers every byte, and
retransmits anything lost. **UDP** just sends datagrams, with no handshake and no delivery guarantee.
DNS, DHCP, NTP, SNMP, syslog and QUIC run over UDP.

```mermaid
sequenceDiagram
  participant C as Client 10.10.10.5:51544
  participant S as Server 10.10.10.20:22
  C->>S: SYN (seq=x)
  S-->>C: SYN-ACK (seq=y, ack=x+1)
  C->>S: ACK (ack=y+1)
  Note over C,S: connection ESTABLISHED, data flows
  C->>S: FIN
  S-->>C: ACK + FIN
  C->>S: ACK
```

How a port answers a SYN is the basis of port scanning:

- **Open:** it replies SYN-ACK.
- **Closed:** it replies RST.
- **Filtered:** there is no reply, or an ICMP "unreachable", because a firewall dropped the packet.

### Ports
A port (0–65535) identifies a service on a host. Ports 0–1023 are "well-known" (on Linux, binding to
them needs root or `CAP_NET_BIND_SERVICE`), and 49152–65535 are typically ephemeral client ports.
Memorise these:

| Port | Service | Port | Service |
|---|---|---|---|
| 20/21 | FTP | 389 / 636 | LDAP / LDAPS |
| 22 | SSH | 443 | HTTPS |
| 23 | Telnet | 445 | SMB |
| 25 | SMTP | 3389 | RDP |
| 53 | DNS (UDP+TCP) | 5985 / 5986 | WinRM HTTP / HTTPS |
| 67/68 | DHCP | 88 | Kerberos |
| 80 | HTTP | 135 | MS RPC endpoint mapper |
| 123 | NTP | 161 | SNMP |

The local list is in `/etc/services` on Linux and `C:\Windows\System32\drivers\etc\services` on
Windows.

## Linux / Windows

=== "Linux"

    ```bash
    ip -br addr                 # my addresses, one line per interface
    ip route                    # routing table; "default via" is the gateway
    ss -tulpn                   # listening TCP/UDP sockets + owning process (sudo for all PIDs)
    ss -tn state established    # current TCP connections
    ping -c 3 10.10.10.1        # ICMP reachability
    tracepath 10.10.10.20       # path + MTU (traceroute if installed)
    nc -zv 10.10.10.20 22       # does one TCP port answer?
    ipcalc 192.168.10.70/26     # subnet maths (package: ipcalc)
    grep -w 445 /etc/services   # what is port 445 normally?
    ```

=== "Windows"

    ```powershell
    Get-NetIPAddress -AddressFamily IPv4 | Select InterfaceAlias, IPAddress, PrefixLength
    Get-NetRoute -AddressFamily IPv4 | Sort RouteMetric
    Get-NetTCPConnection -State Listen | Select LocalAddress, LocalPort, OwningProcess
    Get-NetUDPEndpoint | Select LocalAddress, LocalPort, OwningProcess
    Test-NetConnection 10.10.10.20 -Port 22      # TCP port check
    tracert 10.10.10.20
    ipconfig /all
    netstat -ano                                  # classic view, with PIDs
    ```

## Red view
Use these only in your own lab or with written permission. See [ethics and legal](../ethics-and-legal.md).

- **Reconnaissance first:** before attacking anything, an attacker learns the address ranges
  ([T1590](https://attack.mitre.org/techniques/T1590/), Gather Victim Network Information) and
  then probes them ([T1595](https://attack.mitre.org/techniques/T1595/) Active Scanning, e.g.
  `.001` Scanning IP Blocks).
- **Inside the network:** after a foothold, the attacker discovers live hosts
  ([T1018](https://attack.mitre.org/techniques/T1018/) Remote System Discovery) and the services
  they run ([T1046](https://attack.mitre.org/techniques/T1046/) Network Service Discovery).
- **How scanners classify ports:** a full TCP connect, a "half-open" SYN scan that never sends the
  final ACK, or UDP probes, which are slow because closed UDP ports only answer with ICMP
  port-unreachable, often rate-limited. Tools: Nmap, masscan. Their own documentation explains the
  scan types.
- **What makes a good target:** management ports exposed (22, 3389, 5985), legacy cleartext
  protocols (21, 23, 161), SMB 445 reachable across segments, and forgotten IPv6.

## Blue view
- **Artifacts:** firewall logs (Linux `nftables` log rules, then journald/`kern.log`; Windows
  Firewall log `%windir%\System32\LogFiles\Firewall\pfirewall.log` once logging is turned on),
  Windows Filtering Platform events **5156** (connection allowed) and **5157** (connection blocked)
  when that audit subcategory is on, and Zeek `conn.log`, where a scan shows as many short
  connections from one source with `conn_state` of `S0` (no reply) or `REJ` (reset).
- **Detection:** "one source touching more than N distinct ports or hosts in M minutes". Example
  for Zeek `conn.log` in JSON:

    ```bash
    jq -r 'select(.conn_state=="S0" or .conn_state=="REJ") | "\(.["id.orig_h"]) \(.["id.resp_p"])"' conn.log \
      | sort -u | awk '{c[$1]++} END {for (h in c) if (c[h] > 100) print h, c[h]}'
    ```

    Suricata's ET Open ruleset also ships `ET SCAN` signatures. Sigma correlation rules (see
    [SigmaHQ](https://sigmahq.io/)) can express the same count-over-time logic for your SIEM.
- **Prevention / hardening:** keep an inventory of what *should* listen, and compare it with
  `ss -tulpn` / `Get-NetTCPConnection`; default-deny inbound
  ([firewalling](../10-linux/firewalling-nftables-ufw.md)); segment the network so that workstations
  can't reach servers' management ports; disable IPv6 where it isn't used, or monitor it as
  carefully as IPv4.
- **D3FEND:** Network Traffic Analysis (D3-NTA), Inbound Traffic Filtering (D3-ITF), Network
  Isolation (D3-NI). See [D3FEND](https://d3fend.mitre.org/).

## Lab it
1. **Lab:** the isolated home-lab network from
   [Hypervisor & network](../lab/hypervisor-and-network.md) (`10.10.10.0/24`), Kali plus one Linux
   and one Windows VM.
2. **Attack side:** from Kali, list the live hosts in the subnet, then the open TCP ports on each.
   Turn the Windows firewall off and then on again, and see how the "closed" and "filtered" results
   change.
3. **Detection side:** on the Linux target, add an nftables rule that logs new inbound connections
   (or run `sudo tcpdump -nn -i any 'tcp[tcpflags] & tcp-syn != 0'`). On Windows, turn on firewall
   logging for dropped packets. Re-run the scan and find the burst of SYNs from Kali's IP in each
   log. Record the log line in your write-up.
4. **Subnetting drill:** for `172.16.40.130/27`, work out the network, broadcast and host range by
   hand, then check with `ipcalc`.

## Check yourself
1. A SYN to a port gets no reply at all. What does that most likely mean, and how is it different
   from getting an RST?
2. What are the network address, broadcast address and number of usable hosts for `10.10.10.77/28`?
3. Which layer does a VLAN work at, and which does TLS work at?
4. Why is UDP scanning slower and less reliable than TCP scanning?
5. Name three ports whose exposure to a user VLAN would worry you, and say why.

??? success "Answers"
    1. A firewall is probably dropping the packet (filtered). An RST means the host is reachable
       but nothing listens there (closed).
    2. Network `10.10.10.64`, broadcast `10.10.10.79`, 14 usable hosts (`.65–.78`).
    3. VLANs work at layer 2 (802.1Q tag). TLS sits between transport and application (layers 5–6
       in OSI terms).
    4. An open UDP port often sends nothing back, and a closed one answers with ICMP
       port-unreachable, which hosts rate-limit, so the scanner has to wait and retry.
    5. For example 445 (SMB lateral movement and relay), 3389 (RDP brute force and remote access),
       5985 (WinRM remote execution), and 23/21 (cleartext credentials).

## Go deeper
- [Practical Networking](https://www.practicalnetworking.net/) - the clearest free explanation of
  packet flow, subnetting and ARP.
- [Cisco Networking Academy](https://www.netacad.com/) - free intro networking courses, if you
  want a structured syllabus.
- [Packet analysis with Wireshark & tcpdump](packet-analysis.md) - see everything above on the wire.
- [MITRE ATT&CK: Discovery tactic](https://attack.mitre.org/tactics/TA0007/) - the full list of
  techniques that network mapping feeds.
