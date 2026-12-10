# Packet analysis with Wireshark & tcpdump

**Level:** L1 · **Platforms:** Linux / Windows · **ATT&CK:** [T1040](https://attack.mitre.org/techniques/T1040/) · **Lab:** Malware-Traffic-Analysis exercises, Wireshark sample captures

## What & why
A packet capture is the ground truth of what crossed the wire: logs can be incomplete or tampered
with, but a PCAP shows exactly who talked to whom, when, and (if unencrypted) what was said. Blue
teams use captures to scope incidents, extract indicators and files, and validate detections. Red
teams use the same skill to understand protocols and, once they have a network position, to sniff
credentials from cleartext traffic. This is the L1 skill that turns
[OSI & TCP/IP](networking-osi-tcpip.md), [DNS/DHCP/ARP/ICMP](dns-dhcp-arp-icmp.md) and
[HTTP/TLS](http-tls-sessions.md) from theory into something you can see.

## How it works

### Where you can capture
A NIC normally hands the OS only frames addressed to it (plus broadcast/multicast). **Promiscuous
mode** makes it pass everything it *sees* - but on a switched network a host only sees its own
traffic. To see others' traffic you need a **SPAN/mirror port** on the switch, a **network TAP**,
the capture running on a router/firewall/gateway, or (attacker) a man-in-the-middle position.
In a hypervisor lab, a promiscuous-mode virtual switch or capturing on the host bridge gives you
everything.

```mermaid
flowchart LR
  ws[Workstation] --- sw[Switch]
  srv[Server] --- sw
  sw -- SPAN / mirror --> sensor[Sensor: tcpdump / Zeek / Suricata]
  sw --- gw[Gateway]
  gw --- inet((Internet))
```

### Capture filters vs display filters
- **Capture filters** use **BPF** syntax (`tcpdump`, `dumpcap`, Wireshark's capture options) and
  decide what is *saved*. Fast, but you can't get back what you didn't save.
  Examples: `host 10.10.10.5`, `port 53`, `tcp port 445 and not host 10.10.10.1`,
  `'tcp[tcpflags] & tcp-syn != 0'`.
- **Display filters** use Wireshark's own syntax and decide what is *shown*, after dissection.
  Much richer, works on protocol fields.

| Display filter | Shows |
|---|---|
| `ip.addr == 10.10.10.5` | anything to/from that IP |
| `tcp.port == 445` / `udp.port == 53` | by port |
| `tcp.flags.syn == 1 && tcp.flags.ack == 0` | connection attempts (scans!) |
| `dns.qry.name contains "lab"` | DNS queries by name |
| `http.request` / `http.request.method == "POST"` | HTTP requests / POSTs (cleartext only) |
| `tls.handshake.type == 1` | TLS ClientHellos |
| `tls.handshake.extensions_server_name` | ClientHellos that carry SNI (add as a column) |
| `frame contains "password"` | raw byte search in frames |
| `tcp.analysis.retransmission` | network problems |
| `!(arp or dns or icmp)` | hide the noise |

### File formats
`.pcap` (classic) and `.pcapng` (Wireshark default, supports comments and multiple interfaces).
Windows' built-in `pktmon` and `netsh trace` write `.etl`, which you convert. Captures get huge
fast - use ring buffers (`-C`/`-W` in tcpdump, `-b` in dumpcap) and snaplen if you only need
headers.

### The triage workflow (blue)
1. **Statistics → Capture File Properties / `capinfos`**: time span, packet count.
2. **Statistics → Protocol Hierarchy**: what protocols are present; anything odd (IRC, raw TCP on
   high ports, lots of DNS TXT)?
3. **Statistics → Conversations / Endpoints**: top talkers, long-lived connections, external IPs.
4. **Filter by suspect host**, then **Follow → TCP/HTTP Stream** to read sessions.
5. **File → Export Objects → HTTP/SMB**: recover transferred files (hash them; never run them).
6. **Write down IOCs**: IPs, domains, URIs, user-agents, JA3/JA4, file hashes, timestamps (UTC).

## Linux / Windows

=== "Linux"

    ```bash
    ip -br link                                    # pick the interface
    sudo tcpdump -D                                # list capture interfaces
    sudo tcpdump -i eth0 -nn -c 20                 # 20 packets, no name/port resolution
    sudo tcpdump -i eth0 -nn -w cap.pcap 'not port 22'          # save, excluding your SSH
    sudo tcpdump -i eth0 -w ring.pcap -C 100 -W 10              # 10 x 100 MB ring buffer
    tcpdump -nn -r cap.pcap 'udp port 53' | head   # read back with a BPF filter
    tshark -r cap.pcap -Y 'http.request' -T fields -e ip.src -e http.host -e http.request.uri
    tshark -r cap.pcap -q -z conv,ip               # conversations table
    tshark -r cap.pcap -Y 'tls.handshake.type==1' -T fields -e tls.handshake.extensions_server_name | sort | uniq -c
    capinfos cap.pcap                              # summary (from the wireshark package)
    ```

=== "Windows"

    ```powershell
    # Built-in, no install: pktmon (Windows 10 2004+ for pcapng conversion)
    pktmon start --capture --pkt-size 0 -f C:\temp\cap.etl
    # ...reproduce the traffic...
    pktmon stop
    pktmon etl2pcap C:\temp\cap.etl -o C:\temp\cap.pcapng      # open in Wireshark
    # Wireshark install (with Npcap) gives the same CLI tools as Linux:
    & 'C:\Program Files\Wireshark\tshark.exe' -D
    & 'C:\Program Files\Wireshark\tshark.exe' -i Ethernet -w C:\temp\cap.pcapng -a duration:60
    & 'C:\Program Files\Wireshark\tshark.exe' -r C:\temp\cap.pcapng -Y 'dns' -T fields -e dns.qry.name
    ```

## Red view
Only in your own lab or with written permission - see [ethics and legal](../ethics-and-legal.md).

- **Network sniffing** ([T1040](https://attack.mitre.org/techniques/T1040/)): with admin/root on
  a host, or a position in the path (compromised router, [ARP spoofing](dns-dhcp-arp-icmp.md) =
  [T1557](https://attack.mitre.org/techniques/T1557/)), an attacker captures traffic to harvest
  what isn't encrypted.
- **What leaks in cleartext:** FTP/Telnet/POP3/IMAP credentials, HTTP Basic auth and form posts,
  SNMPv1/v2c community strings, LDAP simple binds, unsigned SMB contents, internal API tokens on
  plain HTTP, and Windows name-resolution traffic (LLMNR/NBT-NS) that sets up relay attacks.
- **Recon from passive capture:** host names (DHCP, NetBIOS, mDNS), OS hints, internal DNS names
  and service maps - all without sending a packet.
- **Precondition is the point:** on a properly switched, encrypted network sniffing yields little;
  that's why attackers pair it with AitM and why encryption everywhere matters.

## Blue view
- **Artifacts of someone sniffing:** an interface in promiscuous mode (`ip -d link` shows
  `promiscuity 1`; the kernel logs "entered promiscuous mode"; auditd records an
  `ANOM_PROMISCUOUS` event), capture tools executing (`tcpdump`, `tshark`, `dumpcap`, `pktmon`,
  `netsh trace start capture=yes`) - visible in auditd `execve` and Windows 4688 / Sysmon Event 1;
  a packet-capture driver (Npcap) installed (Sysmon Event 6 driver load, new service).
- **Detection:** alert on capture tools running on hosts that aren't sensors. Sigma sketch:

    ```yaml
    title: Lab - packet capture started on a non-sensor Windows host
    status: experimental
    logsource:
      product: windows
      category: process_creation
    detection:
      selection_pktmon:
        Image|endswith: '\pktmon.exe'
        CommandLine|contains: 'start'
      selection_netsh:
        Image|endswith: '\netsh.exe'
        CommandLine|contains|all: ['trace', 'capture=yes']
      selection_tools:
        Image|endswith: ['\tshark.exe', '\dumpcap.exe']
      condition: 1 of selection_*
    level: medium
    ```

    SigmaHQ already has related rules (search the repo for `pktmon` and `netsh trace`).
- **Prevention / hardening:** encrypt everything (TLS, SSH, SMB signing/encryption, LDAPS, SNMPv3),
  kill cleartext protocols, switch port security + 802.1X, limit who has local admin (capture needs
  it).
- **Using captures defensively:** run [Zeek](https://docs.zeek.org/en/master/) and [Suricata](https://suricata.io/)
  on a SPAN port so you have metadata (conn/dns/http/ssl logs) and alerts even when you didn't
  keep the full PCAP; [Security Onion](https://securityonionsolutions.com/software) packages both
  with full-packet capture.
- **D3FEND:** Network Traffic Analysis (D3-NTA) - see [D3FEND](https://d3fend.mitre.org/).

## Lab it
1. **Labs:** [Malware-Traffic-Analysis.net exercises](https://www.malware-traffic-analysis.net/training-exercises.html)
   (real infection traffic with written answers) and the
   [Wireshark sample captures](https://wiki.wireshark.org/SampleCaptures) (one clean capture per
   protocol). Work on them **inside an isolated lab VM** - MTA zips contain real malicious traffic,
   and exported objects can be live malware: hash them, never execute them.
2. **Attack side (your lab):** run a cleartext service on the Linux VM (e.g. `python3 -m
   http.server` with a login form, or an FTP server), log in from the Windows VM, and capture on
   Kali / the hypervisor bridge. Find the credentials with `http.request.method == "POST"` or
   `ftp.request.command == "PASS"`.
3. **Detection side:** on the Linux VM run `sudo tcpdump` and find the promiscuous-mode kernel
   message (`journalctl -k | grep -i promisc`). On Windows start `pktmon` and find its 4688 /
   Sysmon 1 event in Wazuh ([SIEM stack](../lab/siem-stack.md)).
4. **Triage drill:** pick a beginner MTA exercise and answer, using the workflow above: infected
   host IP + MAC + hostname, the malicious domains, and the first suspicious HTTP request.
   Compare to the published answers.

## Check yourself
1. What is the difference between a capture filter and a display filter, and which syntax does
   each use?
2. Why doesn't promiscuous mode on an ordinary switched-port laptop show you other users' traffic?
3. Write a display filter for TCP SYNs without ACK coming from `10.10.10.66`.
4. Name three host-side signs that someone is sniffing on a Linux box.
5. In a TLS-only capture, which fields still help you find C2?

??? success "Answers"
    1. Capture filters (BPF, e.g. `port 53`) decide what is saved; display filters (Wireshark
       syntax, e.g. `dns.qry.name contains "x"`) decide what is shown after dissection.
    2. The switch only forwards frames for your MAC (plus broadcast/multicast) to your port; you
       need a SPAN/TAP or an AitM position.
    3. `ip.src == 10.10.10.66 && tcp.flags.syn == 1 && tcp.flags.ack == 0`
    4. Interface promiscuity > 0 (`ip -d link`), kernel "entered promiscuous mode" log /
       auditd `ANOM_PROMISCUOUS`, `tcpdump`/`tshark` processes or execve audit records, capture
       files growing in `/tmp`.
    5. SNI, destination IP/ASN, JA3/JA4 client fingerprint, certificate details (pre-TLS 1.3 or via
       active probing), connection timing/regularity (beaconing) and byte counts.

## Go deeper
- [Wireshark](https://www.wireshark.org/) - the user guide and the
  [display filter reference](https://www.wireshark.org/docs/dfref/).
- [tcpdump man page](https://www.tcpdump.org/manpages/tcpdump.1.html) and
  [pcap-filter (BPF syntax)](https://www.tcpdump.org/manpages/pcap-filter.7.html).
- [Malware-Traffic-Analysis.net exercises](https://www.malware-traffic-analysis.net/training-exercises.html) -
  the best free PCAP practice with answers.
- [Zeek](https://docs.zeek.org/en/master/) - next step: from packets to logs; covered in the Blue team section
  ([network security monitoring](../40-blue-team/index.md)).
