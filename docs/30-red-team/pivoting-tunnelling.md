# Pivoting & tunnelling

**Level:** L3 · **Platforms:** Linux / Windows · **ATT&CK:** [T1090](https://attack.mitre.org/techniques/T1090/), [T1572](https://attack.mitre.org/techniques/T1572/), [T1021](https://attack.mitre.org/techniques/T1021/) · **Lab:** GOAD, a two-subnet home lab

## What & why
Networks are segmented, so the first host you reach usually can't talk to the systems you actually
want. **Pivoting** is using that first host as a stepping stone to reach a network you otherwise
couldn't, and **tunnelling** is carrying your traffic through it (often disguised as ordinary
protocols). Attackers use this to cross from a DMZ into the internal network; defenders need to
recognise it because a workstation suddenly routing traffic for other hosts, or holding a
long-lived encrypted connection outbound, is a strong signal of compromise. This builds on
[networking foundations](../00-foundations/index.md) and [lateral movement](../20-windows/lateral-movement.md). L3 material.

## How it works

| Method | What it gives you | Transport |
|---|---|---|
| **SSH local/remote/dynamic forward** | A single port, or a SOCKS proxy, through an SSH session | SSH (22) |
| **SOCKS proxy + proxychains** | Point any tool at the far network through the pivot | Via the tunnel above |
| **Port forward** | Expose one internal service on the pivot's own port | Any |
| **TUN-based tunnel** (Ligolo-ng) | The far subnet behaves like a routed network on your box | TLS |
| **HTTP/DNS tunnel** | Carry traffic where only web/DNS egress is allowed | HTTP(S), DNS |

```mermaid
flowchart LR
  A["Attacker<br/>10.8.0.5"] -->|tunnel| P["Pivot host<br/>eth0 10.8.0.9 · eth1 172.16.5.9"]
  P -.->|now reachable| D1[(DB 172.16.5.20)]
  P -.-> D2[(App 172.16.5.30)]
  style P fill:#223,stroke:#88f
```

**Why it works.** The pivot can reach the internal subnet (that's its job), and the attacker can
reach the pivot. Chaining the two reaches the subnet. **Dynamic (SOCKS) forwarding** is the
workhorse: one proxy, and every tool follows. **Encapsulation** matters when egress is filtered:
if only DNS or HTTP leaves the network, tunnels ride inside them — slow, but it crosses.

## Linux / Windows

=== "Linux"

    ```bash
    # SSH dynamic forward: a SOCKS proxy on 1080 that exits via the pivot (you have creds on it)
    ssh -D 1080 -N user@pivot
    # Point tools at it
    proxychains -q nmap -sT -Pn -p 445,3389 172.16.5.20
    # Reach one internal service locally (local forward): internal:3306 -> your 127.0.0.1:3306
    ssh -L 3306:172.16.5.20:3306 -N user@pivot

    # sshuttle: route a whole subnet over SSH, no SOCKS config in each tool
    sshuttle -r user@pivot 172.16.5.0/24

    # Ligolo-ng (lab): agent on the pivot connects back; far subnet appears on a local tun interface
    #   proxy side: ./proxy -selfcert ; then 'ifconfig'/route add the 172.16.5.0/24 via the ligolo iface
    ```

=== "Windows"

    ```powershell
    # Native single-port forward (admin): expose internal RDP via the pivot's own port
    netsh interface portproxy add v4tov4 listenport=13389 connectaddress=172.16.5.30 connectport=3389
    netsh interface portproxy show all
    # SSH client ships with Windows; -D / -L work the same as on Linux
    ssh -D 1080 -N user@pivot
    # Clean up
    netsh interface portproxy reset
    ```

## Red view
Only across subnets in a lab you own; read [Ethics & legal](../ethics-and-legal.md) first.

- **Proxy vs relay** ([T1090](https://attack.mitre.org/techniques/T1090/)) and **protocol
  tunnelling** ([T1572](https://attack.mitre.org/techniques/T1572/)): the first is about routing,
  the second about hiding the traffic in an allowed protocol.
- **Start with SOCKS.** A dynamic forward plus proxychains reaches the whole far network with the
  tools you already know. [Chisel](https://github.com/jpillora/chisel) and
  [Ligolo-ng](https://github.com/nicocha30/ligolo-ng) are the common lab tools when SSH isn't
  available; Ligolo's TUN approach is the most comfortable because routing "just works".
- **Egress shapes the choice.** If outbound is locked down, tunnels over DNS/HTTP are the fallback —
  slow and noisy, but sometimes the only way out. That noise is the defender's opportunity.
- **Keep it tidy:** remove port proxies and kill tunnels at the end, and record every one in the
  report so the blue team can tell your pivots from a real intruder's.

## Blue view
- **Artifacts:**
    - A host with **IP forwarding enabled** that shouldn't route, or holding connections to many
      internal hosts it never talks to normally.
    - Long-lived outbound TLS to an unusual destination; steady "heartbeat" connections.
    - `netsh interface portproxy` entries (registry: `...\Services\PortProxy\v4tov4`), unexpected
      `ssh.exe -D/-L`, or tools like chisel/ligolo on disk ([T1570](https://attack.mitre.org/techniques/T1570/)).
    - **DNS tunnelling:** high volume of long, high-entropy subdomain lookups to one domain;
      **HTTP tunnelling:** regular same-size POSTs.
- **Detection:** Zeek-based beaconing/tunnel hunting is the strongest signal; [RITA](https://github.com/activecm/rita)
  scores beaconing, long connections and DNS tunnelling from Zeek logs. A DNS sketch:

    ```yaml
    title: Possible DNS tunnelling (lab sketch)
    logsource: { product: zeek, service: dns }
    detection:
      sel:
        qtype_name: ['TXT', 'NULL', 'A']
      long:
        query|re: '([a-zA-Z0-9]{25,})\.'     # very long labels
      condition: sel and long | count() by id.orig_h, parent_domain > 100
    timeframe: 5m
    level: medium
    ```

    JA4+ fingerprints help spot tunnelling clients by how they connect.
- **Prevention / hardening:**
    - **Segment and default-deny east-west**: a workstation shouldn't reach the database subnet at
      all, so a pivot there has nothing to reach.
    - **Egress filtering**: force web traffic through a proxy, restrict outbound DNS to approved
      resolvers, block direct outbound from servers.
    - Disallow IP forwarding on endpoints; alert on `portproxy` creation; application-allow-listing
      stops unknown tunnelling binaries.
    - Inspect TLS at the egress where policy allows, and log DNS fully.
- **D3FEND:** Network Traffic Filtering (D3-NTF), Network Traffic Analysis, DNS Traffic Analysis,
  Outbound Traffic Filtering (see [D3FEND](https://d3fend.mitre.org/)).

## Lab it
1. **Lab:** a two-subnet setup — an attacker box and a dual-homed pivot that also sits on an
   "internal" subnet with one more host (easy to build in your [home lab](../lab/hypervisor-and-network.md)
   or GOAD). Run Zeek/Suricata on the link ([SIEM stack](../lab/siem-stack.md)).
2. **Attack side:** from the attacker, reach the internal-only host three ways: SSH dynamic forward
   + proxychains, sshuttle, and Ligolo-ng. Confirm you can scan and RDP/SSH to it through each.
3. **Detection side:** find each pivot in Zeek (the pivot talking to a host it never normally does),
   and run RITA over the logs. Then build a DNS or HTTP tunnel and see how differently it shows up.
4. **Fix:** add a default-deny east-west rule so the workstation subnet can't reach the internal
   host, and confirm every pivot now fails.

## Check yourself
1. What's the difference between a local, remote and dynamic SSH forward?
2. Why is a SOCKS proxy plus proxychains such a common first move after a foothold?
3. When would an attacker tunnel over DNS or HTTP, and what does that cost them?
4. What two host-side signs suggest a machine is being used as a pivot?
5. Why does east-west segmentation defeat pivoting more completely than detection does?

## Go deeper
- [Ligolo-ng](https://github.com/nicocha30/ligolo-ng) · [Chisel](https://github.com/jpillora/chisel) · [sshuttle](https://github.com/sshuttle/sshuttle).
- [RITA](https://github.com/activecm/rita): beaconing and tunnel detection from Zeek logs.
- [InternalAllTheThings](https://swisskyrepo.github.io/InternalAllTheThings/): pivoting cheat sheets.
- [HackTricks](https://hacktricks.wiki/): tunnelling and port-forwarding reference.
- Next: [intro to binary exploitation](binary-exploitation-intro.md) · [C2 concepts](c2-concepts.md)
