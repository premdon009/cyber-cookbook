# Scanning & service enumeration

**Level:** L2 · **Platforms:** Linux / Windows · **ATT&CK:** [T1595](https://attack.mitre.org/techniques/T1595/), [T1046](https://attack.mitre.org/techniques/T1046/), [T1135](https://attack.mitre.org/techniques/T1135/) · **Lab:** Metasploitable 3, VulnHub

## What & why
Scanning turns a list of in-scope addresses into a map: which hosts are up, which ports are open,
what software and version answers on each, and what it will tell you without logging in. Every
later step depends on this map, and most real compromises start with a service someone forgot was
exposed. Defenders run the same scans against themselves to find that service first. Builds on
[TCP/IP & ports](../00-foundations/index.md); needs scope from [methodology & RoE](methodology-scoping-roe.md). L2 material.

## How it works

**Host discovery → port scan → service/version → enumerate each service.**

| Scan | How it decides "open" | Notes |
|---|---|---|
| **TCP SYN** (`-sS`, needs root) | Sends SYN; SYN/ACK = open, RST = closed, nothing = filtered | The default as root; never finishes the handshake |
| **TCP connect** (`-sT`) | Full handshake via the OS | No root needed; the target app may log it |
| **UDP** (`-sU`) | Reply = open; ICMP port-unreachable = closed; silence = open\|filtered | Slow; DNS, SNMP, NTP, TFTP live here |
| **Version** (`-sV`) | Sends probes and matches banners/responses | Tells you *what* to research |
| **NSE scripts** (`-sC` = default safe set) | Lua scripts that talk the protocol | Some categories (`intrusive`, `dos`) can break things |

```mermaid
sequenceDiagram
  participant S as Scanner
  participant T as Target :445
  S->>T: SYN
  T-->>S: SYN/ACK (open)
  S->>T: RST (SYN scan never completes)
  Note over S,T: closed port → RST/ACK · filtered → no reply or ICMP unreachable
```

**Per-service enumeration**, the questions to ask:

| Port | Service | What to ask without credentials |
|---|---|---|
| 21 | FTP | Anonymous login? Writable directory? |
| 22 | SSH | Version, auth methods allowed ([SSH hardening](../10-linux/ssh-hardening.md)) |
| 25/587 | SMTP | Does `VRFY`/`EXPN` confirm users? Open relay? |
| 53 | DNS | Zone transfer allowed? |
| 80/443 | HTTP(S) | Tech stack, hidden paths, virtual hosts ([OWASP Top 10](web-owasp-top10.md)) |
| 139/445 | SMB | Null session? Shares readable? Signing required? ([T1135](https://attack.mitre.org/techniques/T1135/)) |
| 161/udp | SNMP | Default community string `public`? |
| 389/636 | LDAP | Anonymous bind? ([AD fundamentals](../20-windows/ad-fundamentals.md)) |
| 3389 | RDP | NLA required? |
| 2049 | NFS | Exports readable by anyone? |

## Linux / Windows

=== "Linux"

    ```bash
    # Discovery, then all TCP ports, then detail only on what's open (lab range)
    sudo nmap -sn 10.10.20.0/24 -oA scans/discovery
    sudo nmap -p- --min-rate 1000 -T4 10.10.20.15 -oA scans/alltcp
    sudo nmap -p 22,80,445 -sV -sC 10.10.20.15 -oA scans/detail
    sudo nmap -sU --top-ports 50 10.10.20.15 -oA scans/udp

    # Service enumeration examples
    smbclient -N -L //10.10.20.15                 # shares, null session
    nmap --script smb2-security-mode -p445 10.10.20.15   # is SMB signing required?
    ffuf -u http://10.10.20.15/FUZZ -w /usr/share/seclists/Discovery/Web-Content/common.txt -mc 200,301,302,403
    nuclei -u http://10.10.20.15 -severity medium,high,critical   # known CVEs/misconfig templates

    # Defender's version: what do *we* expose? (run from outside your perimeter)
    nmap -Pn -p- --open your.public.ip -oA scans/external-self
    ```

=== "Windows"

    ```powershell
    # Nmap has a Windows installer; built-ins work for quick checks
    Test-NetConnection 10.10.20.15 -Port 445
    1..1024 | ForEach-Object { if ((New-Object Net.Sockets.TcpClient).ConnectAsync('10.10.20.15',$_).Wait(200)) { $_ } }
    Get-SmbConnection; net view \\10.10.20.15 /all

    # What is this host listening on? (defender's view of the same map)
    Get-NetTCPConnection -State Listen | Sort-Object LocalPort | Select-Object LocalAddress,LocalPort,OwningProcess
    ```

## Red view
Only against in-scope hosts in a lab or engagement; read [Ethics & legal](../ethics-and-legal.md) first.

- **Active scanning** ([T1595](https://attack.mitre.org/techniques/T1595/)) from outside, and
  **network service discovery** ([T1046](https://attack.mitre.org/techniques/T1046/)) once
  inside. Same tools, different tactic.
- **Version → research.** A version string leads to advisories, [Exploit-DB](https://www.exploit-db.com/)
  (`searchsploit`) and Nuclei templates. Confirm by hand before calling it a finding: banners lie
  and backported patches keep old version numbers.
- **Go slow where it matters.** Fast scans miss ports on lossy links and can knock over fragile
  devices (printers, OT). Check the RoE before running `intrusive` NSE categories.
- `masscan` is for very large ranges; always follow up with Nmap `-sV` for accuracy.

## Blue view
- **Artifacts:**
    - Firewall and NetFlow: one source touching many ports or hosts in a short time.
    - Zeek `conn.log`: many connections with state `S0`/`REJ` (SYN with no reply, or reset).
    - Web logs: bursts of 404s from one IP (content discovery), scanner user-agents.
    - Windows: Security **5156/5157** (Windows Filtering Platform) if enabled; Sysmon 3 on the target.
- **Detection:** a simple, useful SIEM query on Zeek connection logs (pseudo-SQL):

    ```sql
    -- one source, many distinct destination ports in 5 minutes, mostly unanswered
    SELECT id_orig_h, COUNT(DISTINCT id_resp_p) AS ports, COUNT(*) AS conns
    FROM zeek_conn
    WHERE ts > now() - INTERVAL '5 minutes' AND conn_state IN ('S0','REJ','RSTR')
    GROUP BY id_orig_h HAVING COUNT(DISTINCT id_resp_p) > 100;
    ```

    Suricata's ET rules also flag common scanner signatures. Internal scans matter more than
    internet ones: from outside, everyone is scanned constantly; from inside, it usually means a foothold.
- **Prevention / hardening:**
    - Expose only what must be exposed; default-deny inbound on host firewalls too.
    - Disable unused services, anonymous SMB/FTP/LDAP, SNMP `public`, zone transfers.
    - Require SMB signing ([network attacks](network-attacks.md)).
    - Scan yourself on a schedule (Nmap or Nuclei) and diff against an approved baseline.
- **D3FEND:** Network Traffic Filtering (D3-NTF), Network Traffic Analysis (Connection Attempt
  Analysis, D3-CAA).

## Lab it
1. **Lab:** [Metasploitable 3](https://github.com/rapid7/metasploitable3) (Linux and Windows
   builds) or a [VulnHub](https://www.vulnhub.com/) easy box, plus Zeek or Suricata watching the
   lab network ([SIEM stack](../lab/siem-stack.md)).
2. **Attack side:** discovery, full TCP, UDP top 50, then `-sV -sC` on open ports. Build a table
   of port → service → version → what you learned without credentials.
3. **Detection side:** find your scan in Zeek `conn.log` (states `S0`/`REJ`) and in Suricata alerts.
   Run the query above. Now redo the scan with `-T2` and a smaller port list: does it still trigger?
4. **Fix:** turn off two services you didn't need and rescan to confirm.

## Check yourself
1. Why does a SYN scan need root, and what does it never send?
2. What does "open|filtered" mean in a UDP scan?
3. Why shouldn't you trust a version banner alone?
4. What pattern in Zeek `conn.log` suggests a port scan?
5. Why is an internal scan more alarming than an internet one?

## Go deeper
- [Nmap Network Scanning (free online book)](https://nmap.org/book/): the definitive guide.
- [HackTricks](https://hacktricks.wiki/): enumeration notes for almost every port.
- [SecLists](https://github.com/danielmiessler/SecLists) · [ffuf](https://github.com/ffuf/ffuf) · [Nuclei](https://docs.projectdiscovery.io/home).
- Next: [OWASP Top 10 hands-on](web-owasp-top10.md) · [password attacks](password-attacks.md)
