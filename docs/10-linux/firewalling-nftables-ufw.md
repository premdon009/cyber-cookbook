# Firewalling: nftables & ufw

**Level:** L1 · **Platforms:** Linux (Windows Defender Firewall noted) · **ATT&CK:** [T1686](https://attack.mitre.org/techniques/T1686/) (formerly T1562.004), [T1205.001](https://attack.mitre.org/techniques/T1205/001/) · **Lab:** home-lab Kali + Linux VM

## What & why
A host firewall decides which packets the kernel accepts, forwards or drops. For a defender it
shrinks the attack surface: a service nobody can reach can't be exploited. With **egress** rules it
also makes outbound C2 and exfiltration harder. For an attacker with root, the firewall is
something to switch off or punch a hole in, and a firewall change is often the first visible sign
that a box has been taken over. On modern Linux the engine is **netfilter**, configured through
**nftables** (`nft`). `ufw` (Ubuntu) and `firewalld` (RHEL/Fedora) are friendlier front ends that
generate nftables/iptables rules for you.

## How it works

```mermaid
flowchart LR
  IN[Packet in] --> PRE[prerouting]
  PRE --> RD{Routing decision}
  RD -- for this host --> INP[input] --> LP[Local process]
  RD -- for another host --> FWD[forward] --> POST[postrouting] --> OUT[Packet out]
  LP --> OUTP[output] --> POST
```

**Netfilter hooks** are the points where rules run: `prerouting`, `input`, `forward`, `output`,
`postrouting` (plus `ingress` on a device). A host firewall mostly cares about `input` (who can
reach my services) and `output` (where may I talk to). A router or Docker host also cares about
`forward`.

**nftables objects:**

- **table:** a namespace with a *family*: `inet` (IPv4 + IPv6 together, the usual choice), `ip`,
  `ip6`, `arp`, `bridge`, `netdev`.
- **chain:** a list of rules. A *base chain* attaches to a hook with a priority and a default
  **policy** (`accept` or `drop`).
- **rule:** match plus verdict (`accept`, `drop`, `reject`, `jump`, `log`, `counter`).
- **set / map:** named lists of addresses or ports that rules reference, updated without
  rewriting the rules.

**Connection tracking (conntrack)** makes the firewall *stateful*. Once a connection is allowed,
`ct state established,related accept` lets its replies through, so you only have to write rules
for **new** connections. Rules are evaluated top to bottom, and the first matching verdict wins.

**The iptables layer.** `iptables` on most current distros is really `iptables-nft`, which writes
nftables rules in the old syntax. Don't mix front ends by hand (ufw + raw nft + firewalld), or you
won't know which rule wins.

!!! warning "Docker and ufw"
    Docker inserts its own iptables rules for published ports (`-p 8080:80`) in the `forward`
    path. Traffic to those ports never hits ufw's `input` rules, so a container can be exposed even
    when `ufw status` says it's blocked. Publish to `127.0.0.1:8080:80` or use the `DOCKER-USER`
    chain. The [containers note](containers-namespaces-cgroups.md) covers this from the host's view.

## Linux / Windows

=== "Linux"

    ```bash
    # What's loaded right now
    sudo nft list ruleset
    sudo nft list ruleset -a          # with rule handles (needed to delete one rule)
    sudo iptables -S 2>/dev/null      # legacy view, if anything still uses it
    ss -tulpn                         # what's listening (what you actually need to protect)

    # ufw (Ubuntu / Debian)
    sudo ufw default deny incoming
    sudo ufw default allow outgoing
    sudo ufw allow from 10.10.10.0/24 to any port 22 proto tcp
    sudo ufw limit 22/tcp             # rate-limit new SSH connections
    sudo ufw enable
    sudo ufw status verbose numbered
    sudo ufw logging medium           # → /var/log/ufw.log

    # firewalld (RHEL / Fedora)
    sudo firewall-cmd --list-all
    sudo firewall-cmd --permanent --add-service=https && sudo firewall-cmd --reload
    ```

    A complete host ruleset in `/etc/nftables.conf` (load with `sudo nft -f /etc/nftables.conf`,
    keep it with `systemctl enable nftables`):

    ```text
    #!/usr/sbin/nft -f
    flush ruleset

    table inet filter {
      set mgmt_v4 {
        type ipv4_addr; flags interval
        elements = { 10.10.10.0/24 }
      }

      chain input {
        type filter hook input priority filter; policy drop;
        ct state established,related accept
        ct state invalid drop
        iif "lo" accept
        meta l4proto { icmp, ipv6-icmp } accept
        tcp dport 22 ip saddr @mgmt_v4 ct state new accept
        tcp dport { 80, 443 } ct state new accept
        limit rate 5/minute log prefix "nft-in-drop: " level info
      }

      chain forward {
        type filter hook forward priority filter; policy drop;
      }

      chain output {
        type filter hook output priority filter; policy accept;
        # egress control example (tighten for servers):
        # tcp dport { 53, 80, 443, 123 } accept
        # udp dport { 53, 123 } accept
        # log prefix "nft-out-drop: " drop
      }
    }
    ```

    !!! tip "Don't lock yourself out"
        On a remote box, run `sudo nft -f new.conf; sleep 60; sudo nft -f old.conf` in `tmux`. If
        the new rules cut your session, the old ones come back after a minute.

=== "Windows"

    ```powershell
    Get-NetFirewallProfile | Select Name,Enabled,DefaultInboundAction,DefaultOutboundAction
    New-NetFirewallRule -DisplayName "SSH from lab" -Direction Inbound -Protocol TCP -LocalPort 22 -RemoteAddress 10.10.10.0/24 -Action Allow
    Get-NetFirewallRule -Enabled True -Direction Inbound | Select DisplayName,Action
    ```

    Windows Defender Firewall profiles and GPO-managed rules are covered in [Windows](../20-windows/index.md) (phase P2).

## Red view
Read [ethics & legal](../ethics-and-legal.md) first. Only do this in your lab.

- **Disable or modify the system firewall ([T1686](https://attack.mitre.org/techniques/T1686/), formerly T1562.004):**
  with root, an attacker flushes the ruleset, disables ufw/firewalld, or adds one quiet allow rule
  for their own port or source IP. It's often done so that a bind shell, a tunnel or a newly
  installed service becomes reachable.
- **Traffic signalling / port knocking ([T1205.001](https://attack.mitre.org/techniques/T1205/001/)):**
  a backdoor stays closed until a special sequence of packets arrives, so a plain port scan never
  sees it. Some Linux implants watch traffic with raw sockets or BPF *before* the firewall drops
  it, so a default-drop input chain alone doesn't detect them.
- **Recon of the firewall:** scanning from outside shows `filtered` (dropped) vs `closed` (reset)
  ports. `reject` vs `drop` and ICMP behaviour leak which policy you use. Scanning itself is
  [T1046](https://attack.mitre.org/techniques/T1046/), see [networking](../00-foundations/networking-osi-tcpip.md).
- **Living with egress filtering:** attackers pick outbound ports that are always open (443, 53),
  which is why egress rules plus DNS/proxy monitoring matter.

## Blue view
- **Artifacts:**
    - Changes to `/etc/nftables.conf`, `/etc/ufw/`, `/etc/firewalld/`, `/etc/iptables/`.
    - Executions of `nft`, `iptables`, `ufw` and `firewall-cmd` (auditd `execve`, shell history).
    - Journal lines when the service stops (`Stopped nftables.service`, `ufw` disabled).
    - Drop logs: `nft-in-drop:` / `[UFW BLOCK]` entries in the kernel log (`journalctl -k`,
      `/var/log/ufw.log`). They show scans and blocked egress attempts.
- **Detection:**

    ```bash
    # auditd
    -w /etc/nftables.conf -p wa -k firewall
    -w /etc/ufw/ -p wa -k firewall
    -w /etc/firewalld/ -p wa -k firewall
    -a always,exit -F arch=b64 -S execve -F path=/usr/sbin/nft -k firewall_exec
    -a always,exit -F arch=b64 -S execve -F path=/usr/sbin/ufw -k firewall_exec
    ```

    ```bash
    # drift check: compare the live ruleset with a known-good hash (run from cron / Wazuh command)
    sudo nft list ruleset | sha256sum > /root/nft.baseline   # once, after a reviewed change
    sudo nft list ruleset | sha256sum | diff -q - /root/nft.baseline || echo "FIREWALL DRIFT"
    # who has been knocking? top sources in drop logs
    sudo journalctl -k --since today | grep 'nft-in-drop' | grep -oE 'SRC=[0-9.]+' | sort | uniq -c | sort -rn | head
    ```

    SigmaHQ has process-creation rules for firewall disabling on Linux under
    [rules/linux](https://github.com/SigmaHQ/sigma/tree/master/rules/linux) (e.g. `ufw disable`,
    `iptables -F`, stopping firewalld).
- **Prevention / hardening:**
    - Default-deny inbound. Allow only what `ss -tulpn` shows is needed, and only from where it's needed.
    - Add egress rules on servers: allow DNS/NTP/updates/the app's dependencies, and log the rest.
      Unexpected outbound traffic is one of the best compromise indicators.
    - Manage rules as code (Ansible or a config repo) so that drift is a diff.
    - Use one front end per host, and remember the Docker `forward` path.
    - The host firewall is one layer. Keep network ACLs and segmentation too (the
      [home lab](../lab/hypervisor-and-network.md) uses an isolated network for exactly this).
- **D3FEND:** Inbound Traffic Filtering (D3-ITF), Outbound Traffic Filtering (D3-OTF), Network
  Traffic Filtering (D3-NTF). See [D3FEND](https://d3fend.mitre.org/).

## Lab it
1. **Lab:** Kali + the home-lab Linux VM ([hypervisor & network](../lab/hypervisor-and-network.md)).
2. **Attack side:** from Kali, scan the Linux VM (`nmap -sS -p- 10.10.10.20`) with no firewall and
   note the open ports. Load the nftables ruleset above and scan again: compare `open`, `closed`
   and `filtered`. Then, as root on the target, simulate tampering by adding one allow rule for
   TCP 4444 and running a harmless `nc -lvnp 4444` listener.
3. **Detection side:** find the change three ways: the baseline hash diff, `ausearch -k
   firewall_exec -i` (shows the `nft add rule` command and the login user), and the scan in the drop
   logs (`journalctl -k | grep nft-in-drop`). Remove the rule and confirm that the hash matches
   the baseline again.

## Check yourself
1. Why do you only need rules for `ct state new` when you also have `ct state established,related accept`?
2. What's the difference between `drop` and `reject`, and what does a port scanner see for each?
3. Why can a Docker container be reachable even though `ufw` denies its port?
4. Which hook would you use to stop this host from making outbound connections?
5. Give two ways to notice that someone changed the firewall on a host.

## Go deeper
- [nftables wiki](https://wiki.nftables.org/): the official docs, including the quick reference.
- [Arch Wiki - Security](https://wiki.archlinux.org/title/Security): firewall and network hardening pointers.
- [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks): the host firewall section of the Linux benchmarks.
- [HackTricks](https://hacktricks.wiki/): firewall and IDS behaviour from the scanning side.
- [SigmaHQ rules](https://sigmahq.io/): Linux firewall tampering rules.
- Case study: [FortiJump: FortiManager (CVE-2024-47575)](../90-case-studies/web-edge/fortijump-fortimanager.md) — a management port open to the internet, and the local-in allow-list that closes it
