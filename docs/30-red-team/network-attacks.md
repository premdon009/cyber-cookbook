# Network attacks: MITM, relay, poisoning

**Level:** L3 · **Platforms:** Linux (targets Windows networks) · **ATT&CK:** [T1557.001](https://attack.mitre.org/techniques/T1557/001/), [T1557.002](https://attack.mitre.org/techniques/T1557/002/), [T1557](https://attack.mitre.org/techniques/T1557/), [T1040](https://attack.mitre.org/techniques/T1040/) · **Lab:** GOAD

## What & why
On a local network, several protocols still trust whoever answers first. If an attacker on the
same segment answers a name-resolution broadcast, or convinces hosts that they are the router,
traffic flows through them. They can then read it, or **relay** an authentication attempt to
another server and log in as the victim without ever cracking a password. These are among the most
reliable techniques on a real internal network, and the fixes are specific and well understood, so
this is essential knowledge for both sides. It builds on [Kerberos & NTLM](../20-windows/kerberos-ntlm.md)
and [lateral movement](../20-windows/lateral-movement.md). L3 material.

## How it works

| Technique | ATT&CK | What the attacker does | Why it works |
|---|---|---|---|
| **LLMNR/NBT-NS/mDNS poisoning** | [T1557.001](https://attack.mitre.org/techniques/T1557/001/) | Answers fallback name lookups, claiming to be the host the victim mistyped or couldn't find in DNS | These protocols accept the first answer, with no authentication |
| **ARP spoofing** | [T1557.002](https://attack.mitre.org/techniques/T1557/002/) | Tells victim and gateway that the attacker's MAC owns each other's IP | ARP has no authentication; hosts cache the last reply |
| **IPv6 / DHCPv6 (mitm6)** | [T1557](https://attack.mitre.org/techniques/T1557/) | Becomes the DNS server for Windows hosts that have IPv6 on by default but unconfigured | Windows prefers IPv6; nobody set it up, so the first offer wins |
| **NTLM relay** | [T1557.001](https://attack.mitre.org/techniques/T1557/001/) | Forwards a captured NTLM authentication to another service and authenticates *as the victim* | NTLM proves you can talk to a server, not *which* server — no channel binding |
| **Sniffing** | [T1040](https://attack.mitre.org/techniques/T1040/) | Reads traffic once in the path (or on a span port) | Cleartext or downgradable protocols |

**The relay idea**, which is the dangerous one, because no password is ever cracked:

```mermaid
sequenceDiagram
  participant V as Victim host
  participant A as Attacker (relay)
  participant S as Target server (SMB/LDAP/ADCS)
  V->>A: tries to authenticate (NTLM) to "fileserver" (poisoned name)
  A->>S: opens a session to the real target, forwards the NTLM messages
  S-->>A: challenge
  A-->>V: same challenge
  V->>A: response (signed with victim's secret)
  A->>S: forwards response → authenticated as the victim
  Note over A,S: if the victim is privileged on S, attacker now is too
```

Relay to **LDAP/ADCS** is especially powerful: it can enrol a certificate as the victim or grant
rights in AD. **SMB signing** and **LDAP channel binding/signing** are exactly the controls that
break it, which is why they appear in every hardening guide.

## Linux / Windows

=== "Linux"

    ```bash
    # Defender-style visibility first: watch for poisoning on your own segment
    sudo tcpdump -i eth0 'udp port 5355 or udp port 137'    # LLMNR / NBT-NS queries and answers
    # More than one MAC answering for a name, or a host answering for names it doesn't own, is the tell

    # Red-team tools (GOAD lab only): Responder answers name lookups; ntlmrelayx forwards auth.
    # Run these only inside an isolated lab you own. See the catalog entries for Responder and Impacket.
    ```

=== "Windows"

    ```powershell
    # Check the exact settings that stop these attacks (defender)
    # LLMNR off (GPO: Turn off multicast name resolution)
    Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name EnableMulticast -EA SilentlyContinue
    # SMB signing required on clients and servers
    Get-SmbClientConfiguration | Select RequireSecuritySignature
    Get-SmbServerConfiguration | Select RequireSecuritySignature, EnableSMB1Protocol
    # LDAP signing / channel binding on domain controllers
    Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -Name LDAPServerIntegrity -EA SilentlyContinue
    ```

## Red view
Only in an isolated lab you own (GOAD); read [Ethics & legal](../ethics-and-legal.md) first.

- **Position first.** All of this needs a foothold on the LAN (a compromised host, a rogue device,
  or Wi-Fi). From there, poisoning name lookups ([Responder](https://github.com/lgandx/Responder))
  or DHCPv6 ([mitm6](https://github.com/dirkjanm/mitm6)) collects authentications.
- **Relay beats cracking.** Instead of trying to recover the password from a captured NTLM
  response, forward it live with [Impacket](https://github.com/fortra/impacket)'s `ntlmrelayx` to a
  server that doesn't require signing. The classic high-impact chains are relay-to-LDAP and
  relay-to-ADCS (the ESC8 class).
- **What makes a target:** SMB signing not required, LDAP signing/channel binding off, IPv6 on but
  unmanaged, machine accounts with rights they don't need. [NetExec](https://www.netexec.wiki/) can
  survey signing across a network quickly.
- This is loud and needs local access, so it's constrained in a red team; the value is showing the
  defender exactly which setting to change.

## Blue view
- **Artifacts:**
    - Multiple answers for the same LLMNR/NBT-NS/mDNS query; a host answering for names it shouldn't own.
    - Sudden ARP cache changes; gateway MAC flapping; `arpwatch`/switch logs.
    - New IPv6 DNS servers appearing on clients that had none (mitm6).
    - NTLM auth on servers where Kerberos is the norm; relayed logons show the victim account from
      an unusual source host (**4624 type 3**, NTLM package).
- **Detection:** a Sigma-style sketch for the IPv6 case; SigmaHQ also covers Responder/relay patterns:

    ```yaml
    title: Rogue IPv6 DNS server offered to clients (lab sketch)
    logsource: { product: windows, service: system }
    detection:
      sel:
        Provider_Name: 'Microsoft-Windows-Dhcpv6-Client'
        EventID: 1001            # new DHCPv6 lease / DNS server
      condition: sel
    falsepositives: [a real DHCPv6 rollout]
    level: medium
    ```

    Pair with a network rule: alert on more than one host answering the same multicast name query.
- **Prevention / hardening** (this is the heart of the note):
    - **Disable LLMNR and NBT-NS** by GPO, and mDNS where not needed. DNS should be the only resolver.
    - **Require SMB signing** on all clients and servers; disable SMBv1.
    - **LDAP signing and channel binding** required on domain controllers.
    - **Turn off IPv6 only if truly unused**, or configure it properly and block rogue DHCPv6 with
      RA Guard / DHCPv6 Guard on switches. Microsoft's guidance is to manage it, not blindly disable it.
    - **Enable EPA (Extended Protection for Authentication)** on ADCS web enrolment and other
      HTTP-auth endpoints to stop relay; restrict certificate templates ([AD hardening](../20-windows/ad-hardening.md)).
    - **Segment** the network and use **802.1X**/port security so a rogue device can't just join.
- **D3FEND:** Network Traffic Filtering (D3-NTF), Network Traffic Analysis, Inbound Traffic
  Filtering; Message Authentication (signing) as the hardening (see [D3FEND](https://d3fend.mitre.org/)).

## Lab it
1. **Lab:** [GOAD](https://orange-cyberdefense.github.io/GOAD/), fully isolated, with Sysmon and a
   [SIEM](../lab/siem-stack.md) collecting from the hosts and a network sensor (Zeek/Suricata).
2. **Attack side:** with Responder, capture an authentication triggered by a mistyped share name;
   then demonstrate a relay with `ntlmrelayx` to a host where you've *left signing off*. Record what
   you could do as the relayed account.
3. **Detection side:** find the poisoning in your network capture (two answers for one name) and the
   relayed logon in the Security log. Build the across-host "multiple name answers" alert.
4. **Fix and retest:** turn on SMB signing and disable LLMNR/NBT-NS, rerun, and confirm both the
   capture and the relay now fail.

## Check yourself
1. Why does LLMNR/NBT-NS poisoning work without any credentials?
2. What does NTLM relay achieve that password cracking doesn't?
3. Which two settings most directly break SMB and LDAP relay?
4. Why is "IPv6 on but unconfigured" a gift to an attacker, and what's the right fix?
5. What single artifact on the network strongly suggests name poisoning?

## Go deeper
- [The Hacker Recipes](https://www.thehacker.recipes/): clear write-ups of poisoning and relay with the defences.
- [Kerberos & NTLM](../20-windows/kerberos-ntlm.md): why NTLM is relayable and Kerberos mostly isn't.
- [Microsoft - Windows LAPS & SMB signing docs](https://learn.microsoft.com/en-us/security/): the hardening references.
- [Responder](https://github.com/lgandx/Responder) · [mitm6](https://github.com/dirkjanm/mitm6) · [Impacket](https://github.com/fortra/impacket) · [NetExec](https://www.netexec.wiki/) — lab use only.
- Next: [AD attack paths](ad-attack-paths.md) · [pivoting & tunnelling](pivoting-tunnelling.md)
