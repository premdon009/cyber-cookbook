# Arsenal

Quick cards for the tools you reach for again and again — one screen each. A card is a cheat-sheet:
when to reach for the tool, the handful of commands you actually run, how to read its output, and
**what it looks like from the other side**. For the full treatment (how it works, red/blue views,
ATT&CK mapping, a lab), follow the card's link to its recipe.

!!! note "Defender-first, lab-scoped"
    Offensive cards lead with **footprint and detection**, not with ready-to-run attacks. Mimikatz is
    a detection-only card. Cobalt Strike is a **concepts** card that points you to free, self-hosted
    equivalents. Everything here is for authorised testing and your own lab — see
    [ethics & legal](../ethics-and-legal.md).

## Blue

| Tool | What | Card |
|---|---|---|
| Splunk (SPL) | Search & correlate logs at scale | [splunk-spl.md](splunk-spl.md) |
| Microsoft Sentinel (KQL) | Cloud SIEM + SOAR | [microsoft-sentinel-kql.md](microsoft-sentinel-kql.md) |
| Elastic Stack | Open search/analytics SIEM | [elastic-stack.md](elastic-stack.md) |
| Wazuh | Open XDR/HIDS + rules | [wazuh.md](wazuh.md) |
| osquery | SQL over the live endpoint | [osquery.md](osquery.md) |
| Velociraptor | Fleet-wide hunting & DFIR | [velociraptor.md](velociraptor.md) |

## Common / purple

| Tool | What | Card |
|---|---|---|
| Wireshark | Packet capture & dissection | [wireshark.md](wireshark.md) |
| Nmap | Host/service discovery + NSE | [nmap.md](nmap.md) |
| Netcat | Raw TCP/UDP swiss-army knife | [netcat.md](netcat.md) |
| Burp Suite | Web proxy & request tampering | [burp-suite.md](burp-suite.md) |
| Caldera | Automated adversary emulation | [caldera.md](caldera.md) |

## Red (footprint / detection-led)

| Tool | What | Card |
|---|---|---|
| Metasploit | Exploitation framework (footprint) | [metasploit.md](metasploit.md) |
| Sliver | Open-source C2 | [sliver.md](sliver.md) |
| Havoc | Open-source C2 | [havoc.md](havoc.md) |
| Cobalt Strike (concepts) | Commercial C2 — concepts only | [cobalt-strike-concepts.md](cobalt-strike-concepts.md) |
| BloodHound / SharpHound | AD attack-path graphing | [bloodhound-sharphound.md](bloodhound-sharphound.md) |
| Mimikatz (detection) | Credential theft — detection only | [mimikatz.md](mimikatz.md) |
| SQLmap | SQL-injection automation | [sqlmap.md](sqlmap.md) |
| Hashcat | GPU password cracking | [hashcat.md](hashcat.md) |
