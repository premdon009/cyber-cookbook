# OSINT & reconnaissance

**Level:** L2 · **Platforms:** Linux (web tools anywhere) · **ATT&CK:** [T1590](https://attack.mitre.org/techniques/T1590/), [T1593](https://attack.mitre.org/techniques/T1593/), [T1594](https://attack.mitre.org/techniques/T1594/), [T1596](https://attack.mitre.org/techniques/T1596/), [T1589](https://attack.mitre.org/techniques/T1589/) · **Lab:** your own domain, or a scope that explicitly allows OSINT

## What & why
Reconnaissance is finding out what a target exposes **before** touching it: domains, subdomains,
IP ranges, cloud services, technologies, staff roles, and leaked data. Attackers spend most of
their time here, because one forgotten subdomain or exposed admin panel is often the way in.
Defenders do exactly the same thing under the name **attack surface management**: you can't
protect what you don't know you have. Most of it is **passive** (public sources only, nothing
sent to the target). L2 material; [OSINT deep dive](../70-specialties/index.md) goes further.

## How it works

| Source | What it reveals | Passive? |
|---|---|---|
| **WHOIS / RDAP, ASN lookups** | Registrant, IP blocks the org owns | Yes |
| **DNS** (public resolvers) | MX/TXT/SPF records list mail and SaaS providers; subdomains | Yes |
| **Certificate Transparency** ([crt.sh](https://crt.sh/)) | Every hostname a public certificate was issued for | Yes |
| **Search engines** (dorks, [GHDB](https://www.exploit-db.com/google-hacking-database)) | Indexed documents, login pages, error messages | Yes |
| **Internet scanners** ([Shodan](https://www.shodan.io/) 🟡) | Open ports, banners, versions, already scanned for you | Yes |
| **Code hosting** (public repos) | Leaked keys, internal hostnames, config | Yes |
| **Company site, job ads, social** | Tech stack ("experience with Fortinet"), email format, org chart | Yes |
| **Web archive** | Old pages and endpoints that may still work | Yes |
| **Your own visits, DNS brute force, zone transfer attempts** | Live structure | **No**: these touch the target and need scope |

```mermaid
flowchart LR
  D[Root domain] --> CT[CT logs] & DNS[DNS records] & W[WHOIS/ASN]
  CT --> S[Subdomains]
  DNS --> S
  W --> IP[IP ranges]
  S --> R[Resolve & de-duplicate]
  IP --> R
  R --> SH["Shodan / banners<br/>(passive)"]
  SH --> L[Prioritised target list → scope check]
```

## Linux / Windows

=== "Linux"

    ```bash
    # Passive subdomain discovery for a domain you own (example.com here)
    curl -s 'https://crt.sh/?q=%25.example.com&output=json' | jq -r '.[].name_value' | sort -u
    theHarvester -d example.com -b crtsh,duckduckgo        # hosts and emails from public sources
    amass enum -passive -d example.com                      # OWASP Amass, passive mode only

    # DNS records: mail, SPF and verification TXT records leak SaaS providers
    dig +short MX example.com; dig +short TXT example.com
    whois example.com | grep -iE 'registrar|creation|name server'

    # SpiderFoot: self-hosted web UI that runs many of these at once
    spiderfoot -l 127.0.0.1:5001
    ```

=== "Windows"

    ```powershell
    Resolve-DnsName example.com -Type MX
    Resolve-DnsName example.com -Type TXT | Select-Object -ExpandProperty Strings
    (Invoke-RestMethod 'https://crt.sh/?q=%25.example.com&output=json').name_value | Sort-Object -Unique
    ```

## Red view
Only against scopes that allow it; read [Ethics & legal](../ethics-and-legal.md) first.

- **Gather victim network info** ([T1590](https://attack.mitre.org/techniques/T1590/)) and
  **technical databases** ([T1596](https://attack.mitre.org/techniques/T1596/)): CT logs, DNS,
  Shodan show forgotten hosts, old VPN appliances, exposed RDP.
- **Open websites** ([T1593](https://attack.mitre.org/techniques/T1593/)) and **victim-owned
  sites** ([T1594](https://attack.mitre.org/techniques/T1594/)): job ads name the products, PDFs
  carry usernames in their metadata, public repos leak keys.
- **Identity info** ([T1589](https://attack.mitre.org/techniques/T1589/)): the email format and
  staff names feed phishing and password spraying, which is why many RoEs exclude or tightly limit them.
- **People are not targets of a pentest.** Gather only what the engagement needs about roles and
  email formats, not private lives. Personal data you collect falls under privacy law.
- Passive first; anything that sends traffic to the target is scanning, and needs scope
  ([scanning & enumeration](scanning-enumeration.md)).

## Blue view
- **Artifacts:** passive recon leaves **nothing** in your logs. That's the point. Active steps show
  up as DNS queries for odd names, directory brute force in web logs, zone-transfer attempts.
- **Detection:** you can't detect someone reading CT logs, so measure your exposure instead:
    - Run the same tools on your own domains on a schedule and diff the results.
    - Alert on new certificates for your domains (CT monitoring services and `crt.sh` queries).
    - Watch for leaked credentials and keys (secret scanning in your repos).
    - DNS servers: log and alert on `AXFR` attempts from outside.
- **Prevention / hardening:**
    - An asset inventory that includes cloud and SaaS. Retire forgotten hosts and dangling DNS
      records (they enable subdomain takeover).
    - Refuse zone transfers except to your own secondaries.
    - Strip metadata from published documents; review job ads for over-specific stack details.
    - Secret scanning and pre-commit hooks for code repos.
    - Security awareness for staff about what they post about work systems.
- **D3FEND:** Asset Inventory and Network Node Inventory under the *Model* tactic (see [D3FEND](https://d3fend.mitre.org/)).

## Lab it
1. **Lab:** a domain you own, or the company's domain *with* written permission. If you have
   neither, practise on the free OSINT rooms on [TryHackMe](https://tryhackme.com/) 🟡.
2. **Attack side:** build the subdomain list from CT logs, Amass (passive) and theHarvester. Resolve
   them, de-duplicate, and note which have no clear owner.
3. **Blue side:** treat the result as your attack surface inventory. For each host, record owner,
   purpose and whether it should be public. Set up a weekly job that reruns it and diffs the output.
4. Write down what you found that the "official" asset list didn't have.

## Check yourself
1. What's the difference between passive and active recon, and which needs scope?
2. Why do Certificate Transparency logs reveal internal-sounding hostnames?
3. What can an SPF record tell an attacker?
4. Why can't defenders detect passive recon, and what do they do instead?
5. What is a dangling DNS record and why is it dangerous?

## Go deeper
- [OSINT Framework](https://osintframework.com/): sources by data type.
- [awesome-osint](https://github.com/jivoi/awesome-osint): the big curated list.
- [OWASP Amass](https://github.com/owasp-amass/amass) · [theHarvester](https://github.com/laramies/theHarvester) · [SpiderFoot](https://github.com/smicallef/spiderfoot).
- [HackTricks](https://hacktricks.wiki/): external recon methodology.
- Next: [scanning & enumeration](scanning-enumeration.md)
