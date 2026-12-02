# OSINT deep dive

**Level:** L3 · **Platforms:** web (tools anywhere) · **ATT&CK:** [T1589](https://attack.mitre.org/techniques/T1589/), [T1591](https://attack.mitre.org/techniques/T1591/), [T1593](https://attack.mitre.org/techniques/T1593/), [T1596](https://attack.mitre.org/techniques/T1596/), [T1598](https://attack.mitre.org/techniques/T1598/) · **Lab:** your own org / an authorised scope

## What & why
The [L2 recon note](../30-red-team/osint-recon.md) covered the basics — subdomains, DNS, the attack
surface. This deep dive is about **people, organisations and the exposed footprint**: who works there,
what they leak in job posts and code, which credentials have already appeared in breaches, and how it
all links together. It's the intelligence half of OSINT, used by red teams for pretext and target
selection, by blue teams to see their own exposure, and by CTI analysts to profile adversaries. It's
L3 because the value is in **correlation** — turning scattered facts into a picture — not in any single
tool.

## How it works
OSINT is a collection → correlation → analysis loop, and discipline matters: define the scope, record
sources, and distinguish fact from inference. The value grows when you **link** entities (a person → a
username → a GitHub → a leaked secret) rather than collecting isolated facts.

```mermaid
flowchart LR
  P[People: names, roles, emails] --> C[Correlate]
  I[Infra: domains, IPs, tech] --> C
  L[Leaks: breaches, pastes, repos] --> C
  C --> G[Graph: entities + relationships]
  G --> A[Analysis: exposure / pretext / attribution]
```

The collection categories and where they map to ATT&CK reconnaissance:

| Category | What you gather | ATT&CK |
|---|---|---|
| Identity | Names, roles, emails, usernames across sites | [T1589](https://attack.mitre.org/techniques/T1589/), [T1593](https://attack.mitre.org/techniques/T1593/) |
| Organisation | Org chart, suppliers, locations, tech stack | [T1591](https://attack.mitre.org/techniques/T1591/) |
| Technical footprint | Domains, certs, exposed services, metadata | [T1596](https://attack.mitre.org/techniques/T1596/) |
| Leaks & dev hygiene | Breach data, pastes, secrets in public repos | [T1589](https://attack.mitre.org/techniques/T1589/) |
| Pretext material | Interests, relationships for phishing | [T1598](https://attack.mitre.org/techniques/T1598/) (Phishing for Information) |

## Linux / Windows

=== "Linux"

    ```bash
    # Identity + org footprint from a domain (passive sources):
    theHarvester -d example.com -b bing,crtsh,duckduckgo
    # Username correlation across sites:
    sherlock someusername
    # Modular, source-driven recon workspace:
    recon-ng            # then: marketplace install / modules per source
    # Note: query only breach-exposure services for scopes you are authorised to assess.
    ```

=== "Windows"

    ```powershell
    # The web tools run anywhere; Maltego CE gives a GUI graph for link analysis.
    # Certificate transparency is a rich, passive org-footprint source:
    Invoke-RestMethod "https://crt.sh/?q=example.com&output=json" |
      Select-Object -First 10 name_value, issuer_name
    ```

## Red view
Deep OSINT drives target selection and phishing pretext — but gathering intelligence on real people has
legal and ethical limits (privacy law, platform terms, and simple decency). Collect only within an
authorised scope, don't social-engineer individuals outside the engagement, and store personal data
carefully — see [ethics & legal](../ethics-and-legal.md). This note stays at *method*: no doxxing, no
stalkerware, no scraping that breaks the law.

- Collect → correlate → build the graph → pick the pretext/target
- Tools: [theHarvester](https://github.com/laramies/theHarvester), [Sherlock](https://github.com/sherlock-project/sherlock), [recon-ng](https://github.com/lanmaster53/recon-ng), [SpiderFoot](https://github.com/smicallef/spiderfoot), [Maltego CE](https://www.maltego.com/), [OSINT Framework](https://osintframework.com/) as a source index
- ATT&CK: the PRE/Reconnaissance tactic — [T1589](https://attack.mitre.org/techniques/T1589/) / [T1591](https://attack.mitre.org/techniques/T1591/) / [T1598](https://attack.mitre.org/techniques/T1598/)

## Blue view
- **Artifacts:** your own exposure *is* the artifact — public repos, job posts naming your stack, certs,
  DNS, and employee data in breach corpora. Run OSINT on yourself regularly
- **Detection:** reconnaissance is mostly invisible (it happens off your network), but you can monitor
  for your domains/brand in new certs and pastes, and watch for the **phishing** that OSINT enables
  ([email & phishing analysis](../40-blue-team/email-phishing-analysis.md))
- **Prevention / hardening:** secrets-scanning on repos (pre-commit + CI), minimise what job posts and
  profiles reveal, enforce MFA so breach-exposed passwords don't convert, and brief staff on pretext
- **D3FEND:** n/a — recon happens on third-party/public sources outside your estate; the effective
  controls are exposure reduction and the phishing defences the OSINT ultimately feeds

## Lab it
1. Lab: run the full loop against **your own** domain and your own public presence
2. Use [theHarvester](https://github.com/laramies/theHarvester) + crt.sh for the footprint, [Sherlock](https://github.com/sherlock-project/sherlock) for a username you own, and graph it in [Maltego CE](https://www.maltego.com/)
3. Write an exposure report: what an attacker learns for free, and the three changes that shrink it most

## Check yourself
1. Why is correlation, not collection, where OSINT's real value lies?
2. Reconnaissance rarely touches your network — so what *can* a defender detect, and how?
3. Which single control most reduces the impact of employee passwords showing up in breach data?

## Go deeper
- [OSINT Framework](https://osintframework.com/) — a categorised index of free OSINT sources
- [SpiderFoot](https://github.com/smicallef/spiderfoot) — automates much of the collect-and-correlate loop
- [OSINT & reconnaissance (L2)](../30-red-team/osint-recon.md) — the infrastructure-focused basics this extends
