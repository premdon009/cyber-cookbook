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
    # Username correlation across sites (a username you own, or one in scope):
    sherlock someusername
    # Modular, source-driven recon workspace:
    recon-ng            # then: marketplace install / modules per source

    # The defender's version of the same loop, against your own estate:
    dnstwist --registered --format csv example.com | column -t -s,   # registered lookalikes
    gitleaks git --report-path leaks.json .                           # secrets in a repo's history
    trufflehog github --org=your-org --results=verified               # live secrets across an org
    ```

=== "Windows"

    ```powershell
    # The web tools run anywhere; Maltego CE gives a GUI graph for link analysis.
    # Certificate transparency is a rich, passive footprint source. Unique names under the
    # domain only (crt.sh's name_value can hold several names and stray entries):
    $d = 'example.com'
    (Invoke-RestMethod "https://crt.sh/?q=%25.$d&output=json").name_value -split "`n" |
      ForEach-Object { $_.ToLower().TrimStart('*.') } |
      Where-Object { $_ -eq $d -or $_.EndsWith(".$d") } | Sort-Object -Unique

    # Which of those still resolve? (forgotten hosts are the interesting ones)
    'dev.example.com', 'm.example.com' | ForEach-Object {
      Resolve-DnsName $_ -Type A -ErrorAction SilentlyContinue | Select-Object Name, IPAddress }

    # gitleaks, trufflehog and dnstwist ship Windows builds or run with Python / Docker.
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
- **D3FEND:** recon itself happens on third-party sources, so most controls are exposure reduction.
  The ones that do map: [Decoy User Credential](https://d3fend.mitre.org/technique/d3f:DecoyUserCredential/)
  (honeytokens) and [Credential Revocation](https://d3fend.mitre.org/technique/d3f:CredentialRevocation/)
  (leaked secrets)

### Detection in practice
Reconnaissance happens on other people's servers, so you rarely see it. What you *can* watch is
your exposure changing, and the moment someone uses what they found.

**New certificates for your domains.** Every public TLS certificate is logged in certificate
transparency (CT) logs. A name you don't recognise is shadow IT, a forgotten host, or someone else
getting a certificate for your domain. This script keeps the last result and prints only new names;
run it daily from cron and send the output to your ticket queue:

```bash
#!/usr/bin/env bash
# ct-watch.sh DOMAIN : print certificate names under DOMAIN that were not seen on the last run.
set -euo pipefail
d=$1; state="$HOME/.ct-watch/$d.txt"
mkdir -p "${state%/*}"; touch "$state"
curl -sf --max-time 120 "https://crt.sh/?q=%25.$d&output=json" |
  jq -r --arg d "$d" '.[].name_value | split("\n")[] | ascii_downcase | ltrimstr("*.")
                      | select(. == $d or endswith("." + $d))' |
  sort -u > "$state.new"
comm -13 "$state" "$state.new"          # new since last run: review each one
mv "$state.new" "$state"
```

**Lookalike domains** don't appear under your domain in CT, so generate them instead:
[dnstwist](https://github.com/elceef/dnstwist) `--registered` lists typo and homoglyph variants that
are already registered, often with mail (MX) records, which is what a phishing domain needs.

**Secrets in public code.** Run [Gitleaks](https://github.com/gitleaks/gitleaks) as a pre-commit
hook and in CI, and [TruffleHog](https://github.com/trufflesecurity/trufflehog) across your GitHub
org; its `--results=verified` mode only reports keys that still work, which are the ones to rotate
today.

**Know when someone uses what they found.** Plant a honeytoken where recon will find it: a fake AWS
key from [Canarytokens](https://canarytokens.org/) in a decoy config file or test repo. Nobody
legitimate ever uses it, so any use is a true positive, and the alert includes the source IP and
user agent.

**Defender's takedown checklist.** Order matters: remove the attacker's *use* of an exposure before
you remove the exposure itself.

| Exposure found | First action | Then |
|---|---|---|
| Secret in a public repo | **Revoke and rotate the key** (it is already copied) | Remove it from history; add a Gitleaks hook |
| Employee password in breach data | Force a reset, confirm MFA is enrolled | Check sign-in logs for its use |
| Lookalike domain with MX records | Block it at the mail gateway and web proxy | Abuse report to the registrar and host |
| Unknown cert for your domain | Find the owner; revoke if unauthorised | Add a CAA record listing your CAs |
| Impersonating profile or page | Report it to the platform | Warn staff and customers if it is phishing them |
| Over-detailed job post or doc | Trim the stack, versions and internal names | Add an OSINT check to publishing |

## Lab it
1. **Lab:** **your own** domain and public presence (or an organisation that has authorised you in
   writing), a Linux VM with `jq`, theHarvester, dnstwist and Gitleaks, and a free token
   from [Canarytokens](https://canarytokens.org/) (no account needed).
2. **Collect:** run theHarvester and `ct-watch.sh` for the footprint, [Sherlock](https://github.com/sherlock-project/sherlock)
   for a username you own, and graph the links in [Maltego CE](https://www.maltego.com/).
3. **Exposure checks:** run `dnstwist --registered` on your domain and Gitleaks over your own repos.
   Note which findings need the "first action" column of the checklist.
4. **Honeytoken:** create an AWS-key canarytoken, put it in a decoy file in a private test repo, and
   trigger it yourself (for example `aws sts get-caller-identity` with that key, from your lab VM).
5. **Read the results.** Expected (names, IPs and times are illustrative; dnstwist columns trimmed):

    ```text
    $ ./ct-watch.sh example.com        # second run, a week after the baseline
    staging-api.example.com
    $ dnstwist --registered --format csv example.com | column -t -s, | head -3
    fuzzer      domain        dns_a          dns_mx
    homoglyph   examp1e.com   198.51.100.23  mail.examp1e.com
    insertion   exzample.com  203.0.113.80
    Canarytoken alert: "AWS API key canary - decoy config"
      Source IP: 203.0.113.45   User agent: aws-cli/2.x   Time: 2026-12-02 18:22:07 UTC
    ```

6. **Report:** write a one-page exposure report: what an attacker learns for free, and the three
   changes that shrink it most.

## Check yourself
1. Why is correlation, not collection, where OSINT's real value lies?
2. Reconnaissance rarely touches your network — so what *can* a defender detect, and how?
3. Which single control most reduces the impact of employee passwords showing up in breach data?
4. Why must a leaked secret be revoked before it is removed from the repository's history?
5. Why is a honeytoken alert close to a guaranteed true positive, and what does it tell you that CT monitoring cannot?

## Go deeper
- [OSINT Framework](https://osintframework.com/) — a categorised index of free OSINT sources
- [SpiderFoot](https://github.com/smicallef/spiderfoot) — automates much of the collect-and-correlate loop
- [OSINT & reconnaissance (L2)](../30-red-team/osint-recon.md) — the infrastructure-focused basics this extends
