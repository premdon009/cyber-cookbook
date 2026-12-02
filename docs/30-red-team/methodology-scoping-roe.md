# Methodology, scoping & rules of engagement

**Level:** L2 · **Platforms:** any · **ATT&CK:** n/a (this note frames every technique; see [ATT&CK tactics](https://attack.mitre.org/tactics/enterprise/)) · **Lab:** your own home lab

## What & why
A security test is a **controlled, authorised** attack. What separates a penetration tester from
a criminal is not the tools but the paperwork: written permission, an agreed scope, rules for
what may and may not be touched, and a way to stop immediately if something breaks. Methodology
gives the work a repeatable shape, so findings are complete and comparable, and so defenders can
learn from them. Every other note in this section assumes you have done this first. Read
[Ethics & legal](../ethics-and-legal.md) before anything else. L2 material.

## How it works

**Kinds of test** (the names get mixed up; agree on one in writing):

| Type | Question it answers | Typical length | Stealth? |
|---|---|---|---|
| **Vulnerability assessment** | What known weaknesses exist? | Days | No |
| **Penetration test** | Can these weaknesses be exploited, and how far does it go? | 1–3 weeks | Usually not |
| **Red team exercise** | Can a realistic adversary reach a business objective, and does the blue team notice? | Weeks–months | Yes |
| **Purple team exercise** | Does each technique get detected, and how do we fix it? | Days | No: red and blue work together ([purple team](../50-purple-team/index.md)) |
| **Bug bounty** | Anything in the published scope, paid per finding | Ongoing | n/a |

**The phases** (NIST SP 800-115 calls them planning, discovery, attack, reporting):

```mermaid
flowchart LR
  P["Pre-engagement<br/>scope, RoE, contacts"] --> R["Recon<br/>OSINT, scanning"]
  R --> V["Vulnerability<br/>analysis"]
  V --> E["Exploitation<br/>(in scope only)"]
  E --> PE["Post-exploitation<br/>privesc, lateral, objective"]
  PE --> RP["Reporting<br/>& debrief"]
  PE -.new hosts found.-> R
```

**Documents you need before any packet is sent:**

| Document | What it fixes |
|---|---|
| **Authorisation letter** | Signed by someone who actually owns the systems (not just your contact). Third-party hosting and cloud need their own policy check. |
| **Scope** | Exact IP ranges, domains, apps, accounts. What is **out** of scope is as important as what is in. |
| **Rules of engagement (RoE)** | Testing windows, allowed techniques (DoS? phishing? physical? social engineering?), data handling, what to do with credentials found. |
| **Contacts & escalation** | Who to call at 2 a.m., a "stop testing" code word, and how to report a critical finding or evidence of a *real* intrusion. |
| **Objectives** | For red teams: "read the payroll share", "get domain admin", not "find everything". |

## Linux / Windows

=== "Linux"

    ```bash
    # Keep evidence of what you did, from minute one
    mkdir -p ~/engagements/acme-2026/{scope,scans,loot,notes,screens}
    script -a ~/engagements/acme-2026/notes/terminal-$(date +%F).log   # record the terminal session

    # Turn the scope into a file that every tool reads, and check targets against it
    cat scope/in-scope.txt      # 10.10.20.0/24, app.lab.local, ...
    cat scope/out-of-scope.txt  # 10.10.20.1 (router), prod-db.lab.local, ...
    nmap -sL -n -iL scope/in-scope.txt --excludefile scope/out-of-scope.txt | grep 'Nmap scan report' | wc -l
    ```

=== "Windows"

    ```powershell
    # Same habits on a Windows attack box
    New-Item -ItemType Directory -Path C:\Engagements\acme-2026\scope,C:\Engagements\acme-2026\notes -Force
    Start-Transcript -Path "C:\Engagements\acme-2026\notes\ps-$(Get-Date -Format yyyyMMdd).log" -Append
    Get-Content C:\Engagements\acme-2026\scope\in-scope.txt
    ```

Timestamps matter: write down your source IP and the UTC time of each significant action. The
blue team will use them to separate your activity from a real attacker's.

## Red view
- **Stay in scope.** An IP that "looks related" is not in scope until it's added in writing. A
  shared hosting IP may serve other customers. Cloud providers publish their own testing policies.
- **Don't break things.** Avoid DoS-prone checks unless they're allowed, prefer read-only proof
  (a screenshot of access, a file listing) over changing data, and clean up what you create.
- **Credentials and data** you find are sensitive. Store them encrypted, use them only as the RoE
  allow, and destroy them at the end.
- **A real intruder's tracks** (unknown web shells, odd accounts) mean stop and call the contact.
- **Map your work to ATT&CK** ([tactics](https://attack.mitre.org/tactics/enterprise/)) so the
  report tells defenders which behaviours to look for.
- Read [Ethics & legal](../ethics-and-legal.md): testing without written permission is a crime in
  most countries, even with good intentions.

## Blue view
- **Artifacts:** a well-run test is visible. Ask for the testers' source IPs, test windows and
  their activity log, and keep your own record of what the SOC saw and when.
- **Detection:** treat each test as a free detection exercise. For each phase, write down what
  alerted, what was logged but not alerted, and what left no trace at all. That list becomes your
  detection backlog ([purple team](../50-purple-team/index.md)).
- **Prevention / process:**
    - Choose the type of test that matches the question: don't buy a "red team" if you've never
      had a vulnerability assessment.
    - Keep the RoE and the emergency contacts somewhere the on-call SOC can find them.
    - Decide in advance whether the SOC is told about the test (a pentest) or not (a red team,
      with a "white cell" who can de-conflict).
- **D3FEND:** n/a (process, not a technique).

## Lab it
1. **Lab:** your [home lab](../lab/index.md), with the vulnerable targets from
   [web & CVE targets](../lab/web-and-cve-targets.md).
2. **Write the paperwork** for a pretend client ("you", owner of the lab): a one-page scope with
   in-scope and out-of-scope addresses, RoE (hours, no DoS, no data changes), contacts and a stop
   word. The [Red Team Guide](https://redteam.guide/) has free templates.
3. **Run** a short discovery scan with the scope and exclude files, and keep the terminal log.
4. **Blue side:** compare your log with what your [SIEM](../lab/siem-stack.md) recorded for the same
   window. Did you stay inside the agreed hours and ranges?

## Check yourself
1. What's the difference between a penetration test and a red team exercise?
2. Who can sign an authorisation letter, and why isn't "my contact said OK" enough?
3. Name four things the rules of engagement must cover.
4. You find a web shell you didn't upload. What do you do?
5. Why should a tester record their source IP and UTC timestamps?

## Go deeper
- [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final): the classic public testing methodology.
- [Red Team Guide](https://redteam.guide/): free RoE, plan and report templates.
- [OSSTMM 3](https://www.isecom.org/OSSTMM.3.pdf): rigorous on scope and channels.
- [TIBER-EU](https://www.ecb.europa.eu/paym/cyber-resilience/tiber-eu/html/index.en.html): how regulated red team tests are scoped and controlled.
- [OWASP Web Security Testing Guide](https://owasp.org/projects/web-security-testing-guide): the web methodology.
- Next: [OSINT & reconnaissance](osint-recon.md) · [reporting](reporting.md)
