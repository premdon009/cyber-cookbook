# Web: OWASP Top 10 hands-on

**Level:** L2 · **Platforms:** web (attack box on Linux or Windows) · **ATT&CK:** [T1190](https://attack.mitre.org/techniques/T1190/), [T1505.003](https://attack.mitre.org/techniques/T1505/003/) · **Lab:** DVWA, OWASP Juice Shop, PortSwigger Academy

## What & why
Web applications are the front door of most organisations, and exploiting a public-facing app
([T1190](https://attack.mitre.org/techniques/T1190/)) is one of the most common ways in. The
**OWASP Top 10** is a consensus list of the most critical web risk categories, and the current
release is the **2025** edition. It's an awareness document, not a testing checklist (that's the
[WSTG](https://owasp.org/projects/web-security-testing-guide)), but it's the shared vocabulary
of developers, testers and auditors. This note walks each category with a lab to practise on and the
fix. It builds on [HTTP, TLS & sessions](../00-foundations/http-tls-sessions.md). L2 material;
[web deep dives](web-deep-dives.md) goes further.

## How it works

| # | OWASP Top 10:2025 | The bug in one line | Practise on | Fix |
|---|---|---|---|---|
| A01 | **Broken Access Control** (includes SSRF) | The server trusts the client to say what it may access (change `id=123` to `124`) | Juice Shop, PortSwigger *Access control* | Check authorisation server-side on every request; deny by default |
| A02 | **Security Misconfiguration** | Defaults, debug pages, verbose errors, open cloud storage, missing headers | Juice Shop, DVWA (security level *low*) | Hardened, repeatable config; remove what isn't used |
| A03 | **Software Supply Chain Failures** | Vulnerable or malicious dependencies, compromised build pipeline | Juice Shop (*Vulnerable Components*) | SBOM, dependency scanning, pinned and signed artifacts |
| A04 | **Cryptographic Failures** | Plaintext transport, weak hashing of passwords, hard-coded keys | Juice Shop | TLS everywhere; Argon2id/bcrypt for passwords; key management |
| A05 | **Injection** (SQL, OS command, XSS...) | User input becomes part of a query or command | DVWA *SQLi/Command/XSS*, PortSwigger | Parameterised queries, output encoding, no shell calls with user input |
| A06 | **Insecure Design** | The flaw is in the logic (e.g. unlimited coupon use), not the code | PortSwigger *Business logic* | Threat modelling, abuse cases, rate limits |
| A07 | **Authentication Failures** | Credential stuffing, weak reset flows, session fixation | DVWA *Brute Force*, PortSwigger *Authentication* | MFA, breached-password checks, rate limiting, secure session handling |
| A08 | **Software or Data Integrity Failures** | Trusting unsigned updates or serialized objects | PortSwigger *Insecure deserialization* | Signatures, integrity checks, don't deserialize untrusted data |
| A09 | **Security Logging and Alerting Failures** | Attacks happen, nobody sees them | Your own SIEM watching the lab | Log auth, access-control failures and input validation failures; alert on them |
| A10 | **Mishandling of Exceptional Conditions** | Errors fail *open*, leak stack traces, or leave inconsistent state | Juice Shop (error handling challenges) | Fail closed; generic error pages; handle every error path |

**Why injection happens**, in one picture: data and code share a channel.

```mermaid
flowchart LR
  U["User input:<br/>name = O'Brien"] --> C{"Built by string<br/>concatenation?"}
  C -- yes --> Q1["SELECT ... WHERE name = 'O'Brien'<br/>→ syntax error = injectable"]
  C -- no, parameterised --> Q2["SELECT ... WHERE name = ?<br/>value sent separately → safe"]
```

## Linux / Windows

=== "Linux"

    ```bash
    # Run the targets locally (Docker), never exposed beyond localhost
    docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop
    docker run --rm -p 127.0.0.1:8080:80 vulnerables/web-dvwa   # community image; or build from the DVWA repo

    # Proxy your browser through Burp Community or ZAP (127.0.0.1:8080 by default; move DVWA if they clash)
    zaproxy &                     # ZAP: passive scan while you browse, then review the alerts

    # Quick, safe checks against your own app
    curl -sI http://127.0.0.1:3000 | grep -iE 'content-security|x-frame|strict-transport|server'
    ```

=== "Windows"

    ```powershell
    # Same containers with Docker Desktop, bound to localhost only
    docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop
    (Invoke-WebRequest http://127.0.0.1:3000 -Method Head).Headers
    ```

**Testing method** for any input: find every place the app takes input (URL, body, headers,
cookies), send a character that breaks the expected syntax (`'`, `"`, `<`, `;`), and watch for a
change in behaviour: an error, a different length, a delay. Then confirm in the lab with the
app's source or the lab's hints. Juice Shop's built-in score board and PortSwigger's solutions
explain each one.

## Red view
Only on DVWA, Juice Shop, PortSwigger's labs, or an app you're authorised to test; read
[Ethics & legal](../ethics-and-legal.md) first.

- **Map the app first:** browse everything through the proxy, read the JavaScript, list the API
  endpoints and roles. Most access-control bugs (A01) are found by comparing what two users can do.
- **Access control and IDOR** are the most common serious findings and need no special tool:
  replay a request as a different user and see if it works.
- **Injection** leads to data theft (SQLi), code execution (command injection) or session theft
  (XSS). On a server, code execution often ends in a **web shell** ([T1505.003](https://attack.mitre.org/techniques/T1505/003/)).
- **Automate later.** Scanners (ZAP, Nuclei, sqlmap) find the obvious; logic and access-control
  flaws need a human. Learn each class by hand in PortSwigger Academy first.

## Blue view
- **Artifacts:**
    - Web server and WAF logs: injection characters in parameters, 500 errors after odd input,
      many 403/401 then a 200, one session hitting many object IDs.
    - App logs (if A09 is done right): failed authorisation checks, input-validation failures.
    - On the host: the web server process spawning a shell is the classic web-shell sign.
- **Detection:** a Sigma sketch for that last one (SigmaHQ has tuned versions):

    ```yaml
    title: Web server process spawns a shell (lab sketch)
    logsource: { product: linux, category: process_creation }
    detection:
      parent:
        ParentImage|endswith: ['/nginx', '/apache2', '/httpd', '/php-fpm', '/node', '/java']
      child:
        Image|endswith: ['/sh', '/bash', '/dash', '/python3', '/perl', '/nc']
      condition: parent and child
    falsepositives: [apps that legitimately run helpers; allow-list by command line]
    level: high
    ```

    The Windows version looks for `w3wp.exe` spawning `cmd.exe` or `powershell.exe`.
- **Prevention / hardening:**
    - Secure coding: parameterised queries, output encoding, central authorisation checks.
    - Verify against [OWASP ASVS](https://asvs.owasp.org/) and use the
      [Cheat Sheet Series](https://cheatsheetseries.owasp.org/) for each fix.
    - Security headers (CSP, HSTS, `X-Content-Type-Options`), and a WAF as a backstop, not a fix.
    - Dependency scanning and an SBOM (A03), and run the web server as an unprivileged user that
      can't write to its own web root.
- **D3FEND:** Input validation and output encoding fall under *Harden → Application Hardening*;
  Process Spawn Analysis for the web-shell signal (see [D3FEND](https://d3fend.mitre.org/)).

## Lab it
1. **Lab:** [OWASP Juice Shop](https://owasp.org/projects/juice-shop) and [DVWA](https://github.com/digininja/DVWA)
   on localhost, plus [PortSwigger Academy](https://portswigger.net/web-security) apprentice labs.
2. **Attack side:** solve at least one challenge per Top 10 category in Juice Shop (use its score
   board). In DVWA, do SQL injection and command injection at *low*, then read the *impossible*
   level's source to see the fix.
3. **Detection side:** forward the container's web logs (or the reverse proxy's) to your
   [SIEM](../lab/siem-stack.md). Find your injection attempts, and write a rule for one of them.
4. **Fix:** for each challenge you solved, write the one-line fix and the ASVS requirement it meets.

## Check yourself
1. Which category is #1 in the 2025 list, and why is it hard for scanners to find?
2. What does a parameterised query change about how input reaches the database?
3. Why is a WAF a backstop rather than the fix?
4. What process relationship suggests a web shell on Linux? On Windows/IIS?
5. Which 2025 category is new and focuses on dependencies and build pipelines?

## Go deeper
- [OWASP Top 10](https://owasp.org/projects/top-ten): the 2025 list, with the reasoning for each category.
- [PortSwigger Web Security Academy](https://portswigger.net/web-security): free labs for every class.
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/) · [OWASP WSTG](https://owasp.org/projects/web-security-testing-guide) · [OWASP API Security Top 10](https://api-security.owasp.org/).
- [Burp Suite Community](https://portswigger.net/burp/communitydownload) 🟡 · [ZAP](https://www.zaproxy.org/).
- Case study (A03): [Shai-Hulud npm worm](../90-case-studies/supply-chain/shai-hulud-npm-worm.md) — a malicious dependency that spreads through install-time scripts.
- Next: [web deep dives](web-deep-dives.md)
