# Web deep dives: auth, access control, SSRF, deserialization

**Level:** L3 · **Platforms:** web · **ATT&CK:** [T1190](https://attack.mitre.org/techniques/T1190/), [T1552.005](https://attack.mitre.org/techniques/T1552/005/), [T1078](https://attack.mitre.org/techniques/T1078/), [T1539](https://attack.mitre.org/techniques/T1539/) · **Lab:** PortSwigger Academy (practitioner labs)

## What & why
After the [OWASP Top 10](web-owasp-top10.md) tour, four classes deserve a closer look because they
cause most serious real-world web compromises and because scanners mostly miss them:
**authentication** (who are you?), **access control** (what may you do?), **SSRF** (making the
server fetch things for you) and **insecure deserialization** (turning attacker data back into
live objects). Each one is a *design* problem, so the fix is a pattern, not a patch. L3 material,
built on [HTTP, TLS & sessions](../00-foundations/http-tls-sessions.md).

## How it works

**1. Authentication.** The weak points are rarely the login form itself:

| Weak point | What goes wrong | Fix |
|---|---|---|
| Password login | No rate limit → credential stuffing and spraying | Rate limits, breached-password checks ([password attacks](password-attacks.md)), MFA |
| Reset flow | Guessable or leaked reset tokens; the reset link built from the `Host` header | Long random single-use tokens; build links from configuration |
| MFA | Step can be skipped by going straight to the next URL | Enforce state server-side |
| Sessions / JWT | Tokens not invalidated on logout; JWT `alg` or key not checked | Server-side session store, or strict JWT validation with a fixed algorithm and key |
| OAuth / OIDC | Unvalidated `redirect_uri`, missing `state` | Exact redirect allow-lists, `state` + PKCE |

**2. Access control.** Two directions:
*horizontal* (user A reads user B's order: **IDOR**) and *vertical* (a user reaches an admin
function). The cause is the same: the check is missing on the server, or done only in the UI.

**3. SSRF.** The app fetches a URL the user supplies (avatar from URL, webhook, PDF renderer).
If it doesn't restrict where, the request comes **from the server**, inside the trust boundary:

```mermaid
sequenceDiagram
  participant A as Attacker
  participant W as Web app (in cloud VPC)
  participant M as Metadata service 169.254.169.254
  participant I as Internal admin API
  A->>W: POST /fetch?url=http://internal-admin/
  W->>I: GET / (trusted: comes from inside)
  I-->>W: admin page
  W-->>A: response relayed
  A->>W: url = metadata credentials path
  W->>M: GET (IMDSv1 needs no token)
  M-->>W: temporary cloud credentials
```

The cloud metadata case ([T1552.005](https://attack.mitre.org/techniques/T1552/005/)) turned SSRF
into full cloud account compromise in several well-known breaches. AWS **IMDSv2** requires a
session token obtained with a `PUT` request and a hop limit, which defeats most SSRF.

**4. Insecure deserialization.** Formats like Java serialization, .NET `BinaryFormatter`, Python
`pickle` and PHP `unserialize` can rebuild arbitrary object types. If the input is attacker-controlled,
existing classes in the app ("gadgets") can be chained so that just *loading* the data runs code.
The lesson is structural: **never deserialize untrusted data with a type-preserving format**.
Use JSON with a fixed schema, or sign the data and verify before parsing.

## Linux / Windows

=== "Linux"

    ```bash
    # Defender's checks you can run on your own systems

    # Is this EC2 instance still allowing IMDSv1? (AWS CLI, your account)
    aws ec2 describe-instances --query 'Reservations[].Instances[].[InstanceId,MetadataOptions.HttpTokens]' --output table
    aws ec2 modify-instance-metadata-options --instance-id i-0123 --http-tokens required --http-put-response-hop-limit 1

    # Find risky deserialization calls in your own code base
    grep -rnE 'pickle\.loads|yaml\.load\(|ObjectInputStream|BinaryFormatter|unserialize\(' src/

    # Find server-side URL fetches that take user input (review each one)
    grep -rnE 'requests\.(get|post)\(|urlopen\(|HttpClient|file_get_contents\(' src/
    ```

=== "Windows"

    ```powershell
    # .NET code review: BinaryFormatter is obsolete for exactly this reason
    Select-String -Path .\src\*.cs -Pattern 'BinaryFormatter|NetDataContractSerializer|LosFormatter|TypeNameHandling'
    # Json.NET is safe by default; TypeNameHandling other than None re-opens the problem
    ```

## Red view
Practise only in PortSwigger's labs or apps you're authorised to test; read
[Ethics & legal](../ethics-and-legal.md) first.

- **Auth:** test every step of login, reset, MFA and logout as a separate request; try skipping,
  replaying and reordering them. Session theft maps to [T1539](https://attack.mitre.org/techniques/T1539/),
  and logging in with valid stolen credentials to [T1078](https://attack.mitre.org/techniques/T1078/).
- **Access control:** use two accounts of each role and replay each request with the other's
  session (Burp's Autorize-style extensions help). Check APIs, not just pages; the
  [API Security Top 10](https://api-security.owasp.org/) ranks BOLA (object-level authorisation) first.
- **SSRF:** find every feature that fetches a URL; check what the server can reach (internal
  services, metadata). Allow-list bypasses (redirects, DNS rebinding, alternative IP notations) are
  covered in PortSwigger's labs.
- **Deserialization:** recognise serialized data (Java's `rO0` base64 prefix, PHP's `O:4:"User"`),
  then use the PortSwigger labs to learn how gadget chains work. Public chain generators exist;
  using them outside a lab is the line not to cross.

## Blue view
- **Artifacts:**
    - Auth: bursts of failed logins across many accounts from one IP (spraying) or one account
      from many IPs (stuffing); password resets followed by logins from a new location.
    - Access control: one session requesting many sequential object IDs; 403s followed by a 200.
    - SSRF: outbound requests from web servers to internal ranges or `169.254.169.254`; in AWS,
      CloudTrail showing instance-role credentials used from an IP outside your account.
    - Deserialization: the app server's process spawning a shell (see the
      [Top 10 note's Sigma rule](web-owasp-top10.md)), Java stack traces mentioning `readObject`.
- **Detection:** a cloud-side example. AWS GuardDuty has a finding type for instance credentials
  used outside AWS; in your SIEM, alert when a role session's `sourceIPAddress` isn't one of your
  instances. On the network, alert on web tier → metadata or web tier → admin subnet flows.
- **Prevention / hardening:**
    - **Auth:** MFA (phishing-resistant where possible), rate limits, breached-password checks,
      server-side session invalidation. Follow the OWASP Authentication and Session Management cheat sheets.
    - **Access control:** one central authorisation layer, deny by default, object ownership checked
      on every request; tests for "user A can't read B's object" in CI.
    - **SSRF:** allow-list destinations, resolve and check the IP after DNS (block private,
      link-local, loopback), disable redirects, put fetchers in a network segment with no internal
      access, enforce IMDSv2.
    - **Deserialization:** don't accept serialized objects from users; use JSON with schemas; if
      you must, sign and verify first and restrict allowed types.
- **D3FEND:** Multi-factor Authentication (D3-MFA), Network Traffic Filtering (D3-NTF) for egress
  from web tiers, Process Spawn Analysis for deserialization-to-shell (see [D3FEND](https://d3fend.mitre.org/)).

## Lab it
1. **Lab:** [PortSwigger Web Security Academy](https://portswigger.net/web-security): the
   *Authentication*, *Access control*, *SSRF* and *Insecure deserialization* topics, apprentice then practitioner.
2. **Attack side:** for each topic, solve three labs and write one sentence on the root cause of each.
3. **Defender side:** take one lab's vulnerable behaviour and write the fix as code or config (an
   authorisation check, an SSRF allow-list function, a JSON schema instead of a serialized object).
4. **Cloud bonus:** in [flAWS 2](http://flaws2.cloud/) (*attacker* path), see how a metadata SSRF
   plays out on AWS, then read its *defender* path for the CloudTrail evidence.

## Check yourself
1. What's the difference between horizontal and vertical access control failures?
2. Why does SSRF matter more in the cloud than on-premises?
3. What two things does IMDSv2 add that stop most SSRF-to-credentials attacks?
4. Why is "loading data" enough to run code with insecure deserialization?
5. Name two places in a password reset flow that often go wrong.

## Go deeper
- [PortSwigger Web Security Academy](https://portswigger.net/web-security): the best free material on all four.
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/): Authentication, Authorization, SSRF Prevention, Deserialization.
- [OWASP API Security Top 10](https://api-security.owasp.org/) · [OWASP ASVS](https://asvs.owasp.org/).
- [flAWS 2](http://flaws2.cloud/): attacker and defender paths on AWS.
- Next: [password attacks](password-attacks.md) · [cloud & containers](../60-cloud-containers/index.md)
