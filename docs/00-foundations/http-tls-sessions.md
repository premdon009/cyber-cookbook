# HTTP/HTTPS, TLS, cookies, sessions

**Level:** L0 · **Platforms:** Linux / Windows · **ATT&CK:** [T1539](https://attack.mitre.org/techniques/T1539/), [T1550.004](https://attack.mitre.org/techniques/T1550/004/), [T1071.001](https://attack.mitre.org/techniques/T1071/001/) · **Lab:** PortSwigger Web Security Academy, Juice Shop

## What & why
Most of what an organisation exposes to the internet speaks HTTP, and so do most C2 frameworks,
because HTTPS blends in with normal traffic. Web hacking, phishing with session theft, API abuse and
proxy-log hunting all assume you can read a raw HTTP exchange, understand how TLS proves a server's
identity, and see how a "logged-in" state is kept on top of a stateless protocol. That last part,
cookies and sessions, is where many real compromises happen: an attacker who steals a session
cookie doesn't need the password or the MFA code. This is the L0 base for the web part of
[Red team](../30-red-team/index.md).

## How it works

### An HTTP exchange
HTTP/1.1 is plain text. The client sends a request line, headers, a blank line and an optional body.
The server answers with a status line, headers and a body.

```http
POST /login HTTP/1.1
Host: shop.lab.test
User-Agent: Mozilla/5.0
Content-Type: application/x-www-form-urlencoded
Content-Length: 29

username=alice&password=S3cret

HTTP/1.1 302 Found
Location: /account
Set-Cookie: session=8f3a1c...; Path=/; Secure; HttpOnly; SameSite=Lax
```

- **Methods:** `GET` (read), `POST` (submit), `PUT`/`PATCH` (update), `DELETE`, `HEAD`
  (headers only) and `OPTIONS` (CORS preflight).
- **Status classes:** `1xx` informational, `2xx` success, `3xx` redirect, `4xx` client error
  (`401` unauthenticated, `403` forbidden, `404` not found) and `5xx` server error. A burst of
  `401`/`403` means brute force or probing. A burst of `404` means content discovery.
- **Headers that matter for security:** `Host` (virtual hosting, host-header attacks), `Cookie` /
  `Set-Cookie`, `Authorization` (Basic is only base64, Bearer carries a token), `Referer`, `Origin`,
  `User-Agent`, `X-Forwarded-For` (set by proxies and trivially spoofed by clients),
  `Content-Security-Policy` and `Strict-Transport-Security`.
- **Versions:** HTTP/2 is binary and multiplexed over one TLS connection. HTTP/3 runs over QUIC
  (UDP 443), which many older inspection tools can't decode.

### Sessions and cookies
HTTP is stateless, so after login the server issues a random **session ID** (or a signed token such
as a JWT) in `Set-Cookie`. The browser sends it back on every request, and that value *is* the
login. Its cookie attributes decide how well it is protected:

| Attribute | Effect | If missing |
|---|---|---|
| `Secure` | sent only over HTTPS | leaks over any plain-HTTP request |
| `HttpOnly` | JavaScript can't read it | XSS can read `document.cookie` and steal it |
| `SameSite=Lax/Strict` | not sent on most cross-site requests | wider CSRF exposure (`None` needs `Secure`) |
| `Domain` / `Path` | scope | an over-broad `Domain=.example.com` shares it with every subdomain |
| `Max-Age` / `Expires` | lifetime | a "session" cookie lives until the browser closes, and some browsers restore it |
| `__Host-` prefix | forces `Secure`, `Path=/` and no `Domain` | |

Good session hygiene: issue a fresh ID at login (which prevents session fixation), invalidate it on
the server at logout, use idle and absolute timeouts, and ask the user to re-authenticate for
sensitive actions.

### TLS: confidentiality, integrity and server identity
TLS 1.3 (RFC 8446) finishes its handshake in one round trip:

```mermaid
sequenceDiagram
  participant C as Browser
  participant S as Server
  C->>S: ClientHello (versions, cipher suites, key_share, SNI=shop.lab.test, ALPN=h2)
  S-->>C: ServerHello (chosen suite, key_share)
  Note over C,S: both derive handshake keys (ECDHE)
  S-->>C: {EncryptedExtensions, Certificate, CertificateVerify, Finished}
  C->>S: {Finished}
  Note over C,S: application data (HTTP) encrypted with session keys
```

- **Key exchange:** ephemeral (EC)DHE gives *forward secrecy*, so stealing the server's private key
  later doesn't decrypt old traffic.
- **Server identity:** the server sends a certificate chain (leaf, then intermediates). The client
  checks that each signature leads to a **trusted root** in its store, that the name matches (SAN),
  that the dates are valid and that the certificate isn't revoked. That's PKI, explained in
  [crypto basics](crypto-basics.md).
- **What stays visible:** in TLS 1.3 the certificate is encrypted, but the **SNI** (the hostname)
  in the ClientHello is still cleartext unless Encrypted Client Hello is used. So are the IPs, the
  timing and the sizes. Defenders rely on SNI, certificate fields (older TLS) and client
  fingerprints such as JA3/JA4.
- **HSTS** (`Strict-Transport-Security: max-age=...; includeSubDomains`) tells the browser to
  refuse plain HTTP for that site, which defeats SSL-stripping downgrades.

## Linux / Windows

=== "Linux"

    ```bash
    curl -v https://example.org/ -o /dev/null          # handshake summary + request/response headers
    curl -sI https://example.org/                       # headers only (HEAD)
    curl -s -c jar.txt -b jar.txt https://example.org/  # keep cookies across requests
    openssl s_client -connect example.org:443 -servername example.org -brief </dev/null
    openssl s_client -connect example.org:443 -servername example.org </dev/null 2>/dev/null \
      | openssl x509 -noout -subject -issuer -dates -ext subjectAltName
    ls /etc/ssl/certs | head                            # system trust store (Debian/Ubuntu)
    ```

=== "Windows"

    ```powershell
    curl.exe -v https://example.org/ -o NUL            # Windows 10+ ships curl.exe
    $r = Invoke-WebRequest https://example.org/ -SessionVariable s
    $r.StatusCode; $r.Headers; $s.Cookies.GetCookies('https://example.org')
    # inspect the server certificate
    $tcp = [Net.Sockets.TcpClient]::new('example.org', 443)
    $ssl = [Net.Security.SslStream]::new($tcp.GetStream())
    $ssl.AuthenticateAsClient('example.org')
    $ssl.SslProtocol
    [Security.Cryptography.X509Certificates.X509Certificate2]$ssl.RemoteCertificate |
      Select-Object Subject, Issuer, NotBefore, NotAfter
    $tcp.Dispose()
    Get-ChildItem Cert:\LocalMachine\Root | Select Subject, NotAfter   # trusted roots
    ```

## Red view
Use these only in your own lab or with written permission. See [ethics and legal](../ethics-and-legal.md).

- **Session theft:**
    - Stealing the cookie ([T1539](https://attack.mitre.org/techniques/T1539/) Steal Web Session
      Cookie) through XSS when `HttpOnly` is missing, infostealer malware that reads the browser's
      cookie store, or a sniffed cleartext request.
    - Then replaying it ([T1550.004](https://attack.mitre.org/techniques/T1550/004/) Use Alternate
      Authentication Material: Web Session Cookie). MFA has already been satisfied, so it doesn't
      help.
- **Adversary-in-the-middle phishing** ([T1557](https://attack.mitre.org/techniques/T1557/)): a
  reverse proxy that looks like the real login page relays the user's credentials and MFA, then
  keeps the resulting session cookie. Phishing-resistant MFA (FIDO2/passkeys) defeats it because the
  key is bound to the real origin.
- **Downgrade and stripping:** without HSTS, an attacker in the middle (see
  [ARP spoofing](dns-dhcp-arp-icmp.md)) can keep the victim on plain HTTP.
- **Server-side weaknesses:** a predictable session ID, an ID that isn't rotated at login (fixation),
  no server-side logout, or long-lived JWTs that can't be revoked. PortSwigger's authentication and
  JWT topics cover these.
- **C2 over HTTPS** ([T1071.001](https://attack.mitre.org/techniques/T1071/001/) Web Protocols,
  [T1573](https://attack.mitre.org/techniques/T1573/) Encrypted Channel): beacons that look like
  ordinary web traffic, often to newly registered domains or to cloud services.
- **Initial access:** exploiting public web apps ([T1190](https://attack.mitre.org/techniques/T1190/))
  starts with reading their HTTP. That's the [Red team](../30-red-team/index.md) section.

## Blue view
- **Artifacts:**
    - Web server access logs: `/var/log/nginx/access.log`, `/var/log/apache2/access.log`, and IIS
      `C:\inetpub\logs\LogFiles\W3SVC*\`.
    - Reverse-proxy, WAF and forward-proxy logs.
    - Zeek `http.log` (cleartext only), `ssl.log` (SNI, version, JA3/JA4 if enabled) and `x509.log`.
    - Identity-provider sign-in logs, which show a session reused from a new IP or ASN.
    - Endpoint: a non-browser process opening a browser's cookie database.
- **Detection ideas:**
    - The same session ID used from two countries or ASNs within minutes.
    - Impossible travel after a login, or a token used with a different user-agent than the one
      that logged in.
    - Bursts of `401`/`403` from one IP.
    - Beaconing: requests at a regular interval with small, similar sizes to a rare domain.
    - Self-signed or very new certificates on outbound TLS.
    - A starter `jq` query for Zeek `ssl.log` that ranks rare SNIs:

    ```bash
    jq -r '.server_name // empty' ssl.log | sort | uniq -c | sort -n | head -20
    ```

- **Prevention / hardening:**
    - Set `Secure; HttpOnly; SameSite=Lax` (or `Strict`) on every session cookie, and prefer the
      `__Host-` prefix.
    - Rotate the session ID at login, keep timeouts short and invalidate sessions on the server.
    - Turn on HSTS with `includeSubDomains`, use TLS 1.2+ only, and redirect HTTP to HTTPS.
    - Use phishing-resistant MFA and conditional access or token binding where your IdP supports it.
    - Follow the OWASP Session Management and HSTS cheat sheets below.
- **D3FEND:** Network Traffic Analysis (D3-NTA) for beaconing and rare SNIs. See [D3FEND](https://d3fend.mitre.org/).

## Lab it
1. **Labs:** [PortSwigger Web Security Academy](https://portswigger.net/web-security) (free, in
   the browser, with Burp Suite Community), and [OWASP Juice Shop](../lab/web-and-cve-targets.md)
   on your lab Docker host.
2. **Attack side:** proxy your browser through Burp, log in to Juice Shop, and find the session
   cookie or token and its attributes. Is `HttpOnly` set? Is the token a JWT? Decode its payload. Then
   do the Academy's apprentice-level *Authentication* labs.
3. **Detection side:** put Juice Shop behind nginx in the lab (or read its container logs), replay
   the session from a second browser profile, and find both sessions in the access log. Write the
   query that would flag "same token, two user-agents".
4. **TLS drill:** run `openssl s_client` against your lab nginx with a self-signed certificate and
   read the verification error. Then add your lab CA to the trust store and run it again.

## Check yourself
1. Which cookie attribute stops JavaScript from reading a session cookie, and which one stops it
   from being sent over HTTP?
2. Why doesn't a stolen session cookie trigger an MFA prompt?
3. In a TLS 1.3 connection, what can a passive network monitor still see?
4. What does HSTS protect against, and what is its weakness on a user's very first visit?
5. Which status-code patterns in an access log suggest brute force, and which suggest content
   discovery?

??? success "Answers"
    1. `HttpOnly` stops JavaScript from reading it. `Secure` stops it from being sent over plain HTTP.
    2. The cookie *represents* a session that already completed MFA. The server just checks the
       cookie.
    3. IPs, ports, timing and sizes, the SNI hostname (unless ECH is used), the ClientHello
       parameters (so JA3/JA4 fingerprints) and the ALPN.
    4. It protects against SSL stripping and downgrade to plain HTTP. On a first visit, before the
       header has been seen, the browser can still be stripped; the HSTS preload list closes that gap.
    5. Many `401`/`403` responses or failed logins for one account or IP suggest brute force. A
       flood of `404`s across many paths suggests directory or content discovery.

## Go deeper
- [PortSwigger Web Security Academy](https://portswigger.net/web-security) - the best free web
  security course; start with the HTTP basics and authentication topics.
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) -
  what a well-built session looks like.
- [OWASP HTTP Strict Transport Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html)
- [RFC 8446: TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446) and
  [RFC 9110: HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110) - the primary specs, to look
  things up in rather than read cover to cover.
