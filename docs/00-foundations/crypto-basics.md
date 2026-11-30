# Crypto basics: hashing, symmetric, asymmetric, PKI

**Level:** L0 · **Platforms:** Linux / Windows · **ATT&CK:** [T1110.002](https://attack.mitre.org/techniques/T1110/002/), [T1552.004](https://attack.mitre.org/techniques/T1552/004/), [T1553.004](https://attack.mitre.org/techniques/T1553/004/) · **Lab:** CryptoHack, Cryptopals set 1

## What & why
Almost every security control rests on a few cryptographic tools: **hashes** (integrity, password
storage, IOCs), **symmetric ciphers** (fast bulk encryption), **asymmetric keys** (key exchange and
signatures), and **PKI** (who owns which public key). You don't need to design crypto, and you
never should. You do need to recognise weak choices (MD5 passwords, ECB mode, an unsalted hash, a
private key sitting in a repo, a rogue root CA) because those are what attackers look for. This note
is L0. TLS itself is in [HTTP/HTTPS, TLS, cookies, sessions](http-tls-sessions.md).

## How it works

**Encoding is not encryption.** Base64, hex and URL-encoding only change how bytes are written down.
Anyone can reverse them, and there is no key.

| Primitive | Does | Key? | Good choices today | Avoid |
|---|---|---|---|---|
| Hash | fixed-size fingerprint; one-way; any change gives a different hash | no | SHA-256, SHA-512, SHA-3, BLAKE2 | MD5, SHA-1 (collisions are practical) |
| Password hash | deliberately **slow** salted hash, so guessing is expensive | salt (not secret) | Argon2id, scrypt, bcrypt, PBKDF2 with a high iteration count | plain or unsalted SHA/MD5, NTLM-style MD4 |
| MAC | proves integrity **and** that the sender knew a shared key | shared | HMAC-SHA-256 | home-made `hash(key + msg)` |
| Symmetric cipher | encrypts with one shared key; fast | shared | AES-GCM, ChaCha20-Poly1305 (authenticated encryption, AEAD) | DES, 3DES, RC4, any cipher in ECB mode |
| Asymmetric | key **pair**: public key encrypts or verifies, private key decrypts or signs | pair | RSA ≥ 2048 (3072 for new keys), ECDSA P-256, Ed25519, X25519 for key exchange | RSA-1024, unauthenticated Diffie-Hellman |
| Signature | private key signs a hash; anyone with the public key can verify it | pair | Ed25519, ECDSA, RSA-PSS | MD5- or SHA-1-based signatures |

Real systems are **hybrid**: asymmetric crypto agrees on or protects a random symmetric key, and that
key encrypts the data. TLS, SSH, PGP and age all work this way.

```mermaid
sequenceDiagram
  participant A as Alice
  participant CA as Certificate Authority
  participant B as Bob (server)
  B->>CA: CSR (Bob's public key + name)
  CA-->>B: Certificate signed by the CA's private key
  A->>B: Hello
  B-->>A: Certificate (+ chain)
  Note over A: Verify the chain up to a root in the local trust store,<br/>check the name, dates and revocation
  A->>B: Key exchange (ephemeral ECDH, X25519)
  Note over A,B: Both derive the same symmetric session key
  A->>B: Data encrypted with AES-GCM / ChaCha20-Poly1305
```

**PKI in one paragraph:** an X.509 certificate binds a public key to a name and is signed by a
Certificate Authority. Your OS and browser ship a **trust store** of root CAs. A certificate is
trusted if its chain leads to one of those roots, the name matches, it is within its dates, and it
hasn't been revoked (CRL/OCSP). Public CAs also log every certificate they issue in **Certificate
Transparency** logs, which defenders can search for look-alike domains. Whoever can add a root to
your trust store can impersonate any site to you, which is why root-store changes matter.

**Salts and why speed is bad for passwords:** a salt is a random value stored next to each password
hash, so that two users with the same password get different hashes and precomputed tables don't
work. A fast hash such as SHA-256 lets a GPU try billions of guesses a second. Argon2id or bcrypt
cut that to thousands.

## Linux / Windows

=== "Linux"

    ```bash
    # Hashes: integrity and IOCs
    sha256sum /bin/ls
    echo -n 'hello' | sha256sum          # -n matters: a trailing newline changes the hash
    echo -n 'hello' | base64             # encoding, NOT encryption
    echo 'aGVsbG8=' | base64 -d

    # Symmetric file encryption: prefer a modern tool (age, or gpg --symmetric) to raw openssl enc
    age -p -o notes.txt.age notes.txt     # passphrase-based, authenticated
    gpg --symmetric --cipher-algo AES256 notes.txt

    # Asymmetric keys
    ssh-keygen -t ed25519 -C "lab key"   # new SSH key pair
    openssl genpkey -algorithm ed25519 -out key.pem
    openssl pkey -in key.pem -pubout

    # Certificates and TLS
    openssl s_client -connect example.com:443 -servername example.com </dev/null 2>/dev/null \
      | openssl x509 -noout -subject -issuer -dates -fingerprint -sha256
    openssl x509 -in cert.pem -noout -text | less
    ls /etc/ssl/certs | head              # the system trust store (Debian/Ubuntu)

    # How are local passwords hashed? ($y$ = yescrypt, $6$ = SHA-512-crypt)
    sudo awk -F: '$2 ~ /^\$/ {split($2,a,"$"); print $1, "$"a[2]"$"}' /etc/shadow
    ```

=== "Windows"

    ```powershell
    # Hashes
    Get-FileHash C:\Windows\System32\notepad.exe -Algorithm SHA256
    certutil -hashfile C:\Windows\System32\notepad.exe SHA256

    # Encoding, NOT encryption
    [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('hello'))

    # Certificates and the trust store
    Get-ChildItem Cert:\LocalMachine\Root | Select-Object Subject, Thumbprint, NotAfter
    Get-ChildItem Cert:\CurrentUser\Root  | Measure-Object     # user-level roots matter too
    certutil -verify -urlfetch .\cert.cer                       # build the chain and check revocation

    # Keys and disk encryption
    ssh-keygen -t ed25519                  # OpenSSH ships with Windows 10/11
    manage-bde -status C:                  # is BitLocker on, and with which protectors?
    ```

## Red view
Practise only on your own lab or on CryptoHack, Cryptopals and similar platforms; see
[Ethics & legal](../ethics-and-legal.md).

- **Offline password cracking
  ([T1110.002](https://attack.mitre.org/techniques/T1110/002/)):** once an attacker has a hash
  database (`/etc/shadow`, the Windows SAM or `NTDS.dit`, a leaked web database), they guess
  passwords offline, where no lockout applies. Fast or unsalted hashes (MD5, SHA-1, NTLM) fall quickly.
  Slow salted hashes with long passwords hold up. Dumping those stores is covered in the Linux and
  Windows sections.
- **Stolen keys ([T1552.004, Private Keys](https://attack.mitre.org/techniques/T1552/004/)):** SSH
  private keys without a passphrase, `.pem`/`.pfx` files, and cloud keys in repos and backups give
  access without cracking anything.
- **Trust attacks ([T1553.004, Install Root Certificate](https://attack.mitre.org/techniques/T1553/004/)):**
  adding a root CA lets an attacker intercept TLS
  ([T1557, Adversary-in-the-Middle](https://attack.mitre.org/techniques/T1557/)) or make
  malware look validly signed.
- **Crypto used against you:** ransomware encrypts data with the same strong algorithms
  ([T1486, Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/)), and malware hides
  its traffic in TLS or custom encryption
  ([T1573, Encrypted Channel](https://attack.mitre.org/techniques/T1573/)).
- **Implementation bugs, not maths:** real breaks come from bad modes (ECB leaks patterns), reused
  nonces, padding oracles, weak random numbers and missing certificate checks. Cryptopals teaches
  exactly these, in a sandbox.

## Blue view
- **Artifacts:**
    - New root certificates: on Windows, Sysmon event **13** on
      `HKLM\SOFTWARE\Microsoft\SystemCertificates\Root\Certificates\*` (and the `HKCU` equivalent);
      on Linux, changes to `/usr/local/share/ca-certificates/` followed by `update-ca-certificates`.
    - Private key files in odd places (`*.pem`, `id_*`, `*.pfx`, `*.kdbx`), found with the searches in
      [Searching and locating](searching-and-locating.md).
    - Hashes everywhere: file hashes in EDR and Sysmon (event 1 `Hashes`), and IOC lists you match
      against them.
    - Weak protocol use, for example Kerberos tickets using RC4 (event 4769 with encryption type
      `0x17`, covered in the Windows section) or TLS 1.0 handshakes in Zeek's `ssl.log`.
- **Detection:** a Sigma sketch for a root CA being added on Windows (SigmaHQ maintains a tuned
  version, see [sigmahq.io](https://sigmahq.io/)):

    ```yaml
    title: Root certificate added to the machine trust store (lab sketch)
    logsource: { product: windows, category: registry_set }
    detection:
      selection:
        TargetObject|contains: '\SystemCertificates\Root\Certificates\'
        TargetObject|endswith: '\Blob'
      condition: selection
    falsepositives: [Windows Update root refreshes, corporate CA rollouts; baseline thumbprints]
    level: medium
    ```

    For Linux, watch the trust store with auditd: `-w /usr/local/share/ca-certificates/ -p wa -k ca`.
- **Prevention / hardening:**
    - Passwords: Argon2id or bcrypt in your applications (see the
      [OWASP Password Storage cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)),
      long passphrases, MFA, and no password reuse between hash stores.
    - Keys: passphrases on SSH keys, keys in a vault or hardware token rather than in files, regular
      rotation, and secret scanning in repos.
    - TLS: TLS 1.2+ only, modern cipher suites, HSTS, and monitoring Certificate Transparency for your
      domains.
    - Data at rest: full-disk encryption (BitLocker, LUKS) on laptops and lab hosts.
    - Never write your own crypto. Use the library's high-level, authenticated API.
- **D3FEND:** Strong Password Policy (D3-SPP), Disk Encryption (D3-DENCR), and the certificate
  analysis techniques. See [d3fend.mitre.org](https://d3fend.mitre.org/).

## Lab it
1. **Lab:** [CryptoHack](https://cryptohack.org/) "Introduction" and "General" courses, then
   [Cryptopals](https://cryptopals.com/) set 1 (hex/base64, XOR, detect ECB), in Python (see
   [Python for security](python-for-security.md)).
2. **Attack side (your own lab):** on the lab Windows VM, create a self-signed certificate with
   `New-SelfSignedCertificate -DnsName lab.test -CertStoreLocation Cert:\CurrentUser\My`, export it,
   and import it into `Cert:\LocalMachine\Root`. That is the same change a rogue CA install makes.
3. **Detection side:** find the Sysmon event 13 for the new root in your SIEM, note its thumbprint,
   then remove the certificate and confirm that the removal is logged too.
4. **Linux side:** run `sha256sum` on a file, change one byte, hash it again, and compare. Then
   check which hash scheme your lab Linux VM uses in `/etc/shadow` (`$y$` or `$6$`).

## Check yourself
1. What is the difference between encoding, hashing and encryption? Give one example of each.
2. Why is SHA-256 a good file hash but a bad password hash?
3. What does a salt stop, and what doesn't it stop?
4. Why does almost everything (TLS, SSH, PGP) use both asymmetric and symmetric crypto?
5. An attacker adds a root certificate to a laptop. What can they now do, and where would you see it?

## Go deeper
- [CryptoHack](https://cryptohack.org/) - learn applied cryptography by breaking it, free.
- [Cryptopals](https://cryptopals.com/) - the classic hands-on challenges in real crypto bugs.
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/) - Password Storage, Cryptographic
  Storage and TLS cheat sheets.
- [OpenSecurityTraining2](https://ost2.fyi/) - free courses, including crypto and TLS internals at
  later levels.
- Related notes: [HTTP/HTTPS, TLS, cookies, sessions](http-tls-sessions.md),
  [SSH hardening](../10-linux/ssh-hardening.md), [Packet analysis](packet-analysis.md).
