# Applied cryptography attacks

**Level:** L4 · **Platforms:** any · **ATT&CK:** [T1557](https://attack.mitre.org/techniques/T1557/), [T1040](https://attack.mitre.org/techniques/T1040/) · **Lab:** [CryptoHack](https://cryptohack.org/), [Cryptopals](https://cryptopals.com/)

## What & why
Almost no real-world crypto breaks because the *algorithm* is broken — it breaks because of how the
algorithm is **used**: a reused nonce, an unauthenticated ciphertext, a timing side-channel, a padding
oracle, a predictable IV. "Applied cryptography attacks" is the discipline of spotting these misuse
patterns. It matters to defenders directly: it's how you review a protocol or a codebase and say "this
will leak" before an attacker does. This builds on [crypto basics](../00-foundations/crypto-basics.md)
and is best learned by doing — the two best free platforms are built exactly for it.

## How it works
Each classic attack maps to a specific misuse. The skill is pattern-recognition: see the misuse, know
the attack it enables, know the fix.

```mermaid
flowchart LR
  M[Crypto misuse] --> A[Enables an attack]
  M1[ECB mode] --> A1[Block patterns leak plaintext structure]
  M2[Unauthenticated CBC] --> A2[Padding oracle → decrypt]
  M3[Nonce/IV reuse] --> A3[Keystream reuse → XOR recovery]
  M4[Non-constant-time compare] --> A4[Timing side-channel on MAC/key]
```

The misuse-to-attack table — this *is* the note:

| Misuse | Attack it enables | Fix |
|---|---|---|
| ECB block mode | Identical plaintext blocks → identical ciphertext (patterns leak) | Use an AEAD mode (AES-GCM, ChaCha20-Poly1305) |
| Encrypt-without-authenticate (e.g. raw CBC) | **Padding oracle**: decrypt without the key | AEAD, or encrypt-then-MAC |
| Nonce / IV reuse (CTR, GCM, stream) | Keystream reuse → XOR two ciphertexts, recover both | Unique nonce per message; random or counter, never repeat |
| Non-constant-time comparison | **Timing attack** on MACs/tokens, [T1040](https://attack.mitre.org/techniques/T1040/)-adjacent | Constant-time compare (`hmac.compare_digest`) |
| Textbook/raw RSA, no padding | Malleability, chosen-ciphertext recovery | OAEP for encryption, PSS for signatures |
| Weak/absent key derivation | Offline cracking of password-derived keys | Argon2/scrypt/PBKDF2 with a salt |
| Downgrade / no TLS auth | [Adversary-in-the-Middle](https://attack.mitre.org/techniques/T1557/) | Pin/verify certs, disable legacy protocols |

## Linux / Windows

=== "Linux"

    ```bash
    # The attacker's first move is often just recognising the mode. ECB leaks visibly:
    # encrypt a bitmap with ECB vs CBC and the image is still recognisable under ECB.

    # Audit what a service you own negotiates (downgrade / weak-cipher review):
    testssl.sh -p -s -U --jsonfile tls.json <lab-host>:443   # protocols, cipher classes, known vulns
    sslscan --no-colour <lab-host>:443                       # fast list of accepted suites
    nmap --script ssl-enum-ciphers -p 443 <lab-host>         # graded A-F per suite

    # Pull just the serious findings out of testssl's JSON:
    jq -r '.[] | select(.severity == "HIGH" or .severity == "CRITICAL") | "\(.id)\t\(.finding)"' tls.json
    ```

=== "Windows"

    ```powershell
    # Windows' TLS stack is Schannel; its settings live in the registry. A missing key means
    # "OS default" (recent Windows already disables TLS 1.0/1.1); Enabled=0 means explicitly off.
    $base = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
    foreach ($p in 'SSL 3.0','TLS 1.0','TLS 1.1','TLS 1.2','TLS 1.3') {
      $k = Get-ItemProperty "$base\$p\Server" -ErrorAction SilentlyContinue
      '{0,-8} Enabled={1} DisabledByDefault={2}' -f $p, $k.Enabled, $k.DisabledByDefault
    }

    # Cipher suites in preference order, and the weak ones still enabled:
    Get-TlsCipherSuite | Where-Object Name -match '3DES|RC4|NULL|_CBC_' | Select-Object Name
    Disable-TlsCipherSuite -Name 'TLS_RSA_WITH_3DES_EDE_CBC_SHA'   # remove one (lab host)
    ```

## Red view
Crypto attacks here are **analysis and CTF practice**, not ready-made key-recovery tools against real
systems. Work them on [CryptoHack](https://cryptohack.org/) and [Cryptopals](https://cryptopals.com/),
or against your own code. Intercepting someone else's traffic is [AiTM](https://attack.mitre.org/techniques/T1557/)
and is illegal without authorisation — see [ethics & legal](../ethics-and-legal.md).

- Identify the misuse → apply the matching attack → recover plaintext/key (in a lab)
- Tools: [CryptoHack](https://cryptohack.org/) and [Cryptopals](https://cryptopals.com/) exercises; `openssl`, `nmap` ssl scripts for config review
- ATT&CK: [T1557](https://attack.mitre.org/techniques/T1557/) (Adversary-in-the-Middle), [T1040](https://attack.mitre.org/techniques/T1040/) (Network Sniffing)

## Blue view
- **Artifacts:** TLS handshake details in [Zeek](../40-blue-team/nsm-zeek-suricata.md) `ssl.log`
  (versions, cipher suites, cert validation failures), and code-review findings in CI
- **Detection:** alert on legacy TLS versions, weak cipher negotiation, certificate errors, and
  downgrade attempts on the wire; in CI, lint for ECB, reused IVs, and non-AEAD modes
- **Prevention / hardening:** use vetted high-level libraries (libsodium, Tink) and AEAD by default;
  never roll your own; unique nonces; constant-time comparisons; strong KDFs; modern TLS only with
  cert verification and (where it fits) [pinning](https://d3fend.mitre.org/technique/d3f:CertificatePinning/)
- **D3FEND:** [Message Encryption](https://d3fend.mitre.org/technique/d3f:MessageEncryption/),
  [Certificate Pinning](https://d3fend.mitre.org/technique/d3f:CertificatePinning/),
  [Credential Transmission Scoping](https://d3fend.mitre.org/technique/d3f:CredentialTransmissionScoping/)

### Detection in practice
**On the wire: what TLS actually got negotiated.** Zeek's `ssl.log` records the version and cipher
of every handshake it sees, so the network tells you which clients and servers still use legacy
protocols, whatever the config files claim:

```bash
# Legacy protocol versions or weak cipher families, with who was talking:
zeek-cut ts id.orig_h id.resp_h server_name version cipher < ssl.log |
  awk -F'\t' '$5 ~ /^(SSLv2|SSLv3|TLSv10|TLSv11)$/ || $6 ~ /RC4|3DES|NULL|EXPORT|anon/'

# Which servers still accept non-AEAD (CBC) suites? Count per server:
zeek-cut id.resp_h cipher < ssl.log | awk -F'\t' '$2 ~ /_CBC_/' | sort | uniq -c | sort -rn
```

Two other `ssl.log` signals are worth alerting on: a client that offers TLS 1.3 elsewhere but ends
up on TLS 1.0 with one server (a possible downgrade), and certificate validation failures if you
load Zeek's `validate-certs` policy script.

**In code: catch the misuse before it ships.** Most of the table above is visible to static
analysis. These [Semgrep](https://github.com/semgrep/semgrep) rules flag ECB mode and a MAC compared
with `==` in Python; run them in CI as a blocking check:

```yaml
rules:
  - id: aes-ecb-mode
    languages: [python]
    severity: ERROR
    message: ECB mode leaks plaintext patterns. Use an AEAD (AESGCM or ChaCha20Poly1305).
    pattern: cryptography.hazmat.primitives.ciphers.modes.ECB(...)
  - id: mac-compared-with-eq
    languages: [python]
    severity: WARNING
    message: Comparing a MAC with == leaks timing. Use hmac.compare_digest().
    pattern-either:
      - pattern: hmac.new(...).$DIGEST() == $X
      - pattern: $X == hmac.new(...).$DIGEST()
      - pattern: hmac.new(...).$DIGEST() != $X
      - pattern: $X != hmac.new(...).$DIGEST()
```

```bash
semgrep --metrics=off --config crypto-misuse.yml --error src/   # non-zero exit = finding
```

The same idea extends to other languages and misuses: hard-coded IVs, `random` instead of `secrets`
for tokens, `MD5`/`SHA1` for passwords, and disabled certificate verification (`verify=False`).

## Lab it
1. **Lab:** [CryptoHack](https://cryptohack.org/) and [Cryptopals](https://cryptopals.com/) (sets 1–2)
   for the attacks; for the defence, a Linux VM with Python, `testssl.sh` and Semgrep, plus one TLS
   server you own (an `nginx` container is enough).
2. **See ECB leak** with this short script (`pip install cryptography`):

    ??? example "ecb_demo.py"

        ```python
        """Show why ECB leaks: two identical plaintext blocks give two identical ciphertext blocks."""
        import os
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        
        key, iv = os.urandom(16), os.urandom(16)
        plaintext = b"ATTACK AT DAWN!!" * 2          # two identical 16-byte blocks
        
        for name, mode in [("ECB", modes.ECB()), ("CBC", modes.CBC(iv))]:
            enc = Cipher(algorithms.AES(key), mode).encryptor()
            ct = enc.update(plaintext) + enc.finalize()
            b1, b2 = ct[:16].hex(), ct[16:].hex()
            print(f"{name}: {b1} {b2}  identical={b1 == b2}")
        ```

3. **Attack side:** do the ECB and CBC padding-oracle challenges on Cryptopals or CryptoHack, and
   write down the one property of each mode that the attack relies on.
4. **Config audit:** enable TLS 1.0 and a CBC suite on your lab server, scan it with `testssl.sh`,
   capture a client handshake with Zeek, then restrict it to TLS 1.2+/AEAD and scan again.
5. **Code audit:** run the Semgrep rules on `ecb_demo.py` and on a small app of your own. Expected
   (hex values are random each run; output trimmed):

    ```text
    $ python3 ecb_demo.py
    ECB: ef2dbfadab16493bed9aa120b1f218a3 ef2dbfadab16493bed9aa120b1f218a3  identical=True
    CBC: fa72fb328cb4082374302211c95be64c 8881996d2b95f435740dd5dda6151d64  identical=False
    $ semgrep --metrics=off --config crypto-misuse.yml ecb_demo.py
       ❯❯❱ aes-ecb-mode
              ECB mode leaks plaintext patterns. Use an AEAD (AESGCM or ChaCha20Poly1305).
                8┆ for name, mode in [("ECB", modes.ECB()), ("CBC", modes.CBC(iv))]:
    $ zeek-cut id.resp_h version cipher < ssl.log
    10.10.0.20	TLSv10	TLS_RSA_WITH_AES_128_CBC_SHA
    ```

## Check yourself
1. Why does ECB mode leak information even though the block cipher itself is strong?
2. What single property makes a padding-oracle attack possible, and which construction removes it?
3. Why is `==` the wrong way to compare a MAC or token?
4. In `ssl.log`, which two fields tell you a connection used a legacy or non-AEAD configuration, and why check the wire as well as the server config?
5. Why does a Semgrep rule matching `hmac.new(...).hexdigest() == tag` catch a timing-attack risk that a TLS scan never could?

## Go deeper
- [CryptoHack](https://cryptohack.org/) — modern, interactive applied-crypto challenges
- [Cryptopals](https://cryptopals.com/) — the classic build-the-attacks-yourself course
- [Crypto basics](../00-foundations/crypto-basics.md) — the primitives these attacks exploit
