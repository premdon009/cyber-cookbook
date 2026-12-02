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
    # The attacker's first move is often just *recognising the mode*. ECB leaks visibly:
    #   encrypt a bitmap with ECB vs CBC and the image is still recognisable under ECB.
    # Inspect what a service negotiates (downgrade / weak-cipher review):
    nmap --script ssl-enum-ciphers -p 443 <lab-host>
    openssl s_client -connect <lab-host>:443 -tls1_2 </dev/null 2>/dev/null | openssl x509 -noout -text | head
    ```

=== "Windows"

    ```powershell
    # Review a service's TLS posture (constant-time / mode issues are code-level, but
    # protocol downgrade and weak ciphers are configuration you can audit):
    Test-NetConnection <lab-host> -Port 443
    # For code review, the patterns above are language-agnostic: look for ECB, reused IVs,
    # == on secrets, and missing AEAD.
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

## Lab it
1. Lab: [CryptoHack](https://cryptohack.org/) (interactive, graded) and [Cryptopals](https://cryptopals.com/) (set 1–2 to start)
2. Do the ECB and CBC sets — you'll *see* why ECB leaks and how an unauthenticated CBC falls to a padding oracle
3. Review a small app of your own: find one misuse from the table and fix it with an AEAD construction

## Check yourself
1. Why does ECB mode leak information even though the block cipher itself is strong?
2. What single property makes a padding-oracle attack possible, and which construction removes it?
3. Why is `==` the wrong way to compare a MAC or token?

## Go deeper
- [CryptoHack](https://cryptohack.org/) — modern, interactive applied-crypto challenges
- [Cryptopals](https://cryptopals.com/) — the classic build-the-attacks-yourself course
- [Crypto basics](../00-foundations/crypto-basics.md) — the primitives these attacks exploit
