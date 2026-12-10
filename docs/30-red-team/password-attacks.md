# Password attacks & hash cracking

**Level:** L2 · **Platforms:** Linux / Windows · **ATT&CK:** [T1110](https://attack.mitre.org/techniques/T1110/) (Brute Force, with sub-techniques) · **Lab:** your own hashes; GOAD

## What & why
Passwords remain the most common way in, so a defender has to understand how they fail. There are
two very different situations. **Online** attacks test passwords against a live service, which is
slow and noisy and can be rate-limited. **Offline** attacks take a stolen password hash and test
guesses locally at high speed, with nothing to slow them down, so the only defence is the strength
of the password and the hashing. Knowing which situation applies tells you which control matters.
This note is written to explain *why* each control works; it is not a cracking how-to. It builds on
[credential storage](../20-windows/credential-storage.md). L2 material.

## How it works

The four shapes of guessing, all under [T1110](https://attack.mitre.org/techniques/T1110/):

| Shape | ATT&CK | Idea | Stopped by |
|---|---|---|---|
| **Guessing** | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Many passwords against one account | Lockout, rate limits, MFA |
| **Spraying** | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | One or two common passwords across *many* accounts, staying under the lockout threshold | Banned-password lists, MFA, detection *across* accounts |
| **Stuffing** | [T1110.004](https://attack.mitre.org/techniques/T1110/004/) | Username+password pairs leaked from another site, replayed here | MFA, breached-password checks, bot protection |
| **Cracking** | [T1110.002](https://attack.mitre.org/techniques/T1110/002/) | Offline guessing against a stolen hash | Strong hash function, long passwords |

**Why offline cracking is fast.** A password is stored as a hash. If the hash function is fast
(MD5, unsalted SHA-1, Windows NTLM), an ordinary GPU can test enormous numbers of candidates per
second. Attackers don't try random strings; they use leaked password lists, then apply rules
(capitalise, add a year, swap letters for symbols) because humans pick predictable passwords.

```mermaid
flowchart LR
  H[Stolen hash] --> F{Fast or slow hash?}
  F -- "fast (MD5/NTLM)" --> G["Billions/sec on a GPU<br/>weak passwords fall quickly"]
  F -- "slow (bcrypt/Argon2id)" --> S["Deliberately slow + salted<br/>mass cracking impractical"]
  G --> P[Plaintext password]
```

**Why salting and slow hashes matter.** A **salt** (a unique random value per password) means an
attacker can't precompute a lookup table once and reuse it, and can't crack many hashes at once
with a single table. A **slow** function (bcrypt, scrypt, **Argon2id**) is designed to cost real
time and memory per guess, which barely affects one honest login but makes mass cracking
impractical. This is the single most important thing a system that stores passwords can get right.

## Linux / Windows
These are **defender** checks: look at how your own secrets are stored and spot weak ones.

=== "Linux"

    ```bash
    # How are local passwords hashed? ($6$ = SHA-512 crypt, $y$ = yescrypt — both salted & slow)
    sudo awk -F: '{print $1": "substr($2,1,3)}' /etc/shadow | sort -u

    # Password policy: are lockout and quality controls in place?
    grep -E 'deny|unlock_time' /etc/security/faillock.conf 2>/dev/null
    grep -E 'minlen|dcredit|retry' /etc/security/pwquality.conf 2>/dev/null

    # Block breached passwords at set time with the HIBP k-anonymity API (prefix only, never the full hash)
    # See https://haveibeenpwned.com/Passwords — send only the first 5 SHA-1 chars
    ```

=== "Windows"

    ```powershell
    # Account lockout and password policy as configured
    net accounts
    # Azure AD / Entra: enforce banned-password lists and smart lockout in the portal/Graph
    # On-prem: deploy Azure AD Password Protection for AD DS, or a breached-password filter DLL
    Get-ADDefaultDomainPasswordPolicy   # length, lockout, history (RSAT)
    ```

## Red view
Only against your own lab accounts and hashes; read [Ethics & legal](../ethics-and-legal.md) first.

- **Online vs offline** decides the approach. Online guessing is constrained by lockout and must
  stay quiet; **spraying** sidesteps lockout by trying few passwords across many users, which is
  why it's the common real-world technique. Offline cracking needs a stolen hash first — from a
  database dump, `/etc/shadow`, an NTDS.dit export, or Kerberos tickets
  ([Kerberos & NTLM](../20-windows/kerberos-ntlm.md): Kerberoasting and AS-REP roasting hand you
  crackable hashes).
- **Tools** used in labs are [Hashcat](https://hashcat.net/wiki/) and
  [John the Ripper](https://www.openwall.com/john/) for offline work, and
  [NetExec](https://www.netexec.wiki/)/[Hydra](https://github.com/vanhauser-thc/thc-hydra) for
  online guessing. Hashcat's example-hashes page identifies which mode a hash is. Use these only
  on hashes from systems you own.
- **Wordlists and rules** matter more than raw speed: real leaked lists ([SecLists](https://github.com/danielmiessler/SecLists))
  plus a rule set crack far more than brute force ever will. That is the whole argument for long,
  non-human-pattern passwords.

## Blue view
- **Artifacts:**
    - Windows: **4625** (failed logon) in volume; **4740** (account locked out). Spraying shows as
      *one or two* failures on *many* accounts in a short window, often logon type 3.
    - Linux: `pam_unix(...): authentication failure` and `Failed password` in the auth log; sshd
      failures from one source.
    - Web/app: many 401/403 then a 200; the same password tried across many usernames.
    - Cloud/Entra: sign-in logs with many users failing from one IP/ASN; impossible-travel after a
      successful stuff.
- **Detection:** spraying hides from per-account thresholds, so **correlate across accounts**. A
  SIEM sketch (pseudo-SQL):

    ```sql
    -- one source failing against many distinct accounts in 10 minutes = likely spraying
    SELECT src_ip, COUNT(DISTINCT target_user) AS users, COUNT(*) AS fails
    FROM auth_events
    WHERE outcome = 'failure' AND ts > now() - INTERVAL '10 minutes'
    GROUP BY src_ip HAVING COUNT(DISTINCT target_user) >= 10;
    ```

    SigmaHQ has rules for 4625 spraying patterns and for Kerberoasting (4769 with RC4). Alert on a
    **success right after** a burst of failures for the same account or source.
- **Prevention / hardening:**
    - **MFA** everywhere that matters; it defeats stuffing and most spraying even when the password
      is right. Prefer phishing-resistant factors.
    - **Breached-password checks** at set time ([HIBP Pwned Passwords](https://haveibeenpwned.com/Passwords)),
      and banned-password lists (season, company name).
    - Follow [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html): length over
      complexity, **no** forced periodic rotation, check against breach corpora.
    - Store passwords with **Argon2id/bcrypt/scrypt**, salted. Never MD5 or unsalted SHA.
    - Lockout/throttling with care (don't enable trivial DoS); monitor for spraying across accounts.
    - In AD: disable RC4 for Kerberos, use long random service-account passwords or gMSAs to blunt
      Kerberoasting ([AD hardening](../20-windows/ad-hardening.md)).
- **D3FEND:** Multi-factor Authentication (D3-MFA), Strong Password Policy (D3-SPP), Credential
  Transmission Scoping and User Behavior Analysis for the detection side (see [D3FEND](https://d3fend.mitre.org/)).

## Lab it
1. **Lab:** generate a few hashes **of passwords you make up**, on your own machine (e.g. a couple
   of Linux user accounts in a throwaway VM), plus [GOAD](https://orange-cyberdefense.github.io/GOAD/)
   for the AD side.
2. **Offline, on your own hashes:** crack a deliberately weak one and a strong passphrase with
   Hashcat or John, using a wordlist. Time each. Notice how length beats complexity.
3. **The point:** rehash the same passwords with bcrypt/Argon2id and try again. Watch the attack
   become impractical. Write down the lesson in one line.
4. **Detection side:** in GOAD, do a small spray with a lab account against several users, then
   build the across-accounts query above in your [SIEM](../lab/siem-stack.md) and confirm it fires.

## Check yourself
1. Why can offline cracking test far more guesses than online guessing?
2. What does a salt stop an attacker from doing?
3. Why does password *spraying* evade per-account lockout, and how do you detect it anyway?
4. Why does NIST now advise against forced periodic password changes?
5. Which single control most reduces the impact of a leaked or guessed password?

## Go deeper
- [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html): modern authentication guidance.
- [Have I Been Pwned - Pwned Passwords](https://haveibeenpwned.com/Passwords): breached-password API.
- [Hashcat wiki](https://hashcat.net/wiki/) · [John the Ripper](https://www.openwall.com/john/): for your own lab hashes.
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/): how to store them right.
- Case study: [RDP password spray → RansomHub](../90-case-studies/ransomware-worms/rdp-spray-ransomhub.md) — a four-hour spray against internet-facing RDP that ended in domain-wide ransomware
- Next: [network attacks](network-attacks.md) · [AD attack paths](ad-attack-paths.md)
