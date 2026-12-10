# Hashcat

**What:** GPU-accelerated password recovery across hundreds of hash types · **Team:** both · **Platforms:** Linux / Windows · **Docs:** <https://hashcat.net/wiki/> · **Licence:** free, open source (MIT)

## When to reach for it
- **Blue:** audit password strength / crack lab-captured hashes to prove a weak-policy risk.
- **Red (authorised):** recover credentials from hashes obtained in an engagement.

## Core commands
```bash
hashcat -m 1000 ntlm.txt rockyou.txt                     # NTLM + wordlist
hashcat -m 13100 kerb.txt rockyou.txt -r rules/best64.rule  # Kerberoast TGS-REP + rules
hashcat -m 22000 wifi.hc22000 rockyou.txt                # WPA
hashcat -m 1000 ntlm.txt -a 3 ?u?l?l?l?l?d?d             # mask (brute) attack
```

## Output: how to read it
`-m` is the mode (hash type) — getting it wrong means no cracks. Status shows speed (H/s), recovered
count and ETA; `--show` prints already-cracked pairs from the potfile.

## Detection / footprint
Cracking is **offline** — no target-side footprint. The detectable event is *how the hashes were
obtained* (LSASS/NTDS/Kerberoast); see [password attacks](../30-red-team/password-attacks.md). Only crack hashes you are authorised to — see [ethics & legal](../ethics-and-legal.md).

## Gotchas
- Pick the right `-m` — the [example-hashes](https://hashcat.net/wiki/doku.php?id=example_hashes) table is the reference.
- Rules (e.g. `best64.rule`) multiply a wordlist's reach far more than raw brute force.

See the recipe: [Password attacks](../30-red-team/password-attacks.md).
