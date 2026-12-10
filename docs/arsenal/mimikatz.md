# Mimikatz (detection only)

**What:** the reference credential-theft toolkit — covered here for **detection**, not use · **Team:** blue (detection) · **Platforms:** Windows · **Docs:** <https://github.com/gentilkiwi/mimikatz/wiki> · **Licence:** free, open source

!!! warning "Detection-only card"
    This cookbook does not provide offensive Mimikatz commands. The value for a defender is knowing
    exactly what its techniques touch, so you can detect and prevent them. See [ethics & legal](../ethics-and-legal.md).

## What its techniques touch (so you can catch them)
- **LSASS memory read** (`sekurlsa`) — the signature act. Detect process access to `lsass.exe`:
  Sysmon EID 10 with `GrantedAccess` like `0x1010`/`0x1410` from a non-system process.
- **DPAPI, SAM, LSA secrets** — reads of credential stores; see [credential storage](../20-windows/credential-storage.md).
- **Pass-the-hash / over-pass-the-hash / pass-the-ticket** — anomalous NTLM/Kerberos use (4624 type 9, RC4 tickets).
- **DCSync** (`lsadump::dcsync`) — a non-DC requesting replication: Directory Service 4662 with the DS-Replication-Get-Changes GUID.

## Detection / footprint
The strongest single detection is **LSASS access by an unexpected process**. Credential Guard,
PPL on LSASS, and least privilege remove most of the opportunity.

## Prevention
- Enable **LSA Protection (PPL)** and **Credential Guard**.
- Restrict local admin ([PAM](../20-windows/privileged-access-management.md)); monitor DCSync rights.

See the recipe: [Credential storage: SAM, LSASS, DPAPI](../20-windows/credential-storage.md).
