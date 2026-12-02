# Kerberos & NTLM explained

**Level:** L3 · **Platforms:** Windows / AD (Linux clients noted) · **ATT&CK:** [T1558](https://attack.mitre.org/techniques/T1558/), [T1550.002](https://attack.mitre.org/techniques/T1550/002/), [T1550.003](https://attack.mitre.org/techniques/T1550/003/), [T1557.001](https://attack.mitre.org/techniques/T1557/001/), [T1187](https://attack.mitre.org/techniques/T1187/) · **Lab:** GOAD + Wireshark

## What & why
Every logon in an AD network uses one of two protocols. **Kerberos** is the default, a
ticket-based system run by the DCs. **NTLM** is the older challenge-response fallback, still used
whenever Kerberos can't be (an IP address instead of a name, a workgroup machine, some legacy
apps). Nearly every AD attack is really an attack on one of them: Kerberoasting, AS-REP roasting,
delegation abuse, golden tickets, pass-the-hash, NTLM relay. Understanding the message flow is
what lets you read the event logs (4768, 4769, 4776) and choose the right hardening. L3 material.
Read [AD fundamentals](ad-fundamentals.md) first.

## How it works

**Kerberos in three exchanges.** Each principal has a long-term key derived from its password.
For RC4 that key **is the NT hash**. For AES it's a salted PBKDF2 derivation. The KDC (on every DC)
knows all the keys, including that of the special `krbtgt` account.

```mermaid
sequenceDiagram
  participant C as Client (alice)
  participant K as KDC on the DC
  participant S as Service (MSSQLSvc/sql01)
  C->>K: AS-REQ + pre-auth (timestamp encrypted with alice's key)
  K-->>C: AS-REP: TGT (encrypted with krbtgt key) + session key   [4768]
  C->>K: TGS-REQ: TGT + "I want MSSQLSvc/sql01"
  K-->>C: TGS-REP: service ticket (encrypted with the SQL service account's key)   [4769]
  C->>S: AP-REQ: service ticket + authenticator
  S-->>C: AP-REP (optional mutual auth)   [4624 on sql01]
```

Consequences worth memorising, because each one is an attack:

| Fact | Consequence |
|---|---|
| The **TGT** is encrypted with the `krbtgt` key | Whoever holds that key can forge any TGT: **golden ticket** ([T1558.001](https://attack.mitre.org/techniques/T1558/001/)) |
| A **service ticket** is encrypted with the *service account's* key, and any user may request one for any SPN | Request it, then crack the key offline: **Kerberoasting** ([T1558.003](https://attack.mitre.org/techniques/T1558/003/)). With the key, forge tickets to that service: **silver ticket** ([T1558.002](https://attack.mitre.org/techniques/T1558/002/)) |
| Pre-auth proves the user knows the key **before** the KDC answers | Accounts with pre-auth disabled return crackable material to anyone: **AS-REP roasting** ([T1558.004](https://attack.mitre.org/techniques/T1558/004/)) |
| The RC4 key **is** the NT hash | An NT hash can request a TGT ("overpass-the-hash"), and a stolen ticket can be reused ([T1550.003](https://attack.mitre.org/techniques/T1550/003/)) |
| The ticket carries a **PAC** (user SID + group SIDs) signed by the KDC | Services trust the PAC for authorisation. Forged or confused PACs (noPac, CVE-2021-42278/42287) lead to domain admin, which is why Microsoft has hardened PAC signatures since 2021–22 |
| **Delegation** lets a service act as the user to another service | Unconstrained, constrained and resource-based delegation are all abusable ([AD attacks](ad-attacks.md)) |

Tickets last 10 hours by default (TGT renewable for 7 days), and clocks must agree within
5 minutes. Encryption type codes in 4768/4769: **0x17 = RC4**, 0x11 = AES128, **0x12 = AES256**.
Microsoft is phasing RC4 out of Kerberos, so check its current guidance for your DC version.

**NTLM in three messages.**

```mermaid
sequenceDiagram
  participant C as Client
  participant S as Server
  participant D as DC (Netlogon)
  C->>S: NEGOTIATE
  S-->>C: CHALLENGE (random server nonce)
  C->>S: AUTHENTICATE (NTLMv2 response = HMAC-MD5 keyed by the NT hash)
  S->>D: pass-through validation   [4776 on the DC]
  D-->>S: OK + user info   [4624 on the server, AuthenticationPackage NTLM]
```

- The NT hash **is** the secret, so the hash alone authenticates: **pass-the-hash** ([T1550.002](https://attack.mitre.org/techniques/T1550/002/)).
- NTLM has **no binding to the target**. An attacker in the middle can forward a victim's
  authentication to a *different* server: **NTLM relay**. The cure is **signing** (SMB, LDAP) and
  **channel binding / EPA** (LDAPS, HTTPS), which tie the authentication to the session.
- Victims are brought into the middle by **poisoning** LLMNR/NBT-NS/mDNS name lookups
  ([T1557.001](https://attack.mitre.org/techniques/T1557/001/)) or by **coercion**, where RPC
  calls such as MS-RPRN (PrinterBug), MS-EFSRPC (PetitPotam) or MS-DFSNM make a *machine account*
  authenticate on request ([T1187](https://attack.mitre.org/techniques/T1187/)).
- **NTLMv1** (and LM) responses are weak enough to be turned back into the NT hash. `LmCompatibilityLevel = 5` refuses them.

Microsoft has announced NTLM's deprecation. In practice, audit where it's still used and reduce
it, because many environments can't remove it yet.

## Linux / Windows

=== "Windows"

    ```powershell
    klist                              # tickets in this logon session (TGT + service tickets, enc types)
    klist purge                        # drop them (forces fresh AS/TGS exchanges)
    setspn -L svc_sql                  # SPNs registered on an account
    Get-ADUser svc_sql -Properties msDS-SupportedEncryptionTypes, DoesNotRequirePreAuth, PasswordLastSet

    # Accounts with Kerberos pre-auth disabled (AS-REP roastable)
    Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' | Select-Object SamAccountName

    # NTLM posture on this host
    Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa -Name LmCompatibilityLevel -ErrorAction SilentlyContinue
    Get-SmbServerConfiguration | Select-Object RequireSecuritySignature, EnableSecuritySignature
    Get-SmbClientConfiguration | Select-Object RequireSecuritySignature

    # Where is NTLM still used? Enable "Restrict NTLM: Audit incoming NTLM traffic", then:
    Get-WinEvent -LogName 'Microsoft-Windows-NTLM/Operational' -MaxEvents 20

    # LLMNR off? (GPO "Turn off multicast name resolution")
    Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name EnableMulticast -ErrorAction SilentlyContinue
    ```

=== "Linux"

    ```bash
    kinit alice@LAB.LOCAL && klist -e        # get a TGT and show encryption types
    kvno MSSQLSvc/sql01.lab.local            # request a service ticket (a TGS-REQ)
    # Wireshark display filters: kerberos.msg_type in {10 11 12 13}   ntlmssp
    ```

    MIT Kerberos on Linux speaks the same protocol, and SSSD/realmd-joined hosts use it to log on to AD.

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first.

- **Roasting**: ask the KDC for tickets encrypted with weak keys (SPN accounts, no-preauth
  accounts), then crack offline. No special rights are needed, and only the DC sees it.
- **Reusing material**: NT hashes (pass-the-hash), tickets (pass-the-ticket), and with the
  `krbtgt` key or a service key, forged tickets. See [lateral movement](lateral-movement.md) and [AD attacks](ad-attacks.md).
- **Poison / coerce, then relay**: capture NTLMv2 from LLMNR/NBT-NS on the local subnet, or
  coerce a server's machine account, and relay it to a target that doesn't require signing (LDAP
  on a DC, ADCS web enrollment, SMB). This is how many internal tests go from "no account" to "domain admin".
- Famous examples, covered later as [case studies](../90-case-studies/index.md): Zerologon
  (CVE-2020-1472, a Netlogon crypto flaw), PetitPotam + ADCS relay, noPac.

## Blue view
- **Artifacts (on DCs unless noted):**
    - **4768** TGT requested: `TicketEncryptionType`, `PreAuthType` (**0** = no pre-auth), client IP.
    - **4769** service ticket requested: `ServiceName`, `TicketEncryptionType` (**0x17** in an
      AES domain is suspicious), `TicketOptions`.
    - **4771** pre-auth failed (`0x18` = bad password, a spraying signal). **4776** NTLM validation (+ error code).
    - **4624** on members: `AuthenticationPackageName`, **`LmPackageName = NTLM V1`**, and
      `KeyLength`. NTLM/Operational **8001–8004** once NTLM auditing is on.
    - Network: LLMNR (UDP 5355) and NBT-NS (UDP 137) responses from a workstation, which only a poisoner sends.
- **Detection:** SigmaHQ has RC4 service-ticket, no-preauth TGT and NTLMv1 rules. Sketches:

    ```yaml
    title: Kerberos service ticket with RC4 for a user SPN (lab sketch)
    logsource: { product: windows, service: security }
    detection:
      selection: { EventID: 4769, TicketEncryptionType: '0x17', Status: '0x0' }
      filter_machine: { ServiceName|endswith: '$' }
      filter_krbtgt:  { ServiceName: 'krbtgt' }
      condition: selection and not filter_machine and not filter_krbtgt
    level: medium     # high if one client asks for many SPNs in minutes
    ---
    title: NTLMv1 logon (lab sketch)
    logsource: { product: windows, service: security }
    detection:
      selection: { EventID: 4624, LmPackageName: 'NTLM V1' }
      condition: selection
    level: medium
    ```

- **Prevention / hardening:**
    - **AES only** for service accounts (`msDS-SupportedEncryptionTypes`), long random passwords or
      **gMSAs** (managed 120-character passwords), and no user SPNs you don't need.
    - Keep pre-auth required on every account. Put admins in **Protected Users** (no NTLM, no RC4, no delegation).
    - **SMB signing required** everywhere (Windows 11 24H2 and Server 2025 require it by default
      in more cases than older releases; confirm with `Get-SmbServerConfiguration`),
      plus **LDAP signing** and **LDAP channel binding** on DCs, and **EPA** on ADCS web enrollment and other HTTP auth.
    - `LmCompatibilityLevel = 5`. Disable LLMNR and NBT-NS by GPO. Audit NTLM, then restrict it.
    - Patch DCs promptly (Zerologon, noPac, PAC changes), and rotate `krbtgt` twice after any compromise ([AD hardening](ad-hardening.md)).
- **D3FEND:** Credential Hardening (D3-CH), Strong Password Policy (D3-SPP), Message
  Authentication (D3-MAN), Transfer Agent Authentication (D3-TAAN), Authentication Event Thresholding (D3-ANET).

## Lab it
1. **Lab:** [GOAD](https://orange-cyberdefense.github.io/GOAD/) (see [AD lab](../lab/ad-lab.md)),
   with advanced auditing on the DCs and Wireshark on a domain workstation.
2. **Watch it work:** `klist purge`, then browse a share on another host while capturing. In
   Wireshark, find the AS-REQ/AS-REP, TGS-REQ/TGS-REP and AP-REQ. On the DC, match them to 4768 and 4769.
3. **Force NTLM:** access the same share by **IP address** (`\\192.168.56.11\share`) and capture
   the NTLMSSP exchange, then find 4776 on the DC and the 4624 with `AuthenticationPackageName=NTLM`.
4. **Poisoning, both sides:** GOAD includes simulated users who mistype share names. From your
   attacker VM, observe LLMNR queries on the lab network. Then disable LLMNR and NBT-NS by GPO
   and confirm the queries stop. Check SMB signing status across the GOAD hosts.

## Check yourself
1. Which key encrypts a TGT, and which key encrypts a service ticket?
2. Why can any domain user Kerberoast, and what single change makes it pointless?
3. What does `PreAuthType 0` in a 4768 tell you?
4. Why does SMB signing stop NTLM relay to SMB, and what protects LDAP and HTTP?
5. Why does accessing a share by IP address use NTLM instead of Kerberos?

## Go deeper
- [Microsoft - Kerberos authentication overview](https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview) and [NTLM](https://learn.microsoft.com/en-us/windows/win32/secauthn/microsoft-ntlm).
- [Active Directory Security (adsecurity.org)](https://adsecurity.org/): Kerberos attacks and detections, explained by a defender.
- [The Hacker Recipes](https://www.thehacker.recipes/): Kerberos and NTLM sections (relay, coercion, roasting).
- [Impacket](https://github.com/fortra/impacket): read the examples to see each protocol message built by hand.
- [Ultimate Windows Security](https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/): 4768, 4769, 4771 and 4776 field by field.
- Next: [AD attacks](ad-attacks.md) · [lateral movement](lateral-movement.md) · [AD hardening](ad-hardening.md)
