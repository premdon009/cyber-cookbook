# Credential storage: SAM, LSASS, LSA secrets, DPAPI

**Level:** L2 · **Platforms:** Windows · **ATT&CK:** [T1003.001](https://attack.mitre.org/techniques/T1003/001/), [T1003.002](https://attack.mitre.org/techniques/T1003/002/), [T1003.004](https://attack.mitre.org/techniques/T1003/004/), [T1003.005](https://attack.mitre.org/techniques/T1003/005/), [T1555.004](https://attack.mitre.org/techniques/T1555/004/) · **Lab:** OTRF Security-Datasets + home lab Windows VM

## What & why
Windows keeps credential material in a handful of places so that single sign-on works: you type
your password once, and Windows silently authenticates you to file shares, mail and websites for
hours. Each of those places is a target. An attacker with admin rights on one machine harvests what
is there and uses it to move to the next machine ([lateral movement](lateral-movement.md)). That
loop is how most domain compromises progress. Defenders need to know **what is stored where, for
how long, and which control protects it**. This note is about storage and protection. It does not
cover extraction tooling. L2 material, building on [internals](internals-tokens-services-registry.md).

## How it works

| Store | Where | Holds | Survives reboot? | ATT&CK |
|---|---|---|---|---|
| **SAM** | `HKLM\SAM` (`…\config\SAM`), encrypted with the boot key from `SYSTEM` | NT hashes of **local** accounts | yes | [T1003.002](https://attack.mitre.org/techniques/T1003/002/) |
| **LSA secrets** | `HKLM\SECURITY\Policy\Secrets` | Service account passwords, the machine account password, autologon password, DPAPI system keys | yes | [T1003.004](https://attack.mitre.org/techniques/T1003/004/) |
| **Cached domain logons** | `HKLM\SECURITY\Cache` (DCC2 / MSCacheV2) | A slow, salted verifier for the last N domain logons (default 10), so laptops log on offline | yes | [T1003.005](https://attack.mitre.org/techniques/T1003/005/) |
| **LSASS memory** | `lsass.exe` process | NT hashes, Kerberos tickets and keys of **logged-on** sessions; plaintext if WDigest is on | no (while sessions exist) | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) |
| **NTDS.dit** (DCs only) | `C:\Windows\NTDS\ntds.dit` + `SYSTEM` | Every domain account's hashes and keys, including `krbtgt` | yes | [T1003.003](https://attack.mitre.org/techniques/T1003/003/), [T1003.006](https://attack.mitre.org/techniques/T1003/006/) (DCSync) |
| **DPAPI-protected blobs** | `%APPDATA%\Microsoft\Protect\<SID>` (master keys), `…\Credentials`, browser profiles | Credential Manager, browser passwords and cookies, Wi-Fi keys, saved RDP passwords | yes | [T1555.004](https://attack.mitre.org/techniques/T1555/004/), [T1555.003](https://attack.mitre.org/techniques/T1555/003/) |

**What lands in LSASS depends on how the user logged on.** Interactive (type 2), RDP (type 10),
`runas` and service logons leave reusable material on that machine. A plain network logon
(type 3: SMB, WMI, WinRM by default) does not. This one fact explains the **tier model**
([AD hardening](ad-hardening.md)): a domain admin who RDPs into a compromised workstation leaves
their keys behind, while one who only touches it over the network doesn't.

**DPAPI** encrypts per-user secrets with a **master key**, which is itself protected by a key
derived from the user's password. In a domain, every master key is also encrypted with the
domain's **DPAPI backup key**, held on the DCs. Whoever has that backup key can decrypt any
user's DPAPI secrets, so treat it as a Tier 0 secret, like `krbtgt`.

```mermaid
flowchart LR
  U[User logs on<br/>interactive / RDP] --> L[LSASS<br/>NT hash, Kerberos TGT + keys]
  L -->|admin + SeDebug| X[Attacker on this host]
  S[SAM / SECURITY hives] -->|SYSTEM| X
  X -->|pass-the-hash / ticket| N[Next host]
  CG[Credential Guard<br/>secrets in LSAIso, VBS] -. protects .-> L
  PPL[LSA protection RunAsPPL] -. protects .-> L
```

## Linux / Windows

=== "Windows"

    ```powershell
    # Is LSASS protected? (RunAsPPL: 1 = on, 2 = on without UEFI lock on Win11)
    Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa -Name RunAsPPL -ErrorAction SilentlyContinue
    Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-Wininit'; Id=12} -MaxEvents 1 |
      Select-Object TimeCreated, Message           # "LSASS.exe was started as a protected process"

    # Is Credential Guard running? (SecurityServicesRunning contains 1)
    Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard |
      Select-Object VirtualizationBasedSecurityStatus, SecurityServicesConfigured, SecurityServicesRunning

    # WDigest plaintext caching must be absent or 0
    Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest -Name UseLogonCredential -ErrorAction SilentlyContinue

    # How many domain logons are cached? (servers rarely need any)
    Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name CachedLogonsCount

    # What this user has stored
    cmdkey /list                  # Credential Manager (Windows credentials)
    vaultcmd /list                # vaults
    klist                         # Kerberos tickets in this logon session
    Get-ChildItem "$env:APPDATA\Microsoft\Protect" -Force   # DPAPI master keys (folders per SID)
    ```

=== "Linux"

    n/a as a direct equivalent: Linux keeps hashes in `/etc/shadow` and has no single SSO
    broker like LSASS. A domain-joined Linux host (SSSD) does cache credentials in
    `/var/lib/sss/db/` and Kerberos tickets in `/tmp/krb5cc_*` or the kernel keyring, and those are
    targets too. See [users, groups & permissions](../10-linux/users-permissions-acls.md).

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first.

- **LSASS** ([T1003.001](https://attack.mitre.org/techniques/T1003/001/)) is the prize on any
  host where privileged users log on interactively. Reading it needs admin and `SeDebugPrivilege`,
  and is done either in place (Mimikatz-style tools) or by dumping the process memory and
  parsing it offline. The defences below exist because of this.
- **Hives** ([T1003.002](https://attack.mitre.org/techniques/T1003/002/),
  [T1003.004](https://attack.mitre.org/techniques/T1003/004/)): with SYSTEM, copying `SAM`,
  `SECURITY` and `SYSTEM` gives local hashes, LSA secrets and cached logons. This can also be done
  remotely over SMB/RPC with admin credentials (Impacket's `secretsdump` is the well-known example).
- **Cached logons** are slow hashes that can't be passed, only cracked offline. Strong
  passwords make them nearly useless.
- **DPAPI** secrets are increasingly the goal (browser cookies give session hijacking past MFA).
  With the user's password or the domain backup key, all of them open.
- Every one of these steps needs admin first. That's why [privilege escalation](privilege-escalation.md)
  and local admin sprawl matter so much.

## Blue view
- **Artifacts:**
    - **Sysmon 10**: a process opening `lsass.exe` with read access (see the [Sysmon](sysmon.md) sketch).
      **Sysmon 11**: `.dmp` files written anywhere unusual.
    - **4688 / Sysmon 1**: `reg save HKLM\SAM`, `HKLM\SECURITY` or `HKLM\SYSTEM`; `ntdsutil`
      "ifm"; `rundll32` calling `comsvcs.dll` (a [LOLBAS](https://lolbas-project.github.io/) entry for dumping).
    - **4656/4663** on the LSASS process when "Audit Kernel Object" and a SACL are configured.
    - **4692/4693**: a DPAPI master key backup or recovery was attempted (Audit DPAPI Activity).
    - Remote hive access shows up as **5145** for `winreg` over IPC$ on the target, plus a 4624 type 3 login.
- **Detection:** SigmaHQ has LSASS-access, `comsvcs` MiniDump, and registry-hive-save rules. A sketch:

    ```yaml
    title: Registry credential hives saved to disk (lab sketch)
    logsource: { product: windows, category: process_creation }
    detection:
      img: { Image|endswith: '\reg.exe' }
      action: { CommandLine|contains: [' save ', ' export '] }
      hive: { CommandLine|contains: ['hklm\sam', 'hklm\security', 'hklm\system', 'HKEY_LOCAL_MACHINE\SAM'] }
      condition: img and action and hive
    level: high
    ```

- **Prevention / hardening:**
    - **LSA protection** (`RunAsPPL`): LSASS runs as a protected process, so ordinary admin
      processes can't open it. Microsoft: [configure added LSA protection](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection).
    - **Credential Guard**: NT hashes and Kerberos secrets live in an isolated VBS process
      (`LSAIso`), out of reach even of SYSTEM. On by default on many new, qualifying Windows 11
      enterprise devices. [Credential Guard](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/).
    - **Protected Users** group for admins: no NTLM, no cached credentials, no delegation, short TGTs.
    - RDP with **Remote Credential Guard** or **Restricted Admin** so credentials aren't sent to the target.
    - WDigest off, `CachedLogonsCount` low on servers, Windows **LAPS** for local admin, and the
      Defender ASR rule "Block credential stealing from the Windows local security authority subsystem".
    - The tier model: never log on to a lower-tier machine with a higher-tier account ([AD hardening](ad-hardening.md)).
- **D3FEND:** Credential Hardening (D3-CH), Operating System Monitoring (D3-OSM),
  Authentication Cache Invalidation (D3-ANCI), Credential Rotation (D3-CRO).

## Lab it
1. **Lab:** [OTRF Security-Datasets](https://securitydatasets.com/) (recorded credential-access
   techniques) and your home lab Windows VM with Sysmon.
2. **Read a recorded attack:** load a Security-Datasets LSASS-access or SAM-hive sample into your
   SIEM, or parse it with [Chainsaw](https://github.com/WithSecureOpenSource/chainsaw). Find the
   Sysmon 10 (`GrantedAccess`, `CallTrace`) or the `reg save` command line.
3. **Harden and verify on your VM:** check `RunAsPPL`, Credential Guard and WDigest with the
   commands above. Turn on LSA protection, reboot, and confirm Wininit event 12. Then open Process
   Explorer elevated and note that LSASS's memory and handles are no longer readable.
4. **DPAPI awareness:** save a dummy credential with `cmdkey /add:labsrv /user:lab /pass:Dummy123!`,
   find its file under `%APPDATA%\Microsoft\Credentials`, then delete it with `cmdkey /delete:labsrv`.

## Check yourself
1. Why does an RDP logon leave reusable credentials on the target, but a `net use` doesn't?
2. What protects LSASS with RunAsPPL, and what more does Credential Guard add?
3. Why are cached domain credentials (DCC2) not usable for pass-the-hash?
4. What can someone holding the domain DPAPI backup key do?
5. Which Sysmon event and which Security event would catch a `reg save HKLM\SAM`?

## Go deeper
- [Microsoft - LSA protection](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection)
  and [Credential Guard](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/).
- [Microsoft - Protected Users](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group).
- [Active Directory Security (adsecurity.org)](https://adsecurity.org/): credential theft and how to limit it.
- [The Hacker Recipes](https://www.thehacker.recipes/): the credential-dumping pages explain each store.
- [Microsoft - CNG DPAPI](https://learn.microsoft.com/en-us/windows/win32/seccng/cng-dpapi).
- Case study: [Bing SEO poisoning → Bumblebee → Akira](../90-case-studies/ransomware-worms/bing-seo-bumblebee-akira.md) — `ntds.dit` copied with `wbadmin` and Veeam's stored passwords decrypted with DPAPI, with tested Sigma rules
- Next: [AD fundamentals](ad-fundamentals.md) · [Kerberos & NTLM](kerberos-ntlm.md) · [lateral movement](lateral-movement.md)
