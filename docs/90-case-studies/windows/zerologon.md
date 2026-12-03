# Zerologon: an all-zero handshake that takes the domain controller (2020)

| | |
|---|---|
| **Date** | patched 2020-08-11; details and a test tool published 2020-09-11; enforcement update 2021-02-09 |
| **CVE / CVSS** | CVE-2020-1472, Netlogon elevation of privilege; NVD CVSS 3.1 **10.0** (NVD also lists a 5.5 vector from Microsoft's CNA entry; Secura and CERT-EU quote 10.0) |
| **CISA KEV** | added 2021-11-03; CISA Emergency Directive 20-04 issued 2020-09-18 |
| **Affected** | every Windows Server version with the domain controller role (2008 R2 SP1 through 2019 and the 1903/1909/2004 semi-annual releases), plus Samba 4.0+ acting as a DC |
| **Bug class** | cryptographic design flaw: AES-CFB8 used with a fixed all-zero IV in the Netlogon (MS-NRPC) authentication handshake |
| **Impact** | anyone who can reach a DC over the network, with no credentials, can set the DC's own machine password to empty and then replicate every password hash in the domain; used by state actors and ransomware crews within weeks |

## Timeline
- **2020-08-11**: Microsoft's August update starts the first of two phases, enforcing secure
  Netlogon for Windows devices while still allowing non-compliant third-party ones.
- **2020-09-11**: Tom Tervoort of Secura publishes the whitepaper and a test tool that only reports
  whether a DC is vulnerable. Within days (CERT-EU dates it from 2020-09-14) others turn it into full
  exploits; Mimikatz and Metasploit add modules.
- **2020-09-18**: CISA issues Emergency Directive 20-04: federal agencies must patch every DC by
  2020-09-21 and report by 2020-09-23.
- **2020-09-23 / 09-24**: Samba ships fixes. Microsoft and CISA confirm exploitation in the wild.
- **2020-10**: CISA and FBI (AA20-283A) describe APT actors chaining VPN bugs, mainly Fortinet
  CVE-2018-13379, with Zerologon to take Active Directory.
- **2021-02-09**: enforcement phase: DCs refuse vulnerable Netlogon connections unless an account
  is explicitly allowed by Group Policy.
- **2021–2022**: the DFIR Report documents ransomware precursor intrusions (Hancitor, Qbot) running
  Zerologon tools against unpatched DCs, reaching Domain Admin in under an hour.

## How it works
Netlogon (MS-NRPC) is the RPC protocol a domain-joined computer uses to prove it knows its
machine-account secret to a DC and to change that secret. The handshake goes like this:

1. Client and server swap 8-byte challenges and derive a session key from them and the machine
   account's password hash.
2. Each side proves it holds the key by encrypting its challenge with `ComputeNetlogonCredential`,
   which uses **AES in CFB8 mode with a fixed IV of 16 zero bytes**. CFB8 is only safe with a random IV.
3. With a zero IV and an all-zero plaintext, about **one AES key in 256** gives an all-zero
   ciphertext. So a client that sends an all-zero challenge and an all-zero credential succeeds about
   once in 256 tries. The server's challenge changes each time, and machine accounts never lock out,
   so the expected cost is around 256 attempts: Secura measured about three seconds.

The attacker never learns the session key, but that matters less than it should:

- RPC signing and sealing were optional, chosen by the client, so the attacker didn't ask for them.
- The authenticator on the first call after the handshake could also be forged from zeros.
- `NetrServerPasswordSet2` decrypts the new password with the same weak construct. An all-zero
  buffer decrypts to an **empty password**, which Windows accepts for a machine account.

Setting the DC's own account to an empty password in Active Directory gives the attacker a valid
credential for the DC. They use it to request replication (DCSync) and dump every hash, including
`krbtgt` and Domain Admins. The DC's local copy of its secret no longer matches AD, which breaks
things (Secura saw DNS fail), so careful attackers restore the original password afterwards.

```mermaid
flowchart LR
  A[Attacker on the network<br/>no credentials] -->|~256 all-zero<br/>Netlogon handshakes| N[DC Netlogon service]
  N -->|NetrServerPasswordSet2<br/>empty password| AD[(DC machine account<br/>in AD)]
  AD -->|log on as DC$| R[DCSync:<br/>DRS replication]
  R --> H[krbtgt + Domain Admin hashes]
  H -->|pass the hash| D[Domain controlled]
```

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Get inside | Exploit an internet-facing VPN (Fortinet CVE-2018-13379) or arrive by a phishing loader | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |
| Exploit Netlogon | Brute-force the zero-IV handshake and blank the DC's machine password | [T1210 Exploitation of Remote Services](https://attack.mitre.org/techniques/T1210/) |
| Dump the domain | Replicate hashes from the DC as its own machine account | [T1003.006 DCSync](https://attack.mitre.org/techniques/T1003/006/) |
| Use the hashes | Authenticate as Domain Admin without cracking anything | [T1550.002 Pass the Hash](https://attack.mitre.org/techniques/T1550/002/) |
| Come back later | Log in over the VPN and RDP with stolen valid accounts | [T1133 External Remote Services](https://attack.mitre.org/techniques/T1133/), [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) |

T1190, T1133 and T1078 are from AA20-283A; T1210 follows SigmaHQ's tagging; the DCSync and
pass-the-hash steps are this cookbook's mapping of Secura's and the DFIR Report's descriptions.

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). This note doesn't give exploit steps: running a
Zerologon exploit against a production DC can break the domain even when it "works". What an
assessor takes from it:

- **Check, don't exploit.** Secura's test tool and CISA's validation script answer "is this DC
  patched?" without changing a password. Agree in the rules of engagement that DC exploits are out
  of scope ([methodology and scoping](../../30-red-team/methodology-scoping-roe.md)).
- **Report the path to the DC.** If a VPN account or a workstation can reach TCP 135 and the RPC
  ports on every DC, that reach is the finding; Zerologon was one of several bugs it enabled
  ([AD attacks](../../20-windows/ad-attacks.md)).
- **Machine accounts are credentials.** They don't lock out and rarely get monitored, which is why
  a 1-in-256 brute force was practical ([Kerberos and NTLM](../../20-windows/kerberos-ntlm.md)).

## Use case: defender side
- **Signals:**
  - Security **4742** "A computer account was changed" on a DC, where the subject is
    `ANONYMOUS LOGON` and the target is a computer account, with a new `PasswordLastSet`
    (CERT-EU, NCSC UK and Splunk all point to it; Microsoft's own article doesn't);
  - **4624** network logons by `ANONYMOUS LOGON` over NTLM just before it, and later 4624s for the
    DC's account from an IP that isn't the DC;
  - System **5805** bursts (failed Netlogon session setups) from the brute-force step;
  - **4662** with `DS-Replication-Get-Changes-All` (`{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}`) from a
    host that isn't a DC, which is the DCSync that follows.
- **Ready-made content:** SigmaHQ's `win_system_vul_cve_2020_1472.yml` (event 5829, vulnerable
  connection allowed) and its Zerologon tool rule (5805/5723); Splunk's "Detect Computer Changed
  with Anonymous Account" and "Detect Zerologon via Zeek"; Emerging Threats network signatures.
- **Mitigation:**
  - patch every DC, including read-only and standby DCs; the August 2020 update blocks the exploit;
  - set `FullSecureChannelProtection` = 1 under
    `HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters` (default since February 2021);
  - watch System events **5827–5831** from source NETLOGON to find devices that still use vulnerable
    Netlogon, and allow-list them by GPO only while you replace them;
  - block TCP 135/445 to DCs from VPN pools and the internet; if exploitation is confirmed, treat the
    domain as compromised: reset `krbtgt` twice and follow CISA's rebuild guidance.
- **On Linux:** a Samba DC is affected too; upgrade to a release from 2020-09-23 or later.

### Detection in practice
The password change is the step that can't be skipped. This Sigma rule flags it; it passes
`sigma check` and matches the Splunk sample used in the lab:

```yaml
title: Computer Account Password Changed by Anonymous Logon (Zerologon)
id: 4216a54c-e8da-4378-a830-ac17d0d9eec2
status: experimental
description: |
  Security event 4742 where NT AUTHORITY\ANONYMOUS LOGON changed a computer account's password.
  Setting a domain controller's machine password over Netlogon without authenticating is the core
  step of Zerologon (CVE-2020-1472). Legitimate machine-password rotation runs as the computer itself.
references:
  - https://www.cert.europa.eu/publications/security-advisories/2020-046/markdown
  - https://www.splunk.com/en_us/blog/security/detecting-cve-2020-1472-using-splunk-attack-range.html
author: Cyber Cookbook
date: 2026-12-03
tags:
  - attack.lateral-movement
  - attack.t1210
  - attack.privilege-escalation
  - cve.2020-1472
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4742
    SubjectUserName: 'ANONYMOUS LOGON'
    TargetUserName|endswith: '$'
  filter_no_password_change:
    PasswordLastSet: '-'
  condition: selection and not filter_no_password_change
falsepositives:
  - Unlikely; confirm by checking 4624 NTLM ANONYMOUS LOGON sources just before the change
level: high
```

The 4742 event needs "Audit Computer Account Management" (success) on DCs; confirm with
`auditpol /get /subcategory:"Computer Account Management"`. Pair it with the 4662 replication alert so that a missed exploit still trips on
the DCSync ([event logs](../../20-windows/event-logs.md)).

## Lab it
No exploitation here: hunt a real recorded attack, then check your own DC's patch state.

1. **Get the data.** Download Splunk's sample (9 Security events from a lab Zerologon run, from
   EVTX-ATTACK-SAMPLES):
   `curl -LO https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/attack_techniques/T1212/zerologon/zerologon.log`
2. **Read it.** Each line is one `<Event>` XML record. Find the 4742, then the two 4624 NTLM logons
   by `ANONYMOUS LOGON` from `172.16.66.37` just before it, and the 1102 log clear at the end.
3. **Hunt it with PowerShell.** Save this as `Find-ZerologonReset.ps1` (it works on a DC's live
   Security log, or on exported XML with `-XmlFile`):

    ```powershell
    param([string]$XmlFile, [int]$Days = 7)
    if ($XmlFile) {
        $raw = Get-Content -Raw -LiteralPath $XmlFile
        $events = ([xml]"<Events>$raw</Events>").Events.Event
    } else {
        $events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4742; StartTime=(Get-Date).AddDays(-$Days)} |
                  ForEach-Object { ([xml]$_.ToXml()).Event }
    }
    $hits = foreach ($e in $events) {
        if ($e.System.EventID -ne '4742') { continue }
        $d = @{}; foreach ($n in $e.EventData.Data) { $d[$n.Name] = $n.'#text' }
        if ($d.SubjectUserName -eq 'ANONYMOUS LOGON' -and $d.TargetUserName -like '*$' -and $d.PasswordLastSet -ne '-') {
            [pscustomobject]@{ Time = $e.System.TimeCreated.SystemTime; Account = $d.TargetUserName
                               ChangedBy = "$($d.SubjectDomainName)\$($d.SubjectUserName)"; PasswordLastSet = $d.PasswordLastSet }
        }
    }
    if ($hits) { $hits | Format-Table -AutoSize | Out-String -Width 200; exit 1 } else { 'No anonymous computer-password changes found.'; exit 0 }
    ```

4. **Check a lab DC's patch state.** On a DC in your [AD lab](../../lab/ad-lab.md), read
   `(Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters).FullSecureChannelProtection`
   and list `Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='NETLOGON'; Id=5827..5831}`.
   A modern build enforces secure Netlogon even if the value is missing.
5. **Run the hunt** with `powershell -ExecutionPolicy Bypass -File .\Find-ZerologonReset.ps1 -XmlFile .\zerologon.log`.
   Expected output (real, from the Splunk sample; exit code 1):

    ```text
    Time                         Account          ChangedBy                    PasswordLastSet
    ----                         -------          ---------                    ---------------
    2020-09-15T19:31:04.6889673Z 01566S-WIN16-IR$ NT AUTHORITY\ANONYMOUS LOGON 9/15/2020 12:31:04 PM
    ```

## Lessons
- Patch domain controllers first and fastest: one unauthenticated bug on a DC is the whole domain
  ([AD hardening](../../20-windows/ad-hardening.md)).
- Home-grown crypto in a protocol is a liability; a fixed IV turned AES into a coin flip with
  256 sides ([applied crypto attacks](../../70-specialties/applied-crypto-attacks.md)).
- Phased fixes need a compatibility audit: the 5829 events told you which devices would break
  when enforcement arrived ([Windows event logs](../../20-windows/event-logs.md)).
- Detect the step that can't be skipped (the anonymous password change, the DCSync), not the
  exploit tool's name ([detection engineering](../../40-blue-team/detection-engineering-sigma.md)).
- Once DCSync has happened, patching isn't recovery: reset `krbtgt` twice and rebuild trust
  ([incident response](../../40-blue-team/incident-response-lifecycle.md)).

## Sources
- [Secura: Zerologon whitepaper (Tom Tervoort, now hosted by Bureau Veritas)](https://cybersecurity.bureauveritas.com/uploads/whitepapers/Zerologon.pdf) (2020-09-11): AES-CFB8 zero IV, 1-in-256 odds, attack steps
- [Microsoft: How to manage the changes in Netlogon secure channel connections (CVE-2020-1472)](https://support.microsoft.com/en-us/servicing/os/windows-server/2020/10/how-to-manage-the-changes-in-netlogon-secure-channel-connections-associated-with-cve-2020-1472): phases, events 5827–5831, registry value, GPO
- [CISA Emergency Directive 20-04](https://www.cisa.gov/sites/default/files/ed-20-04.pdf) (2020-09-18): deadlines and required actions
- [CISA/FBI AA20-283A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-283a): APT actors chaining VPN bugs with Zerologon
- [CERT-EU Security Advisory 2020-046](https://www.cert.europa.eu/publications/security-advisories/2020-046/markdown): affected versions, PoC timing, detection events
- [Splunk: Detecting CVE-2020-1472 using Splunk Attack Range](https://www.splunk.com/en_us/blog/security/detecting-cve-2020-1472-using-splunk-attack-range.html): 4742 ANONYMOUS LOGON signal
- [The DFIR Report: Qbot and Zerologon lead to full domain compromise](https://thedfirreport.com/2022/02/21/qbot-and-zerologon-lead-to-full-domain-compromise/) (2022-02-21): ransomware-precursor use
