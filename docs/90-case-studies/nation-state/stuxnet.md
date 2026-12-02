# Stuxnet (2010)

| | |
|---|---|
| **Date** | earliest known sample June 2009; reported 17 June 2010; public mid-July 2010 |
| **CVE / CVSS** | four Windows zero-days: [CVE-2010-2568](https://nvd.nist.gov/vuln/detail/CVE-2010-2568) (LNK, MS10-046), [CVE-2010-2729](https://nvd.nist.gov/vuln/detail/CVE-2010-2729) (Print Spooler, MS10-061), [CVE-2010-2743](https://nvd.nist.gov/vuln/detail/CVE-2010-2743) (win32k, MS10-073), [CVE-2010-3338](https://nvd.nist.gov/vuln/detail/CVE-2010-3338) (Task Scheduler, MS10-092); plus the older [CVE-2008-4250](https://nvd.nist.gov/vuln/detail/CVE-2008-4250) (MS08-067) and a hard-coded WinCC password, [CVE-2010-2772](https://nvd.nist.gov/vuln/detail/CVE-2010-2772). NVD's scores for these are CVSS v2 only |
| **CISA KEV** | CVE-2010-2568 yes (added 2022-09-15); CVE-2008-4250 yes (added 2026-05-20); the others no |
| **Affected** | Windows hosts running Siemens SIMATIC Step 7 / WinCC, and the S7-315 and S7-417 PLCs they program |
| **Bug class** | LNK parsing → code execution, privilege escalation, stolen code-signing certificates, PLC code injection |
| **Impact** | physical sabotage: centrifuge drives forced outside their safe speed while operators saw normal values. About 100,000 Windows hosts infected, about 60% of them in Iran |

## Timeline
- **2009-06**: earliest Stuxnet sample Symantec found. It doesn't yet use the LNK bug or signed
  drivers. Symantec's later "Stuxnet 0.5" research traced an earlier version further back.
- **2010-01-25**: a Stuxnet driver is signed with a valid Realtek certificate.
- **2010-03**: the first variant using the LNK zero-day (later MS10-046).
- **2010-06-17**: VirusBlokAda (Belarus) reports the malware and its use of `.lnk` files.
- **2010-07-16**: Microsoft Security Advisory 2286198 on the LNK bug; Verisign revokes the
  Realtek certificate. A variant signed with a JMicron certificate is found the next day.
- **2010-07-19**: Siemens says it is investigating malware that targets WinCC.
- **2010-08-02**: Microsoft ships MS10-046 out of band.
- **2010-09-14**: MS10-061 fixes the Print Spooler bug. Microsoft says two more privilege
  escalation bugs are coming (MS10-073 in October, MS10-092 in December).
- **2010-09-30**: Symantec presents the full analysis (the *W32.Stuxnet Dossier*).

Attribution to a US–Israeli operation was widely reported in 2012 but has never been officially
confirmed by either government.

## How it works
Stuxnet had two halves: a Windows worm built to reach an air-gapped network, and a PLC payload
built for one specific plant.

**Reaching the target.** The plant's control network wasn't on the Internet, so Stuxnet travelled
on USB drives. CVE-2010-2568 meant Windows Explorer ran code just by *displaying* the icon of a
crafted shortcut file, with no click needed. Inside a network it spread through the Print
Spooler bug, MS08-067, network shares, WinCC's hard-coded database password and infected Step 7
project folders. Two kernel privilege escalation bugs gave it SYSTEM. Its drivers were signed with
certificates stolen from two Taiwanese hardware vendors, so Windows loaded them without complaint.

**Choosing the target.** The payload checked for very specific conditions before doing anything:
Step 7 software, particular PLC models, and frequency-converter drives from two vendors running
between 807 Hz and 1210 Hz. Everywhere else it just spread. That's why it infected so many
machines but damaged only one kind of installation.

**The sabotage.** On a matching system Stuxnet replaced the Step 7 communication library
(`s7otbxdx.dll`). That gave it a rootkit *between the engineer and the PLC*: it injected its own
code blocks into the PLC and hid them from anyone reading the PLC back. Every so often the code
drove the motors to 1410 Hz, then down to 2 Hz, then to 1064 Hz, while it replayed recorded
normal sensor values to the operators' screens.

```mermaid
flowchart LR
  U[USB drive with<br/>crafted .lnk] -->|icon shown =<br/>code runs| H[Windows host]
  H -->|Spooler / MS08-067 /<br/>shares / WinCC password| H2[Engineering<br/>workstation]
  H2 --> K[Stolen-cert drivers<br/>rootkit + SYSTEM]
  K --> S[Swap s7otbxdx.dll<br/>Step 7 library]
  S -->|Program Download<br/>hidden blocks| P[S7-315 / S7-417 PLC]
  P -->|1410 Hz → 2 Hz → 1064 Hz| M[Centrifuge drives]
  P -.->|replayed normal values| O[Operator HMI]
```

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Initial access | Infected USB drives carried into the air-gapped network | [T1091 Replication Through Removable Media](https://attack.mitre.org/techniques/T1091/) |
| Privilege escalation | Two Windows kernel zero-days (MS10-073, MS10-092) | [T1068 Exploitation for Privilege Escalation](https://attack.mitre.org/techniques/T1068/) |
| Stealth | Rootkit drivers signed with stolen Realtek/JMicron certificates | [T1553.002 Code Signing](https://attack.mitre.org/techniques/T1553/002/), [T1014 Rootkit](https://attack.mitre.org/techniques/T1014/) |
| Lateral movement | Print Spooler and MS08-067 bugs; WinCC default password; infected Step 7 projects | [T1210 Exploitation of Remote Services](https://attack.mitre.org/techniques/T1210/), [T1078.001 Default Accounts](https://attack.mitre.org/techniques/T1078/001/), [T1080 Taint Shared Content](https://attack.mitre.org/techniques/T1080/) |
| Targeting | Payload ran only on the exact PLC and drive configuration | [T1480 Execution Guardrails](https://attack.mitre.org/techniques/T1480/) |
| Command and control | HTTP to two football-themed domains, for updates | [T1071.001 Web Protocols](https://attack.mitre.org/techniques/T1071/001/) |
| ICS impact | Infected Step 7 projects, downloaded hidden blocks, changed drive speed, faked the view | ICS: [T0873](https://attack.mitre.org/techniques/T0873/), [T0843](https://attack.mitre.org/techniques/T0843/), [T0831](https://attack.mitre.org/techniques/T0831/), [T0832](https://attack.mitre.org/techniques/T0832/) |

ATT&CK lists all of these under [Stuxnet (S0603)](https://attack.mitre.org/software/S0603/); the
T08xx IDs come from the separate ICS matrix.

## Use case: attacker side
Studied here for its design and its detection, not for reuse; see [ethics & legal](../../ethics-and-legal.md).
Stuxnet showed what a well-resourced attacker can do against a physical process:

- **An air gap only slows things down.** USB drives, contractors' laptops and project files cross it.
- **Trust is the weapon.** Signed drivers, the vendor's own engineering library and the
  operators' own screens were all turned against the defenders.
- **The impact hides in the process.** Damage looked like equipment failure, so engineers
  looked for mechanical causes, not an attacker.
- **Precise targeting.** Strict guardrails kept the payload quiet on the ~100,000 machines that
  weren't the target, which delayed discovery.

## Use case: defender side
- **Signals that would have caught it:** drivers loading with signatures from vendors that
  had no hardware in the plant (and later, revoked signatures); `.lnk` files on removable
  media; new or changed DLLs in the Step 7 folder; program downloads to PLCs outside a change
  window or from a station that isn't the engineering workstation; HTTP from control-network
  hosts to the Internet; process values that look *too* steady.
- **Mitigation:** MS10-046, MS10-061, MS10-073 and MS10-092; Siemens' WinCC password guidance;
  revoking the stolen certificates; removable-media control (block or scan-and-copy stations).
- **What would have broken the chain earlier:** strict USB control into the control network;
  allow-listing on engineering workstations; PLCs in a key-switch mode that blocks remote program
  changes; monitoring of S7 "download" and "stop" commands; independent safety instrumentation
  that doesn't trust the HMI's view.

### Detection in practice
On Windows, flag any kernel driver whose signature isn't valid. Sysmon logs driver loads as
event ID 6 with the signature status:

```yaml
title: Kernel Driver Loaded Without a Valid Signature
id: 0b9e4d2a-7c31-4f6e-8a15-3e2d9c6b1f47
status: experimental
description: |
  Stuxnet loaded rootkit drivers signed with stolen Realtek and JMicron certificates; once the
  certificates were revoked, the same drivers showed up as revoked. Any driver whose signature is
  missing, revoked or expired deserves a look.
references:
  - https://docs.broadcom.com/doc/security-response-w32-stuxnet-dossier-11-en
author: cyber-cookbook
date: 2026-12-02
tags:
  - attack.stealth
  - attack.t1553.002
  - attack.t1014
logsource:
  product: windows
  category: driver_load
detection:
  unsigned:
    Signed: 'false'
  bad_status:
    SignatureStatus:
      - 'Revoked'
      - 'Expired'
      - 'Unavailable'
  condition: unsigned or bad_status
falsepositives:
  - Old hardware drivers and test-signed lab drivers; baseline them by hash
level: medium
```

A rule catches *invalid* signatures, but in early 2010 Stuxnet's were *valid*. So also audit the
installed drivers and ask whether each signer makes sense for the machine. On an engineering
workstation, a network-card vendor's driver with no matching hardware is a finding:

```powershell
# driver_audit.ps1 - every installed kernel driver whose file signature is not Valid, with its signer.
# Read-only; run as an ordinary user. Revoked or missing signatures are what Stuxnet's drivers showed.
$rows = foreach ($d in Get-CimInstance Win32_SystemDriver) {
    $path = $d.PathName -replace '^\\\?\?\\', '' -replace '^\\SystemRoot', $env:SystemRoot `
                        -replace '^System32', "$env:SystemRoot\System32"
    if (-not $path -or -not (Test-Path -LiteralPath $path)) { continue }
    $sig = Get-AuthenticodeSignature -LiteralPath $path
    [pscustomobject]@{ Driver = $d.Name; State = $d.State; Status = $sig.Status
                       Signer = ($sig.SignerCertificate.Subject -replace '^CN=([^,]+).*', '$1'); Path = $path }
}
"{0} drivers checked, {1} not Valid" -f $rows.Count, @($rows | Where-Object Status -ne 'Valid').Count
$rows | Where-Object Status -ne 'Valid' | Sort-Object Status, Driver | Format-Table -AutoSize
$rows | Group-Object Signer | Sort-Object Count -Descending | Select-Object -First 5 Count, Name | Format-Table -AutoSize
```

## Lab it
No one should rebuild the payload, and PLC hardware isn't needed to practise the detection side.

1. **Read** the *W32.Stuxnet Dossier* sections "Timeline", "Infection statistics" and
   "Modifying PLCs" (under Sources), and map each part to the attack chain above.
2. **Windows:** run `driver_audit.ps1` on a Windows lab VM, then install Sysmon with a config that
   logs driver loads ([Sysmon](../../20-windows/sysmon.md)) and check the Sigma rule with
   `uvx --from sigma-cli sigma check driver_sig_not_valid.yml`.
3. **ICS traffic:** download `s7comm_downloading_block_db1.pcap` from the Wireshark wiki's
   [SampleCaptures](https://wiki.wireshark.org/SampleCaptures) page (S7COMM section). It is a
   real program download to an S7-300.
4. **Hunt for program changes** in Wireshark with the display filter
   `s7comm.header.rosctr == 1 && s7comm.param.func in {0x1a 0x1b 0x1c 0x28 0x29}` (request
   download, download block, download ended, PI service, PLC stop), or on the command line with
   `tshark -r s7comm_downloading_block_db1.pcap -Y '<same filter>' -T fields -e ip.src -e ip.dst -e s7comm.param.func`.
   In a real plant, every one of these should match a change ticket and the engineering
   workstation's address.
5. **Expected output** (illustrative). The driver audit on a clean VM, then the S7 jobs. The PLC
   (`.40`) pulls the blocks from the engineering station (`.10`), which is how an S7 download
   works:

    ```text
    212 drivers checked, 0 not Valid

    Count Name
    ----- ----
      188 Microsoft Windows
       21 Microsoft Windows Hardware Compatibility Publisher
        3 Microsoft Windows Early Launch Anti-malware Publisher

    192.168.1.10    192.168.1.40    0x1a
    192.168.1.40    192.168.1.10    0x1b
    192.168.1.40    192.168.1.10    0x1b
    192.168.1.40    192.168.1.10    0x1b
    192.168.1.40    192.168.1.10    0x1c
    192.168.1.10    192.168.1.40    0x28
    ```

## Lessons
- A valid signature proves who signed, not that the code is safe; keys get stolen. Watch driver
  loads and signers ([Windows persistence](../../20-windows/persistence.md),
  [Sysmon](../../20-windows/sysmon.md)).
- Air gaps need enforcement: removable-media control and monitoring at every crossing
  ([log sources](../../40-blue-team/log-sources.md)).
- Monitor the process network for control commands, not just IT traffic; a program download
  outside a change window is an incident ([NSM with Zeek & Suricata](../../40-blue-team/nsm-zeek-suricata.md)).
- Malware that targets one configuration hides well everywhere else; hunt for behaviour, not
  only for damage ([threat hunting](../../40-blue-team/threat-hunting.md)).
- Root-cause analysis of a real binary took months of reverse engineering
  ([RE with Ghidra](../../70-specialties/assembly-re-ghidra.md)).

## Sources
- [W32.Stuxnet Dossier v1.4](https://docs.broadcom.com/doc/security-response-w32-stuxnet-dossier-11-en) (Falliere, O Murchu and Chien, Symantec, February 2011): timeline, infection statistics, PLC payload and drive frequencies
- Microsoft bulletins [MS10-046](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2010/ms10-046), [MS10-061](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2010/ms10-061), [MS10-073](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2010/ms10-073), [MS10-092](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2010/ms10-092)
- [CISA ICS advisory ICSA-10-201-01C](https://www.cisa.gov/news-events/ics-advisories/icsa-10-201-01c): USB malware targeting Siemens control software
- [NVD CVE-2010-2568](https://nvd.nist.gov/vuln/detail/CVE-2010-2568) and the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [MITRE ATT&CK: Stuxnet (S0603)](https://attack.mitre.org/software/S0603/)
