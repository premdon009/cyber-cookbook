# 3CX DesktopApp: a supply-chain attack that started with another supply-chain attack (2023)

| | |
|---|---|
| **Date** | trojanised builds signed from late 2022; first detections from 2023-03-22; public 2023-03-29; root cause (X_TRADER) published 2023-04-20 |
| **CVE / CVSS** | CVE-2023-29059, CVSS 3.1 **7.8** (`AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`): a label for "embedded malicious code", not a coding flaw. The loader also leaned on CVE-2013-3900, an old Windows signature-check weakness |
| **CISA KEV** | CVE-2023-29059: no. CVE-2013-3900: yes (added 2022-01-10) |
| **Affected** | 3CX Desktop App (Electron) for Windows 18.12.407 and 18.12.416; for macOS 18.11.1213, 18.12.402, 18.12.407 and 18.12.416 |
| **Bug class** | software supply chain: the vendor's own build environment produced and signed trojanised installers |
| **Impact** | signed malicious updates reached 3CX customers through the normal updater (3CX claims 600,000+ customer companies, a marketing figure, not an infection count). Only selected victims got second-stage malware, focused on cryptocurrency firms |

## Timeline
- **2020**: Trading Technologies retires its X_TRADER trading software, but the installer stays
  downloadable from its website.
- **2022**: a 3CX employee installs a trojanised, validly signed X_TRADER installer on a personal
  computer. The backdoor steals their corporate credentials; the actor logs in to 3CX's VPN two days
  later (Mandiant, via Krebs). The exact month is not public.
- **2022-11-12**: compile date of the malicious Windows `ffmpeg.dll` (Unit 42). On 2022-12-07 the
  actor's GitHub repository of icon files gets its first commit.
- **2023-03-22**: EDR and antivirus products start flagging the 3CX update; users report it on 3CX's
  forum (Volexity).
- **2023-03-29**: CrowdStrike publicly reports signed 3CXDesktopApp binaries beaconing to attacker
  infrastructure; 3CX acknowledges the compromise and tells customers to uninstall the desktop app.
- **2023-03-30**: Volexity publishes its analysis; the C2 domains and GitHub repository are taken
  down; CVE-2023-29059 is published.
- **2023-04-20**: Mandiant reports the root cause, the trojanised X_TRADER, and calls it the first
  time it has seen one software supply-chain attack lead to another. CISA releases analysis report
  AR23-110A on the ICONICSTEALER second stage the same day.
- **2023-11-23**: the UK NCSC and South Korea's NIS publish a joint advisory on North Korean
  state-linked supply-chain attacks that covers 3CX.

## How it works
Two vendors were compromised in a row, and both times the result was a *validly signed* program.

1. **The first supply chain.** The actor compromised Trading Technologies' website and replaced
   the X_TRADER installer with a trojanised one. It still carried a valid signature: the extra code
   sat in the certificate table's padding, which Windows ignores when it checks the signature by
   default. This is CVE-2013-3900; Microsoft's fix (`EnableCertPaddingCheck`) is opt-in.
2. **Into 3CX.** The employee's personal PC ran the backdoor, VEILEDSIGNAL. The actor took their
   corporate credentials, signed in to the VPN, moved through the network with a proxy tool disguised
   as `MsMpEng.exe`, and reached the Windows and macOS **build servers**.
3. **The second supply chain.** On the build servers the actor swapped in malicious versions of
   libraries the Electron app bundles. 3CX's own pipeline then built and signed the installers, which
   customers got through the normal download page and in-app updater.
4. **Quiet start.** On Windows the signed `3CXDesktopApp.exe` loaded the malicious `ffmpeg.dll`, which
   decrypted shellcode hidden at the end of an otherwise genuine `d3dcompiler_47.dll`. The implant
   slept for a random 1 to 4 weeks after install.
5. **Dead-drop C2.** It then downloaded `.ico` files from a GitHub repository; each had an encrypted
   C2 address appended. It beaconed over HTTPS to domains such as `msstorageazure[.]com`.
6. **Pick the victims.** Most installs got only an information stealer (ICONICSTEALER: host details
   and browser history). A few targets, mostly cryptocurrency companies, got further backdoors.

```mermaid
flowchart LR
  A[Trading Technologies site<br/>trojanised X_TRADER] --> B[3CX employee's<br/>personal PC]
  B --> C[Stolen creds:<br/>VPN into 3CX]
  C --> D[Windows + macOS<br/>build servers]
  D --> E[Signed 3CX installers<br/>with bad ffmpeg library]
  E --> F[Customers: sleep 1-4 weeks,<br/>GitHub .ico, C2 beacon]
  F --> G[Stealer; chosen targets<br/>get more malware]
```

Mandiant tracks the actor as UNC4736, "a suspected North Korean nexus cluster", and links it with
moderate confidence to the AppleJeus activity; CrowdStrike named LABYRINTH CHOLLIMA. These are vendor
attributions; Trading Technologies said it could not verify Mandiant's findings.

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Two supply chains | Trojanised X_TRADER, then trojanised 3CX builds | [T1195.002 Compromise Software Supply Chain](https://attack.mitre.org/techniques/T1195/002/) |
| Into 3CX | VPN with the employee's stolen credentials | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) |
| Trusted files | Valid signatures on both trojanised products | [T1553.002 Code Signing](https://attack.mitre.org/techniques/T1553/002/) |
| Load | Signed app loads a malicious DLL from its own folder | [T1574.001 DLL](https://attack.mitre.org/techniques/T1574/001/) (formerly T1574.002) |
| Run in memory | Shellcode reflectively loads the payload | [T1620 Reflective Code Loading](https://attack.mitre.org/techniques/T1620/) |
| Find C2 | Encrypted addresses inside GitHub-hosted icons | [T1102.001 Dead Drop Resolver](https://attack.mitre.org/techniques/T1102/001/) |
| Beacon | HTTPS to attacker domains | [T1071.001 Web Protocols](https://attack.mitre.org/techniques/T1071/001/) |
| Collect | Browser history from selected hosts | [T1217 Browser Information Discovery](https://attack.mitre.org/techniques/T1217/) |

MITRE tracks the operation as campaign C0057.

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). Nobody tests a supply chain by trojanising a real
vendor's product. In an authorised red-team or build-security review, the questions are:

- **Can a developer's or build engineer's credentials reach the build servers from anywhere?** Map
  the path from a single stolen VPN login to signing ([AD attack paths](../../30-red-team/ad-attack-paths.md)).
- **Do personal or unmanaged devices hold corporate credentials?** That's how this one began.
- **Would anyone notice a changed third-party library?** Compare what ships with what upstream
  released, and check that builds are reproducible.
- **Where does the signing key live, and what can ask it to sign?** Signing whatever the pipeline
  produces makes the signature worthless as a check.

## Use case: defender side
- **Signals:**
  - a signed `3CXDesktopApp.exe` starting shells or script hosts (Sysmon event 1, 4688);
  - the app loading an `ffmpeg.dll` or `d3dcompiler_47.dll` whose hash is on the published IOC lists
    (Sysmon event 7);
  - a softphone downloading `.ico` files from `raw.githubusercontent.com`, then contacting
    newly-registered domains, with a `__tutma` cookie in the HTTPS request (proxy or TLS inspection);
  - on the 3CX side: `MsMpEng.exe` in `C:\Windows\System32` (Defender doesn't live there), and an
    unexpected DLL loaded by the IKEEXT service.
- **Ready-made content:** SigmaHQ's `rules-emerging-threats/2023/TA/3CX-Supply-Chain/` (process,
  image-load, proxy, DNS and update rules); Mandiant, Volexity and CISA AR23-110A YARA rules; Florian
  Roth's `gen_mal_3cx_compromise_mar23.yar` in signature-base.
- **Mitigation:**
  - uninstall the affected builds and rotate credentials on any host that ran them. 3CX pointed
    customers to its browser (PWA) client, then re-released the Windows app as 18.12.425, signed with
    a new certificate;
  - set `EnableCertPaddingCheck` (REG_DWORD `1` under `HKLM\Software\Microsoft\Cryptography\Wintrust\Config`,
    and under `Wow6432Node` on 64-bit Windows, then restart) so Windows rejects files with data hidden
    in signature padding. Microsoft keeps it opt-in because it can break some installers: test first;
  - egress allow-lists for apps that should only talk to their vendor;
  - separate build systems from the corporate network and identity; MFA on VPN; managed devices only.
- **On Windows:** the inventory script below checks for affected builds and for the padding check
  ([Sysmon](../../20-windows/sysmon.md), [persistence](../../20-windows/persistence.md)).

### Detection in practice
The installed app is validly signed by 3CX, so "unsigned binary" alerts stay quiet. Watch what the
trusted app *does* instead. A softphone that starts a shell is worth a look:

```yaml
title: 3CX Desktop App Starting a Shell or Script Host
id: cd6a754c-4584-400d-b37b-186b8d87aaf5
status: experimental
description: |
  A softphone has no reason to start a command shell or script host. In the 2023 3CX supply-chain
  compromise the validly signed 3CXDesktopApp.exe loaded a trojanised ffmpeg.dll, so the parent is
  signed and trusted; what the app starts is the signal. The Electron app starting copies of itself
  (renderer and GPU processes) and its own updater is normal and is not matched.
references:
  - https://cloud.google.com/blog/topics/threat-intelligence/3cx-software-supply-chain-compromise
  - https://unit42.paloaltonetworks.com/3cxdesktopapp-supply-chain-attack/
author: Cyber Cookbook
date: 2026-12-04
tags:
  - attack.initial-access
  - attack.t1195.002
  - attack.execution
  - attack.t1059
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    ParentImage|endswith: '\3CXDesktopApp.exe'
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
      - '\pwsh.exe'
      - '\rundll32.exe'
      - '\regsvr32.exe'
      - '\mshta.exe'
      - '\wscript.exe'
      - '\cscript.exe'
      - '\certutil.exe'
  condition: selection
falsepositives:
  - Unknown; a support engineer running diagnostics from inside the app should be rare enough to check by hand
level: high
```

In this campaign the implant mostly ran in memory inside the app, so pair the rule with network
signals ([detection engineering](../../40-blue-team/detection-engineering-sigma.md)). For exposure,
a read-only inventory of affected builds and the CVE-2013-3900 setting:

```powershell
# check_3cx_exposure.ps1 - read-only check for the two things the 3CX case turns on:
#  1. Is a 3CX Desktop App build from the compromised range installed (Windows 18.12.407 / 18.12.416)?
#  2. Is the opt-in strict Authenticode check for CVE-2013-3900 (EnableCertPaddingCheck) turned on?
# Changes nothing. Run in Windows PowerShell 5.1 or PowerShell 7; admin rights only widen what it can read.
param(
  [string[]]$Roots = @("$env:SystemDrive\Users\*\AppData\Local\Programs\3CXDesktopApp",
                       "$env:ProgramFiles\3CXDesktopApp"),
  [string[]]$AffectedVersions = @('18.12.407', '18.12.416')
)

$found = $false
foreach ($exe in Get-ChildItem -Path ($Roots | ForEach-Object { Join-Path $_ '3CXDesktopApp.exe' }) -ErrorAction SilentlyContinue) {
  $found = $true
  $ver = $exe.VersionInfo.ProductVersion
  $bad = [bool]($AffectedVersions | Where-Object { $ver -like "$_*" })
  $ffmpeg = Join-Path $exe.DirectoryName 'ffmpeg.dll'
  $sig = if (Test-Path $ffmpeg) { (Get-AuthenticodeSignature $ffmpeg).Status } else { 'no ffmpeg.dll' }
  '{0,-9} {1}  version={2}  ffmpeg.dll signature={3}' -f ($(if ($bad) { 'AFFECTED' } else { 'ok' })), $exe.FullName, $ver, $sig
}
if (-not $found) { 'no 3CX Desktop App found under: ' + ($Roots -join '; ') }

# CVE-2013-3900: Windows accepts extra data in a signed file's certificate padding unless this is "1".
foreach ($key in 'HKLM:\Software\Microsoft\Cryptography\Wintrust\Config',
                 'HKLM:\Software\Wow6432Node\Microsoft\Cryptography\Wintrust\Config') {
  $v = (Get-ItemProperty -Path $key -Name EnableCertPaddingCheck -ErrorAction SilentlyContinue).EnableCertPaddingCheck
  '{0,-9} {1}  EnableCertPaddingCheck={2}' -f ($(if ("$v" -eq '1') { 'on' } else { 'OFF' })), $key, $(if ($null -eq $v) { '(not set)' } else { $v })
}
```

Note that the trojanised `ffmpeg.dll` reported a valid signature too: a signature check alone would
not have caught it. Version and hash are what count.

## Lab it
No malware, no samples: the C2 is long dead and the payloads are real malware. Practise the
detections instead.

1. **Validate the rule.** Save it as `softphone_spawns_shell.yml` and run
   `uvx --from sigma-cli sigma check softphone_spawns_shell.yml`; convert it for your SIEM with the
   matching pySigma backend.
2. **Trigger it safely.** In a Windows VM with Sysmon, copy `C:\Windows\System32\cmd.exe` to
   `C:\Lab\3CXDesktopApp\3CXDesktopApp.exe` (only the name is 3CX). Run it and type
   `cmd /c whoami`: Sysmon event 1 now shows `cmd.exe` with the parent path the rule matches.
3. **Run the inventory.** Run `check_3cx_exposure.ps1` as is, then point it at the lab folder:
   `-Roots 'C:\Lab\3CXDesktopApp' -AffectedVersions '10.0'`, so the renamed `cmd.exe` counts as
   affected. Copy `C:\Windows\System32\version.dll` there as `ffmpeg.dll` and run it again: the
   signature shows `Valid`, which tells you nothing about whether the file belongs there.
4. **Read the padding check.** Note whether `EnableCertPaddingCheck` is set. Read Microsoft's
   CVE-2013-3900 guidance before turning it on in a lab VM, then run the script again.
5. **Read the IOCs.** Open SigmaHQ's 3CX folder and list which rules use hashes (they age fast) and
   which use behaviour (they last).
6. **Expected output** (illustrative, from the test folders):

    ```text
    AFFECTED  C:\Lab\3CXDesktopApp\3CXDesktopApp.exe  version=10.0.26100.9818  ffmpeg.dll signature=Valid
    OFF       HKLM:\Software\Microsoft\Cryptography\Wintrust\Config  EnableCertPaddingCheck=(not set)
    OFF       HKLM:\Software\Wow6432Node\Microsoft\Cryptography\Wintrust\Config  EnableCertPaddingCheck=(not set)
    ```

## Lessons
- A valid signature says who built the file, not what went into the build; protect build servers
  like domain controllers ([threat intelligence](../../40-blue-team/threat-intelligence.md)).
- One personal device with corporate credentials started it; MFA and device trust on remote access
  matter ([Azure & Entra ID](../../60-cloud-containers/azure-entra.md)).
- Behaviour outlasts hashes: a trusted app doing something new is the detection that would have
  worked on day one ([threat hunting](../../40-blue-team/threat-hunting.md)).
- Egress control makes a stealthy implant obvious; a softphone has no business on GitHub
  ([NSM with Zeek and Suricata](../../40-blue-team/nsm-zeek-suricata.md)).
- Compare [SolarWinds](solarwinds-sunburst.md), the same idea with a long dwell time, and
  [xz-utils](xz-utils.md), where the attacker became a maintainer.

## Sources
- [Mandiant: 3CX software supply chain compromise initiated by a prior software supply chain compromise](https://cloud.google.com/blog/topics/threat-intelligence/3cx-software-supply-chain-compromise) (2023-04-20): X_TRADER, UNC4736, tooling, YARA
- [CrowdStrike: active intrusion campaign targeting 3CXDesktopApp customers](https://www.crowdstrike.com/en-us/blog/crowdstrike-detects-and-prevents-active-intrusion-campaign-targeting-3cxdesktopapp-customers/) (2023-03-29, updated): first public detection, attribution
- [Unit 42: threat brief on the 3CXDesktopApp supply-chain attack](https://unit42.paloaltonetworks.com/3cxdesktopapp-supply-chain-attack/) (2023-03-30, updated): Windows execution chain, sleep, dates
- [Volexity: 3CX supply chain compromise leads to ICONIC incident](https://www.volexity.com/blog/2023/03/30/3cx-supply-chain-compromise-leads-to-iconic-incident/) (2023-03-30): GitHub icons, C2, ICONICSTEALER
- [CISA AR23-110A: ICONICSTEALER](https://www.cisa.gov/news-events/analysis-reports/ar23-110a) (2023-04-20): malware analysis report and YARA
- [CISA: supply chain attack against 3CXDesktopApp](https://www.cisa.gov/news-events/alerts/2023/03/30/supply-chain-attack-against-3cxdesktopapp) (2023-03-30)
- [MSRC: CVE-2013-3900](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2013-3900) (republished 2022, revised to 2024): `EnableCertPaddingCheck` key, type and opt-in status
- [NVD: CVE-2023-29059](https://nvd.nist.gov/vuln/detail/CVE-2023-29059): versions and CVSS
- [Microsoft MS13-098 / CVE-2013-3900](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2013/ms13-098): the signature-padding weakness and the opt-in fix
- [The Register: UK and South Korea warn of North Korean supply-chain attacks](https://www.theregister.com/2023/11/23/north_korea_attacks/) (2023-11-23): the NCSC/NIS joint advisory covering 3CX
- [MITRE ATT&CK C0057: 3CX supply chain attack](https://attack.mitre.org/campaigns/C0057/): campaign technique mapping
- [SigmaHQ 3CX rules](https://github.com/SigmaHQ/sigma/tree/master/rules-emerging-threats/2023/TA/3CX-Supply-Chain): ready-made detections
