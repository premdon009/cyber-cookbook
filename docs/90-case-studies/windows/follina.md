# Follina: a Word document that runs code without a macro (2022)

| | |
|---|---|
| **Date** | Microsoft guidance and workaround 2022-05-30; fixed in the 2022-06-14 Patch Tuesday updates |
| **CVE / CVSS** | CVE-2022-30190, CVSS 3.1 7.8 (HIGH) per NVD |
| **CISA KEV** | added 2022-06-14 (due 2022-07-05); known use in ransomware campaigns |
| **Affected** | Windows client and server releases that have the Microsoft Support Diagnostic Tool (MSDT) and its `ms-msdt:` URL protocol; take the exact builds from the MSRC table. Office was the delivery vehicle, not the vulnerable component |
| **Bug class** | unsafe handling of arguments passed to MSDT through a URL protocol; NVD lists no CWE, KEV lists CWE-610 (externally controlled reference to a resource) |
| **Impact** | code runs with the privileges of the calling application (usually Word, as the user) when a document is opened, or for RTF files merely previewed, with no macro involved |

## Timeline
- **2022-04**: Microsoft's acknowledgement credits "crazyman with Shadow Chaser Group" for the
  report. Press accounts give different April dates for it; MSRC itself doesn't state one.
- **2022-05 (late)**: the researcher group nao_sec publicly flags an in-the-wild Word sample;
  Huntress and others reproduce the behaviour within days.
- **2022-05-30**: Microsoft publishes CVE-2022-30190 guidance with a registry workaround: remove
  the `ms-msdt` URL protocol. Recorded Future later ties a TA413 phishing wave against Tibetan
  targets to the bug.
- **2022-05-31**: CISA urges organisations to apply the workaround.
- **2022-06-01**: NVD publishes the record (CVSS 3.1 7.8).
- **2022-06-14**: the June cumulative updates fix it (MSRC revision 2.0); CISA adds it to KEV the
  same day.
- **2022-07-12**: a further defense-in-depth fix ships for older Windows versions (KB5015805,
  per MSRC).

## How it works
Three ordinary features line up:

1. **A document can point at a remote resource.** A Word file can declare an external
   relationship in its package that Word fetches when the document opens. In the Follina samples
   it pointed at an HTML page on the attacker's server ([template injection](https://attack.mitre.org/techniques/T1221/)).
2. **HTML can launch a URL protocol.** The fetched page navigated to an `ms-msdt:` URL. Windows
   hands any registered URL protocol to its handler, here `msdt.exe`, along with parameters taken
   from the URL.
3. **MSDT trusted those parameters.** The troubleshooting packs that MSDT runs are PowerShell
   driven. Crafted parameters (Huntress points to a file-browse parameter) made the
   diagnostic host `sdiagnhost.exe` evaluate attacker-supplied script and start a child process.

Because there is no macro, macro-blocking policies didn't help. Microsoft's guidance says
documents from the internet that open in **Protected View** or **Application Guard for Office**
are protected against this attack, which is why the RTF route mattered: Huntress showed that an
RTF file could trigger it from the Windows Explorer **preview pane**, without being opened at all.

The bug is in MSDT, not Office: any program that can open a URL could reach it. The workaround,
deleting `HKEY_CLASSES_ROOT\ms-msdt`, works because the URL then resolves to nothing.

```mermaid
flowchart LR
  D[Word document<br/>external relationship] -->|opens / RTF preview| W[WINWORD.EXE fetches<br/>remote HTML]
  W -->|ms-msdt: URL| M[msdt.exe<br/>crafted parameters]
  M --> S[sdiagnhost.exe]
  S --> P[cmd / PowerShell<br/>attacker's command]
  P --> N[second stage<br/>downloaded]
```

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Deliver | Phishing email with a Word or RTF attachment (or a link to one) | [T1566.001 Spearphishing Attachment](https://attack.mitre.org/techniques/T1566/001/) |
| User opens | The victim opens or previews the file | [T1204.002 Malicious File](https://attack.mitre.org/techniques/T1204/002/) |
| Remote fetch | The document's external relationship pulls in the attacker's HTML | [T1221 Template Injection](https://attack.mitre.org/techniques/T1221/) |
| Exploit | The HTML calls `ms-msdt:` and MSDT mishandles the parameters | [T1203 Exploitation for Client Execution](https://attack.mitre.org/techniques/T1203/) |
| Proxy execution | A signed Windows binary (msdt / sdiagnhost) runs the command | [T1218 System Binary Proxy Execution](https://attack.mitre.org/techniques/T1218/) |
| Run script | PowerShell stager | [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/) |
| Second stage | Download the real payload (LOWZERO backdoor in the TA413 case) | [T1105 Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) |

None of these IDs come from a Microsoft or CISA mapping; all are this cookbook's mapping, based on
the behaviour Microsoft, Huntress and Recorded Future describe.

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). This note ships no exploit document and no
payload strings. What an assessor takes from it:

- **Macros are not the only document risk.** A phishing assessment that only tests macro
  policy misses remote templates and URL protocols. Test whether Office can fetch external
  content and what it can launch ([email and phishing analysis](../../40-blue-team/email-phishing-analysis.md)).
- **Inventory URL protocols.** Every registered protocol handler is code a web page or document
  can start. Listing `HKEY_CLASSES_ROOT` keys that carry a `URL Protocol` value is a cheap
  attack-surface review ([Windows internals](../../20-windows/internals-tokens-services-registry.md)).
- **Report the defence that held.** If Protected View or an attack surface reduction (ASR) rule
  stopped the test, say which; it tells the client what not to turn off
  ([reporting](../../30-red-team/reporting.md)).

## Use case: defender side
- **Signals:**
  - `msdt.exe` whose parent is an Office program (`WINWORD.EXE`, `EXCEL.EXE`, `OUTLOOK.EXE`…);
  - `msdt.exe` with a file-browse parameter plus path traversal or `$(` in its command line;
  - `sdiagnhost.exe` starting `cmd.exe`, `powershell.exe`, `mshta.exe` or `rundll32.exe`;
  - an Office process making an HTTP request for an `.html` file right after a document opens;
  - Sysmon event 13 or a registry audit showing `HKCR\ms-msdt` deleted or restored (the
    workaround being applied or undone).
- **Ready-made content:** SigmaHQ's MSDT rules (suspicious parent, arbitrary command execution,
  answer-file execution, `sdiageng.dll` loaded by msdt, Follina PowerShell script block) and
  Splunk's CVE-2022-30190 analytic story. Microsoft Defender shipped `Mesdetty` detections, named
  in the MSRC guidance.
- **Mitigation:**
  - install the June 2022 cumulative updates or later (and KB5015805 on older Windows);
  - keep Protected View on for internet files and don't let users click through it by habit;
  - enable the ASR rule "Block all Office applications from creating child processes";
  - where the patch can't land yet, apply Microsoft's workaround from an elevated prompt:
    `reg export HKEY_CLASSES_ROOT\ms-msdt msdt-backup.reg`, then
    `reg delete HKEY_CLASSES_ROOT\ms-msdt /f` (restore later with `reg import`). This disables
    troubleshooter links but not the troubleshooters themselves;
  - turn off the Explorer preview pane for high-risk users, and have the mail gateway inspect
    documents with external relationships.
- **On Linux:** the bug is Windows-only, but the same review applies to Linux desktops:
  `xdg-mime query default x-scheme-handler/<scheme>` shows which program a URL scheme starts, and
  any handler that passes the URL to a shell deserves the same suspicion
  ([Linux hardening](../../10-linux/hardening-cis-lynis.md)).

### Detection in practice
A Sigma rule covering the three links in the chain. Any one of them is suspicious on its own,
so the condition is an `or`:

```yaml
title: MSDT Started by Office, With a Follina-Style Argument, or Spawning a Shell
id: 9f811841-380a-48ee-949b-4b424285071f
status: experimental
description: |
  Follina (CVE-2022-30190): a document's remote HTML calls the ms-msdt: URI, so an Office program
  starts msdt.exe with a crafted IT_BrowseForFile parameter, and the diagnostic host sdiagnhost.exe
  then runs the attacker's command. Any one of the three steps is suspicious on its own.
references:
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-30190
  - https://www.huntress.com/blog/microsoft-office-remote-code-execution-follina-msdt-bug
author: Cyber Cookbook
date: 2026-12-03
tags:
  - attack.initial-access
  - attack.t1566.001
  - attack.execution
  - attack.t1203
  - attack.stealth
  - attack.t1218
logsource:
  category: process_creation
  product: windows
detection:
  selection_office_parent:
    ParentImage|endswith:
      - '\WINWORD.EXE'
      - '\EXCEL.EXE'
      - '\POWERPNT.EXE'
      - '\OUTLOOK.EXE'
    Image|endswith: '\msdt.exe'
  selection_args:
    Image|endswith: '\msdt.exe'
    CommandLine|contains: 'IT_BrowseForFile='
  selection_args_trick:
    CommandLine|contains:
      - '$('
      - '/../'
      - '\..\'
  selection_sdiag_child:
    ParentImage|endswith: '\sdiagnhost.exe'
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
      - '\pwsh.exe'
      - '\mshta.exe'
      - '\rundll32.exe'
      - '\regsvr32.exe'
  condition: selection_office_parent or (selection_args and selection_args_trick) or selection_sdiag_child
falsepositives:
  - A troubleshooter that an administrator deliberately starts from a script with a file-browse parameter
level: high
```

It needs process-creation events with command lines: Sysmon event 1, or Security 4688 with
"Include command line in process creation events" enabled ([Sysmon](../../20-windows/sysmon.md),
[detection engineering](../../40-blue-team/detection-engineering-sigma.md)). Note the
`sdiagnhost.exe` → `conhost.exe` pair is normal and deliberately not in the list.

## Lab it
No exploit document: replay Splunk's recording of the attack through the rule, with a few benign
rows added so you can see what it ignores.

1. **Get the data.** From Splunk's attack_data (via `https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/attack_techniques/`),
   download `T1566.001/macro/msdt.log` (Sysmon) and `T1566.001/macro/msdt-windows-security.log`
   (Security 4688) into an empty folder. Treat them as data: read them, don't open them in Office.
2. **Flatten to CSV.** Write a short Python script that pulls each Sysmon event 1 and Security
   4688 out of the XML with a regex and writes `events.csv` with the columns
   `Time,Source,ParentImage,Image,CommandLine` (5 process events). Then append three benign rows
   by hand: `control.exe` → `msdt.exe -id AudioPlaybackDiagnostic`, `sdiagnhost.exe` →
   `conhost.exe`, and `explorer.exe` → `WINWORD.EXE /n report.docx`.
3. **Convert the rule.** Save it as `msdt_follina.yml`, check it with
   `uvx --from sigma-cli sigma check msdt_follina.yml`, then run
   `uvx --from sigma-cli --with pysigma-backend-sqlite sigma convert -t sqlite --without-pipeline msdt_follina.yml > rule.sql`.
4. **Run it.** Load `events.csv` into an in-memory SQLite table called `logs`, replace
   `SELECT *` in `rule.sql` with `SELECT Time, Source, ParentImage, Image`, and print each row.
   Before you run it, predict which rows match and which selection catches each one. Then look
   at the three Security 4688 rows: their parent is `cmd.exe` or `powershell.exe`, not Office, so
   which selection caught them?
5. **Expected output** (4 matches; the three benign rows and one plain `msdt.exe` row don't
   match):

    ```text
    2022-05-31 13:02:29  sysmon-1  C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE  C:\Windows\System32\msdt.exe
    2022-09-15 19:42:03  security-4688  C:\Windows\System32\cmd.exe  C:\Windows\System32\msdt.exe
    2022-09-15 19:41:57  security-4688  C:\Windows\System32\cmd.exe  C:\Windows\System32\msdt.exe
    2022-09-15 19:40:06  security-4688  C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe  C:\Windows\System32\msdt.exe
    ```

## Lessons
- Blocking macros isn't document security: remote templates and URL protocols reach code without
  one, so test what Office can fetch and launch ([email and phishing analysis](../../40-blue-team/email-phishing-analysis.md)).
- Parent–child process pairs are some of the most durable detections; "Office spawns a system
  utility" caught Follina before anyone had a signature ([threat hunting](../../40-blue-team/threat-hunting.md)).
- A quick, reversible workaround (delete one registry key) bought two weeks until the patch;
  know how to push and later undo such changes fleet-wide ([incident response](../../40-blue-team/incident-response-lifecycle.md)).
- Signed Windows binaries running attacker commands are a pattern, not a one-off; keep a list of
  the ones your rules watch ([Windows privilege escalation and LOLBins](../../20-windows/privilege-escalation.md)).

## Sources
- [MSRC: CVE-2022-30190 security update guide](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-30190): revisions, acknowledgement, update KBs
- [MSRC blog: Guidance for CVE-2022-30190](https://web.archive.org/web/20230106204645/https://msrc-blog.microsoft.com/2022/05/30/guidance-for-cve-2022-30190-microsoft-support-diagnostic-tool-vulnerability/) (2022-05-30, archived): mechanism, registry workaround, Protected View, Defender detections
- [CISA: Microsoft releases workaround guidance on MSDT "Follina" vulnerability](https://www.cisa.gov/news-events/alerts/2022/05/31/microsoft-releases-workaround-guidance-msdt-follina-vulnerability) (2022-05-31)
- [NVD: CVE-2022-30190](https://nvd.nist.gov/vuln/detail/CVE-2022-30190): CVSS, publication date
- [CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2022-30190): KEV dates, ransomware use
- [Huntress: Microsoft Office remote code execution "Follina" MSDT bug](https://www.huntress.com/blog/microsoft-office-remote-code-execution-follina-msdt-bug) (2022-05): process tree, RTF preview-pane route
- [Recorded Future: TA413 adopts new capabilities in pursuit of Tibetan targets](https://www.recordedfuture.com/research/chinese-state-sponsored-group-ta413-adopts-new-capabilities-in-pursuit-of-tibetan-targets): TA413 use, LOWZERO
- [Splunk attack_data: T1566.001/macro](https://github.com/splunk/attack_data/tree/master/datasets/attack_techniques/T1566.001/macro): the recorded events used in the lab
