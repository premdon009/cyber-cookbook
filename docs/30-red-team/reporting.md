# Reporting that people act on

**Level:** L2 · **Platforms:** any · **ATT&CK:** n/a (map each finding to its technique) · **Lab:** SysReptor (self-hosted)

## What & why
The report is the only thing the client keeps. A brilliant test with a confusing report changes
nothing, while a modest test with a clear one gets things fixed. Two different readers need it:
**leaders**, who decide what to fund and in what order, and **engineers**, who must reproduce and
fix each issue. A good report serves both, and also gives the blue team what it needs to detect
the same activity next time. This note closes the loop opened in
[methodology & RoE](methodology-scoping-roe.md). L2 material, and worth practising from your first lab box.

## How it works

**Structure** (the shape most public reports share):

| Section | Reader | What goes in it |
|---|---|---|
| **Executive summary** | Leadership | One page, no jargon: what was tested, the 3–5 risks that matter, and what to do first. |
| **Scope & method** | Everyone | Targets, dates, test type, limitations ("no phishing", "2 days only"). |
| **Attack narrative** | Engineers, blue team | The path from start to objective, step by step, with timestamps and ATT&CK IDs. |
| **Findings** | Engineers | One entry per issue (see below), ordered by risk. |
| **Detection notes** | Blue team | What was and wasn't seen, mapped to each step. |
| **Appendices** | Engineers | Hosts, tool output, accounts created, clean-up confirmation. |

**One finding:**

```text
Title           SMB signing not required on 14 servers
Risk            High (CVSS 4.0 vector + your own business context)
Affected        10.10.20.11, .12, ... (full list in appendix B)
Description     What the weakness is, in two or three sentences.
Impact          What an attacker could do with it here, in this network.
Evidence        Command, output, screenshot, timestamp.
Reproduce       Steps the client's engineer can follow safely.
Remediation     The specific fix (setting, GPO, patch), plus the long-term control.
References      Vendor doc, CWE, ATT&CK ID.
```

**Rating risk.** CVSS rates the *vulnerability* in general. Risk is likelihood × impact *for this
client*. An unauthenticated RCE on an isolated test box may matter less than a weak password on
the VPN. State which you used, and use one scale throughout.

```mermaid
flowchart LR
  N[Notes & evidence during the test] --> D[Draft findings]
  D --> Q["Peer review<br/>(accuracy, tone, reproducible?)"]
  Q --> R[Report]
  R --> B[Debrief with client]
  B --> RT[Retest of fixes]
```

## Linux / Windows

=== "Linux"

    ```bash
    # SysReptor community edition: self-hosted, Markdown in, PDF out (see its docs for the installer)
    # Evidence hygiene while you work:
    script -a notes/terminal.log                      # every command and its output
    flameshot gui                                     # screenshots with annotations
    sha256sum loot/* > loot/SHA256SUMS                # prove evidence wasn't altered
    ```

=== "Windows"

    ```powershell
    Start-Transcript -Path .\notes\ps.log -Append    # PowerShell transcript as evidence
    # Snipping Tool (Win+Shift+S) for screenshots; keep the original, annotate a copy
    Get-FileHash .\loot\* -Algorithm SHA256 | Export-Csv .\loot\hashes.csv -NoTypeInformation
    ```

## Red view
- **Write as you go.** Notes taken at the time, with timestamps, are far better than memory.
  Screenshot the proof the moment you get it.
- **Show impact without causing it.** "I could read the HR share" with a directory listing beats
  copying the files. Redact passwords, hashes and personal data in the report.
- **Chain findings.** Three "medium" issues that together give domain admin deserve to be shown as
  a chain in the narrative ([AD attack paths](ad-attack-paths.md)).
- **Be precise and fair.** No "trivially exploitable" unless it is; credit what the client does well.
  Confirm before you claim: a scanner result is not a finding until you've verified it.
- Map every step to [ATT&CK](https://attack.mitre.org/) so defenders can search for it later.
- Ethics apply to reports too: they're sensitive documents. See [Ethics & legal](../ethics-and-legal.md).

## Blue view
- **Artifacts:** ask for the testers' activity log (source IPs, times, commands). It's the ground
  truth for checking your own telemetry.
- **Detection:** turn the attack narrative into a table of *step → expected log → did we alert?*
  Each "no" is a detection to write ([Sigma](../40-blue-team/index.md)).
- **Prevention / process:**
    - Track each finding as a ticket with an owner and a due date set by risk.
    - Fix the **root cause** (e.g. "no LAPS") rather than just the instance ("password reused on host 7").
    - Schedule the **retest**, and check the report says what was cleaned up (accounts, files,
      services the testers created).
    - Store reports encrypted with limited access; they're a map of your weaknesses.
- **D3FEND:** n/a (process).

## Lab it
1. **Lab:** any box you compromised in your lab ([web & CVE targets](../lab/web-and-cve-targets.md)),
   and [SysReptor](https://docs.sysreptor.com/) running locally.
2. **Write** a full report for it: one-page executive summary, narrative with timestamps and ATT&CK
   IDs, and at least three findings in the format above with CVSS 4.0 vectors from the
   [FIRST calculator](https://www.first.org/cvss/).
3. **Blue side:** add a detection-notes section from your [SIEM](../lab/siem-stack.md): for each step,
   which log line or alert shows it?
4. **Compare** with two reports from the [public pentesting reports](https://github.com/juliocesarfort/public-pentesting-reports)
   collection. What do they do better?

## Check yourself
1. Who reads the executive summary, and what must it contain?
2. Why isn't a CVSS score the same as the risk to this client?
3. What makes a finding reproducible?
4. Why include a detection-notes section in a pentest report?
5. What should the report say about clean-up?

## Go deeper
- [Public pentesting reports](https://github.com/juliocesarfort/public-pentesting-reports): real reports from many firms.
- [SysReptor](https://docs.sysreptor.com/) · [Ghostwriter](https://github.com/GhostManager/Ghostwriter): free reporting platforms.
- [FIRST CVSS](https://www.first.org/cvss/): the v4.0 spec and calculator.
- [Red Team Guide](https://redteam.guide/): report templates for red team engagements.
- Next: [OSINT & reconnaissance](osint-recon.md)
