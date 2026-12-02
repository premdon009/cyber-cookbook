# Email & phishing analysis

**Level:** L2 · **Platforms:** Linux / Windows · **ATT&CK:** [T1566 Phishing](https://attack.mitre.org/techniques/T1566/) · **Lab:** [PhishTool](https://www.phishtool.com/), [urlscan.io](https://urlscan.io/), [Google Messageheader](https://toolbox.googleapps.com/apps/messageheader/)

## What & why
Phishing is the most common initial-access vector, so analysing a reported email is the single most
frequent task a junior SOC analyst does. The skill: take a suspicious message, decide whether it is
malicious, extract every indicator (sender infrastructure, URLs, attachments), check how far it
spread, and respond — all without detonating anything on your own machine. This L2 note ties
together [log sources](log-sources.md) (mail logs), [triage](soc-workflow-triage.md),
[static](malware-analysis-static.md)/[dynamic](malware-analysis-dynamic.md) analysis (for
attachments) and [threat intel](threat-intelligence.md) (for the IOCs).

## How it works
Analyse the message in layers, from safest outward. Never click a link or open an attachment on a
normal host; use a sandbox or a detonation service.

```mermaid
flowchart LR
  H[Headers: auth + path] --> B[Body: display vs real]
  B --> U[URLs: expand + scan]
  U --> A[Attachments: static/sandbox]
  A --> S[Scope: who else got it?]
  S --> R[Respond: block, purge, report]
```

**Headers tell the truth the body hides.** Read `Received:` from the bottom up to trace the real
path, and check the three authentication results:

| Check | What it proves | Fail means |
|---|---|---|
| SPF | sending IP is authorised for the envelope domain | sent from an unlisted server |
| DKIM | body/headers signed by the domain and unmodified | forged or altered in transit |
| DMARC | SPF/DKIM align with the visible `From:` and policy | spoofed `From:`, or weak policy |

A clean SPF/DKIM/DMARC does **not** mean safe — a compromised legitimate account or a
look-alike domain passes all three. Compare the `From:` display name against the real address, and
watch for homoglyph/look-alike domains.

**URLs:** expand shorteners, strip tracking, and detonate in [urlscan.io](https://urlscan.io/)
(sandboxed browser — keep scans private so you don't tip off the operator). Watch for credential
-harvesting pages that mimic a login.

**Attachments:** extract and analyse statically first — [oletools](https://github.com/decalage2/oletools)
`olevba` for Office macros, the [Didier Stevens Suite](https://github.com/DidierStevens/DidierStevensSuite)
for PDFs — then [sandbox](malware-analysis-dynamic.md) if needed. HTML attachments are often the
phishing page itself (HTML smuggling).

**Scope it.** The reported mail is rarely the only copy. Search the mail logs/gateway for the same
sender, subject, URL or attachment hash, and find every recipient *before* you respond — then purge
and block all of them at once.

## Linux / Windows

=== "Linux"

    ```bash
    # Analyse a saved .eml safely (nothing is rendered or fetched)
    # Headers + auth results
    grep -iE "^(Received|Authentication-Results|Received-SPF|DKIM-Signature|Return-Path|From|Reply-To):" msg.eml
    # Extract URLs and defang them before sharing
    grep -Eoi 'https?://[^"<> ]+' msg.eml | sort -u | sed 's/\./[.]/g; s|http|hxxp|'
    # Pull + hash attachments (ripmime/munpack), then analyse statically
    munpack -t msg.eml 2>/dev/null; sha256sum ./*.{doc,xls,pdf,zip,html} 2>/dev/null
    olevba suspicious.xlsm           # macros, without opening in Office
    ```

=== "Windows"

    ```powershell
    # Microsoft 365 defenders: hunt the campaign across all mailboxes, then remediate
    #   Get-MessageTrace / Get-MessageTraceDetail  -> who received it
    #   Advanced Hunting (EmailEvents, EmailUrlInfo, EmailAttachmentInfo) -> by URL/hash
    #   Search-Mailbox / Purge (or Soft/Hard delete) to remove all copies
    # Decode a raw header quickly with the Google Admin Toolbox Messageheader tool.
    ```

    Paste a raw header into [Google Messageheader](https://toolbox.googleapps.com/apps/messageheader/)
    for a quick, free view of hops, SPF/DKIM/DMARC and delays. For a full workbench use
    [PhishTool](https://www.phishtool.com/).

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first. This note covers
*analysing* phishing, not authoring it; test only against your own lab targets.

Knowing the attacker's levers tells a defender what to inspect:

- **Spoofing vs look-alike vs compromised account** ([T1566](https://attack.mitre.org/techniques/T1566/)):
  spoofing fails DMARC; look-alike domains pass their own checks; a compromised real account passes
  everything — so authentication results narrow, but never fully decide, the verdict.
- **Delivery tricks**: HTML smuggling, link redirects/shorteners, QR codes ("quishing"), and
  attachments that only fetch the payload at open time ([T1566.001](https://attack.mitre.org/techniques/T1566/001/)
  attachment, [T1566.002](https://attack.mitre.org/techniques/T1566/002/) link).
- **Infrastructure reuse** lets you pivot from one mail to a campaign via shared
  domains/certs/templates — the [threat intel](threat-intelligence.md) angle.

## Blue view
- **Artifacts:** the original `.eml`, parsed headers with auth results, defanged URLs, attachment
  hashes and analysis, and the list of affected recipients — recorded as a case.
- **Detection:** mail-gateway and SIEM rules for failed DMARC on your domain, newly registered
  look-alike domains, known-bad URL/attachment hashes, and user-reported-phish spikes. Push
  confirmed IOCs to [MISP](https://www.misp-project.org/)/the SIEM.
- **Prevention / hardening:** enforce SPF, DKIM and **DMARC at `p=reject`** on your own domains;
  enable gateway sandboxing and safe-links; strip/flag risky attachment types; and run user
  reporting + awareness so phish are reported fast.
- **D3FEND:** maps to [Sender MTA Reputation Analysis](https://d3fend.mitre.org/technique/d3f:SenderMTAReputationAnalysis/),
  [Sender Reputation Analysis](https://d3fend.mitre.org/technique/d3f:SenderReputationAnalysis/) and
  message/URL analysis countermeasures.

### Detection in practice
**Read the verdict the receiving server already wrote.** The `Authentication-Results:` header
records SPF, DKIM and DMARC; start there before tracing `Received:` hops.

```bash
# Pull the auth and identity headers from a saved .eml (headers can wrap onto the next line)
grep -iE -A2 '^(Authentication-Results|Received-SPF|From|Return-Path|Reply-To):' sample.eml

# A spoofed lookalike typically reads like this (documentation addresses):
# Authentication-Results: mx.example.org; spf=fail (sender IP is 203.0.113.45)
#   smtp.mailfrom=payro1l-example.com; dkim=none; dmarc=fail action=quarantine
#   header.from=example.com
```

Three things to read: did **DMARC** pass for the visible `From:` domain, does `Return-Path` /
`smtp.mailfrom` belong to the same organisation, and does `Reply-To` quietly point elsewhere.

**Hunt for what happens after the click.** A common next step once a mailbox is phished is a hidden
inbox rule that forwards, deletes or buries replies so the victim never sees the fraud
([T1564.008](https://attack.mitre.org/techniques/T1564/008/) Email Hiding Rules,
[T1114.003](https://attack.mitre.org/techniques/T1114/003/) Email Forwarding Rule). If your
Microsoft 365 audit log lands in Sentinel:

```kql
OfficeActivity
| where TimeGenerated > ago(7d)
| where Operation in~ ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules")
| extend p = tostring(Parameters)
| where p has_any ("ForwardTo", "RedirectTo", "ForwardAsAttachmentTo", "DeleteMessage")
     or p has_any ("RSS Feeds", "Conversation History", "Archive")
| project TimeGenerated, UserId, ClientIP, Operation, p
```

Without a SIEM, sweep every mailbox directly with the Exchange Online PowerShell module:

```powershell
Get-Mailbox -ResultSize Unlimited | ForEach-Object {
    Get-InboxRule -Mailbox $_.UserPrincipalName
} | Where-Object {
    $_.ForwardTo -or $_.RedirectTo -or $_.ForwardAsAttachmentTo -or $_.DeleteMessage -or
    ($_.MoveToFolder -match 'RSS|Conversation History|Archive')
} | Select-Object MailboxOwnerId, Name, ForwardTo, RedirectTo, DeleteMessage, MoveToFolder
```

Pair either one with the sign-in log for the same user: a new rule minutes after a sign-in from an
unfamiliar IP is the pattern to escalate.

## Lab it
1. **Lab:** [PhishTool](https://www.phishtool.com/) (free community tier) with a sample `.eml`, or the
   phishing-analysis challenges on [Blue Team Labs Online](https://blueteamlabs.online/) /
   [CyberDefenders](https://cyberdefenders.org/). Work on a copy; never open attachments on your host.
2. **Headers:** run the `grep` above, read the `Received:` chain bottom-up, and record the SPF,
   DKIM and DMARC results and the true sending IP.
3. **Content:** defang every URL (`hxxps://`), expand and scan it in [urlscan.io](https://urlscan.io/),
   and hash any attachment; examine it statically only (see [static analysis](malware-analysis-static.md)).
4. **Scope:** write how you would find every recipient of the same campaign (sender, subject,
   URL) and which mailboxes clicked. If you have a test tenant, run the inbox-rule sweep above.
5. **Report:** write the verdict with every defanged IOC, map it to
   [T1566](https://attack.mitre.org/techniques/T1566/), and quote the auth-result line, e.g.
   (illustrative values):

    ```text
    Verdict: malicious (credential phish, T1566.002)
    Auth: spf=fail (203.0.113.45) dkim=none dmarc=fail header.from=example.com
    IOCs: hxxps://login-example[.]net/owa, 203.0.113[.]45
    Scope: 37 recipients, 2 clicks; purge after evidence is preserved
    ```

## Check yourself
1. Reading `Received:` headers, how do you find the true origin, and why read them bottom-up?
2. Why does a message passing SPF, DKIM and DMARC still potentially warrant suspicion?
3. Before blocking and purging, what must you do first, and why?
4. In `Authentication-Results:`, which result tells you whether the visible `From:` domain was spoofed, and why isn't SPF alone enough?
5. Why do attackers who phish a mailbox often create an inbox rule next, and what makes such a rule suspicious?

## Go deeper
- [Google Admin Toolbox Messageheader](https://toolbox.googleapps.com/apps/messageheader/) — fast,
  free header analysis.
- [PhishTool](https://www.phishtool.com/) — a full phishing-analysis workbench with ATT&CK mapping.
- [urlscan.io](https://urlscan.io/) — sandboxed URL detonation and screenshots.
