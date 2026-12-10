# Email security gateways

**Level:** L3 · **Platforms:** Linux / Windows · **ATT&CK:** [T1566 Phishing](https://attack.mitre.org/techniques/T1566/) · **Lab:** [SIEM stack](../lab/siem-stack.md)

## What & why
An email security gateway (ESG) is the layer that inspects mail **before** it reaches the inbox:
Mimecast, Proofpoint and Microsoft Defender for Office 365 are the commercial examples, but the
building blocks — sender authentication, attachment sandboxing, URL rewriting, and post-delivery
clawback — are open concepts. The ESG is where [phishing triage](email-phishing-analysis.md) shifts
left: instead of an analyst examining a reported message after someone clicked, the gateway detonates
the attachment in a sandbox, rewrites every link so a click is checked at click-time, and can pull a
malicious mail back out of every mailbox once it's recognised. This note is about **where the gateway
sits and what it catches**, so you know what reached the user when it fails. It sits at L3 next to
[email & phishing analysis](email-phishing-analysis.md) (which covers triaging the one that got
through) and [threat intelligence](threat-intelligence.md) (which feeds the gateway's indicators).

## How it works
Mail passes a pipeline of checks; each can quarantine, tag or rewrite before delivery:

```mermaid
flowchart LR
  A[Inbound SMTP] --> B[SPF / DKIM / DMARC]
  B --> C[Reputation + anti-spam]
  C --> D[Attachment sandbox detonation]
  D --> E[URL rewrite / safe-links]
  E --> F{Verdict}
  F -->|clean| G[Inbox]
  F -->|malicious| H[Quarantine]
  G -.post-delivery.-> I[Clawback / auto-purge on new verdict]
```

The two ideas worth internalising: **time-of-click checking** (the URL is re-evaluated when the user
clicks, not only at delivery, because attackers weaponise a benign link after it passes) and
**post-delivery remediation** (a verdict can change hours later, so the gateway must reach into
mailboxes and remove what it already delivered).

## Linux / Windows

=== "Linux"

    ```bash
    # Self-hosted equivalents of ESG building blocks
    # Rspamd / SpamAssassin score inbound; ClamAV scans attachments
    rspamc stat                                  # scores, actions, learned stats
    # Verify sender authentication on a raw message
    dig +short TXT _dmarc.example.com            # DMARC policy
    opendkim-testmsg < suspicious.eml            # DKIM signature check
    spfquery --scope mfrom --id user@example.com --ip 203.0.113.9
    ```

=== "Windows"

    ```powershell
    # Microsoft 365 / Defender for Office 365 concepts via Exchange Online PowerShell
    Get-SafeLinksPolicy | Select Name, IsEnabled, ScanUrls, DeliverMessageAfterScan
    Get-SafeAttachmentPolicy | Select Name, Action, Enable
    # Hunt mailbox rules that forward externally (post-compromise)
    Search-UnifiedAuditLog -Operations New-InboxRule,Set-Mailbox -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) |
      Where-Object { $_.AuditData -match 'Forward|RedirectTo' }
    ```

## Red view
- **What the attacker needs first:** nothing but a target address — the ESG is the first control they
  must beat for initial access. They evade it with trusted-service
  links (file-share, cloud docs) that pass reputation, HTML smuggling or password-protected archives
  the sandbox can't open, link-after-delivery weaponisation, and lookalike/compromised senders that
  pass DMARC. Once inside a mailbox, they add a [forwarding rule](email-phishing-analysis.md) to keep
  access and run [internal spearphishing](https://attack.mitre.org/techniques/T1534/) from a trusted
  account.
- Defender-first note — keep any send-testing to your own lab tenant; see [ethics & legal](../ethics-and-legal.md).
- ATT&CK: [T1566.001](https://attack.mitre.org/techniques/T1566/001/) / [T1566.002](https://attack.mitre.org/techniques/T1566/002/),
  T1534, [T1204.001](https://attack.mitre.org/techniques/T1204/001/) / [T1204.002](https://attack.mitre.org/techniques/T1204/002/),
  [T1598.003](https://attack.mitre.org/techniques/T1598/003/), [T1114.003](https://attack.mitre.org/techniques/T1114/003/).

## Blue view
- **Artifacts:** gateway verdict logs (delivered / quarantined / clicked-and-blocked), the M365
  unified audit log (`New-InboxRule`, `Set-Mailbox`), safe-links click events, message trace, and the
  authentication results header (`Authentication-Results: spf=... dkim=... dmarc=...`).
- **Detection:** the highest-value post-delivery tell is an **external mail-forwarding rule** created
  on a mailbox — a near-universal step after an account takeover. Sigma below.
- **Prevention / hardening:** enforce DMARC `p=reject`; turn on safe-attachments (detonation) and
  safe-links (time-of-click) or their open equivalents; block or sandbox archive/macro types; enable
  automatic post-delivery purge; alert on new external forwarding rules; user reporting button wired
  to the SOC.
- **D3FEND:** [MessageAnalysis](https://d3fend.mitre.org/technique/d3f:MessageAnalysis/),
  [SenderMTAReputationAnalysis](https://d3fend.mitre.org/technique/d3f:SenderMTAReputationAnalysis/),
  [URLAnalysis](https://d3fend.mitre.org/technique/d3f:URLAnalysis/),
  [FileAnalysis](https://d3fend.mitre.org/technique/d3f:FileAnalysis/),
  [EmailRemoval](https://d3fend.mitre.org/technique/d3f:EmailRemoval/).

### Detection in practice
A rule that silently forwards or deletes mail is how attackers keep access and watch replies. Alert on
creation of any external-forwarding rule:

```yaml
title: External mail forwarding rule created
id: 9d4f1c27-2a8b-4e63-9f10-7c5d2b8e4a31
status: experimental
description: Attackers who take a mailbox often add a rule that silently forwards or deletes mail to
  keep access and watch replies.
logsource:
  product: m365
  service: exchange
detection:
  selection:
    Operation:
      - 'New-InboxRule'
      - 'Set-InboxRule'
      - 'Set-Mailbox'
  forward:
    Parameters|contains:
      - 'ForwardTo'
      - 'ForwardAsAttachmentTo'
      - 'ForwardingSmtpAddress'
      - 'RedirectTo'
  condition: selection and forward
level: high
tags:
  - attack.collection
  - attack.t1114.003
falsepositives:
  - Users who set up legitimate forwarding; confirm the destination is internal.
```

## Lab it
1. **Lab:** use a free Microsoft 365 Developer tenant (or a self-hosted Rspamd/Postfix on the
   [SIEM stack](../lab/siem-stack.md)); enable audit logging and forward it to your SIEM.
2. **Simulate:** from a test mailbox, create an inbox rule that forwards all mail to an external
   address — the classic account-takeover step.
3. **Detect:** load the Sigma rule above; confirm the `New-InboxRule` with an external `ForwardTo`
   fires at high severity.
4. **Harden:** set a transport rule to block auto-forwarding to external domains, enforce DMARC
   `p=reject`, and re-test the rule creation.
5. **Expected result** (illustrative):

    ```text
    [HIGH] External mail forwarding rule created  User=alice@contoso  ForwardTo=exfil@gmail.com
    after transport-rule block: rule creation denied; message trace shows forward dropped
    ```

## Check yourself
1. Why does time-of-click URL checking catch attacks that delivery-time scanning misses?
2. What is post-delivery remediation, and why must an ESG reach into mailboxes to do it?
3. Which ESG checks does a trusted-cloud-service phishing link bypass, and why?
4. Why is a new external forwarding rule a near-universal account-takeover signal?
5. How do SPF, DKIM and DMARC differ in what they each actually verify?

## Go deeper
- [Email & phishing analysis](email-phishing-analysis.md) — triaging the message that got through.
- [Threat intelligence: CTI, IOCs vs TTPs](threat-intelligence.md) — the indicators that feed the gateway.
- [Microsoft — Defender for Office 365 overview](https://learn.microsoft.com/en-us/defender-office-365/mdo-about) — safe-links, safe-attachments and clawback concepts, free.
