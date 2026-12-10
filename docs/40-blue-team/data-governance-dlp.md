# Data governance & DLP

**Level:** L3 · **Platforms:** Linux / Windows · **ATT&CK:** [T1039 Data from Network Shared Drive](https://attack.mitre.org/techniques/T1039/) · **Lab:** [SIEM stack](../lab/siem-stack.md)

## What & why
Data Loss Prevention (DLP) and data access governance answer two questions: **where is the sensitive
data, and who is touching it?** Commercial suites (Varonis, Forcepoint, Microsoft Purview, Trend)
classify files, map who can read each share, and alert when access or egress looks abnormal. You can
learn every idea from first principles: label the data, least-privilege the shares, audit object
access, and watch for the two signatures of theft — **mass enumeration** (one account suddenly reading
hundreds of files or listing every share) and **anomalous egress** (a client uploading far more than
its baseline). Attackers who already have valid credentials don't "break in" to data; they browse it
like an insider, so the detection is behavioural, not signature-based. This note sits at L3 alongside
[threat hunting](threat-hunting.md) and [log sources](log-sources.md); it pairs with
[egress controls](egress-controls-dns-web-filtering.md), which stops the data leaving.

## How it works
Governance narrows what's reachable; auditing and DLP watch what's touched and what leaves:

```mermaid
flowchart LR
  A[Classify + label data] --> B[Least-privilege shares/ACLs]
  B --> C[Object-access auditing 5145]
  C --> D{Anomaly?}
  D -->|mass read / share enum| E[Collection alert]
  D -->|egress > baseline| F[Exfil alert]
  E --> G[DLP block / quarantine]
  F --> G
```

The order matters: classification and least privilege shrink the blast radius **before** detection
ever runs, so the auditing has less noise and the anomalies that remain are meaningful.

## Linux / Windows

=== "Linux"

    ```bash
    # Who can read a sensitive share, and who is reading it now?
    find /srv/share -type f -perm -o=r -printf '%m %u %p\n'   # world-readable secrets
    getfacl /srv/share/finance                                # effective ACLs
    # auditd: watch reads of a sensitive directory
    auditctl -w /srv/share/finance -p r -k dlp_read
    ausearch -k dlp_read -ts recent | aureport --file --summary
    ```

=== "Windows"

    ```powershell
    # Map who has access to a share (data access governance, by hand)
    Get-SmbShare | Get-SmbShareAccess
    (Get-Acl \\SRV-FS01\Finance).Access |
      Select IdentityReference, FileSystemRights, AccessControlType
    # Enable object-access auditing, then read 5145 (detailed file share)
    Get-WinEvent -FilterHashtable @{LogName='Security';Id=5145} |
      Where-Object { $_.Message -match '\.kdbx|password|secret' } |
      Select-Object -First 20 TimeCreated, Message
    ```

## Red view
- **What the attacker needs first:** valid credentials and network reach to the file estate — no
  exploit, just access. Then they **enumerate** ([T1135 Network Share Discovery](https://attack.mitre.org/techniques/T1135/),
  [T1083 File and Directory Discovery](https://attack.mitre.org/techniques/T1083/)), **collect** from
  shares (T1039), and **exfiltrate** over an alternative protocol ([T1048](https://attack.mitre.org/techniques/T1048/))
  or to cloud storage ([T1567.002](https://attack.mitre.org/techniques/T1567/002/)). Email estates add
  [T1114 Email Collection](https://attack.mitre.org/techniques/T1114/).
- Tools stay lab-scoped; this is a defender-first note — see [ethics & legal](../ethics-and-legal.md).
  The point for the blue reader is the **shape** of the activity, not the tooling.
- ATT&CK: T1039, T1083, T1135, T1048, T1567.002, T1114.

## Blue view
- **Artifacts:** Windows 5140/5145 (network-share object access), 4663 (file read with auditing on),
  4656 (handle requested); Linux `auditd` read records; proxy/firewall egress byte counts; cloud
  storage upload logs.
- **Detection:** sensitive files read over SMB, and any account whose distinct-file or distinct-share
  count spikes above its baseline. Sigma below catches the credential-bearing-file reads directly;
  pair it with a SIEM aggregation (`count(distinct TargetFilename) by SubjectUserName > N`) for the
  mass-enumeration case.
- **Prevention / hardening:** classify and label data; least-privilege ACLs (remove `Everyone` and
  broad `Authenticated Users` read); DLP policy to block/quarantine labelled content leaving;
  egress controls on upload destinations; honeytoken files whose only purpose is to be read.
- **D3FEND:** [FileAccessPatternAnalysis](https://d3fend.mitre.org/technique/d3f:FileAccessPatternAnalysis/),
  [LocalFilePermissions](https://d3fend.mitre.org/technique/d3f:LocalFilePermissions/),
  [OutboundTrafficFiltering](https://d3fend.mitre.org/technique/d3f:OutboundTrafficFiltering/),
  [NetworkTrafficFiltering](https://d3fend.mitre.org/technique/d3f:NetworkTrafficFiltering/).

### Detection in practice
Object-access auditing on a share lets you flag reads of credential-bearing files — a strong tell for
collection before exfil:

```yaml
title: Sensitive file accessed over SMB share
id: 3a2b6d18-5e4c-47a9-b0d2-9f1c7e83a6b4
status: experimental
description: Object-access auditing on a share flags reads of credential-bearing files - a tell for
  mass collection before exfil.
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 5145
    RelativeTargetName|endswith:
      - '.kdbx'
      - '.pem'
      - '.ppk'
      - '_rsa'
  keywords:
    RelativeTargetName|contains:
      - 'password'
      - 'secret'
  condition: selection or keywords
level: medium
tags:
  - attack.collection
  - attack.t1039
falsepositives:
  - Backup or security tooling that legitimately reads key material; baseline those service accounts.
```

## Lab it
1. **Lab:** on the [SIEM stack](../lab/siem-stack.md), create a Windows file share with a honeytoken
   `passwords.kdbx` and enable "Detailed File Share" auditing; forward Security logs.
2. **Simulate:** from a user VM, enumerate shares (`net view \\SRV-FS01`) then open the honeytoken.
3. **Detect:** load the Sigma rule; confirm the 5145 read of `passwords.kdbx` fires.
4. **Baseline the mass case:** add a SIEM query counting distinct files read per user per hour; copy a
   directory tree and confirm the account crosses the threshold.
5. **Expected result** (illustrative):

    ```text
    [MED] Sensitive file accessed over SMB  Account=CORP\jbloggs  File=\Finance\passwords.kdbx
    agg: CORP\jbloggs read 214 distinct files in 6 min  (baseline 9/hr)  <- collection
    ```

## Check yourself
1. Why is DLP detection behavioural rather than signature-based for an attacker with valid credentials?
2. What are the two signatures of data theft this note focuses on, and which events reveal each?
3. Why does classification + least privilege make the anomaly detection more reliable, not just safer?
4. What makes a honeytoken file a high-signal, low-noise detection?
5. How do egress controls complement DLP once collection has been detected?

## Go deeper
- [Egress controls: DNS & web filtering](egress-controls-dns-web-filtering.md) — stopping the data leaving.
- [Threat hunting with hypotheses](threat-hunting.md) — turning "mass read" into a repeatable hunt.
- [Microsoft Purview — data loss prevention](https://learn.microsoft.com/en-us/purview/dlp-learn-about-dlp) — the concepts, free to read.
