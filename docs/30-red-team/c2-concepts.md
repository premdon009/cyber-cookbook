# C2 concepts & infrastructure (lab)

**Level:** L4 · **Platforms:** any · **ATT&CK:** [TA0011](https://attack.mitre.org/tactics/TA0011/) (Command and Control), [T1071](https://attack.mitre.org/techniques/T1071/), [T1573](https://attack.mitre.org/techniques/T1573/), [T1090](https://attack.mitre.org/techniques/T1090/) · **Lab:** your own isolated lab

## What & why
Command and Control (C2) is how an operator keeps in touch with a compromised host: sending
instructions and receiving results after the initial access. Almost every intrusion has a C2
channel, so understanding its shape is central to both emulation and detection. This note is
deliberately **architecture and detection only** — it explains how C2 is structured and, far more
usefully, what it looks like to a defender and how to catch it. It does **not** cover building
implants, configuring beacons, or evading security products; that's where learning turns into
building offensive capability, and the [ethics page](../ethics-and-legal.md) draws that line.
Builds on [pivoting & tunnelling](pivoting-tunnelling.md). L4 material.

## How it works

**The pieces:**

```mermaid
flowchart LR
  I["Implant / agent<br/>on victim host"] -->|beacon over HTTPS/DNS| R["Redirector<br/>(cheap, disposable)"]
  R --> TS["Team server / C2<br/>(operator console)"]
  O["Operator"] --- TS
  style TS fill:#223,stroke:#88f
```

| Piece | Role |
|---|---|
| **Implant / agent** | The code on the victim that calls out and runs tasks |
| **Listener** | The C2's endpoint that agents talk to |
| **Redirector** | A throwaway relay (HTTP proxy, DNS) in front of the team server, so the real C2 isn't exposed |
| **Team server** | The operator's console that manages agents and tasks |
| **Profile** | Config that shapes what the traffic looks like |

**Beaconing.** An agent usually "beacons": it calls home on an interval, asks for tasks, runs
them, returns output, then sleeps. **This rhythm is the defender's best friend** — regular
call-outs to the same destination stand out from human browsing. Operators add jitter (randomised
intervals) to blur it, but statistical analysis still finds most of it.

**Channels** ([T1071](https://attack.mitre.org/techniques/T1071/)): HTTPS is most common (blends
with web traffic), DNS is slow but crosses restrictive egress, and others exist (cloud services,
messaging apps as dead-drops). Traffic is usually **encrypted** ([T1573](https://attack.mitre.org/techniques/T1573/))
and fronted by **redirectors/proxies** ([T1090](https://attack.mitre.org/techniques/T1090/)).

**Blending in (concepts, with their detection tells).** Beyond the basic shape, operators try to make
C2 traffic look ordinary. Understanding these as *categories* is what lets a defender catch the class:

| Technique (concept) | What it tries to do | ATT&CK | How it still shows |
|---|---|---|---|
| **Traffic-shaping profiles** (e.g. Malleable-C2-style) | Make requests mimic a real web app (URIs, headers, User-Agent) | [T1071.001](https://attack.mitre.org/techniques/T1071/001/), [T1001.003](https://attack.mitre.org/techniques/T1001/003/) | Beacon *rhythm* and JA3/JA4 fingerprint persist even when content looks legit |
| **Domain categorisation / aging** | Use an aged, "business"-categorised domain to pass URL filtering | [T1583.001](https://attack.mitre.org/techniques/T1583/001/) | Destination has near-zero prior history in *your* estate; NRD/first-seen analytics |
| **CDN / domain fronting** | Hide the real C2 behind a trusted CDN hostname | [T1090.004](https://attack.mitre.org/techniques/T1090/004/), [T1102](https://attack.mitre.org/techniques/T1102/) | TLS **SNI ≠ HTTP Host** header; most CDNs now block it, so it's rarer |
| **DGA** (dynamic resolution) | Generate rendezvous domains algorithmically | [T1568.002](https://attack.mitre.org/techniques/T1568/002/) | Bursts of NXDOMAIN, high-entropy domain strings |

None of these beats **behavioural** detection: the beacon interval, the JA4 fingerprint, and the "this
host has never talked to this destination before" signal survive cosmetic blending. This note does
**not** cover writing such profiles — only recognising the category and its footprint.

## Linux / Windows
There are no attack commands here by design. These are **defender** views of C2 traffic.

=== "Linux"

    ```bash
    # Hunt beaconing in Zeek logs with RITA (regular interval to one destination = suspicious)
    rita import zeek_logs/ mylab && rita show-beacons mylab | head

    # By hand: connections from one host to one destination, bucketed by time, with low variance
    zeek-cut id.orig_h id.resp_h ts < conn.log | awk '{print $1,$2}' | sort | uniq -c | sort -rn | head

    # DNS C2 tell: many long, high-entropy subdomains under one parent domain
    zeek-cut query < dns.log | awk '{ if (length($1) > 40) print }' | head
    ```

=== "Windows"

    ```powershell
    # On a host: long-lived outbound connections and their owning process
    Get-NetTCPConnection -State Established |
      Where-Object RemoteAddress -notmatch '^(10\.|192\.168\.|127\.)' |
      Select-Object RemoteAddress,RemotePort,OwningProcess | Sort-Object RemoteAddress
    # Map the PID to an image and check whether that process should be talking to the internet
    Get-Process -Id <pid> | Select-Object Name,Path,StartTime
    ```

## Red view
Only in an isolated lab you own; read [Ethics & legal](../ethics-and-legal.md) first.

- **Why emulate C2 at all:** to generate realistic telemetry so you can build and test detections.
  Running an open-source framework end-to-end in a closed lab teaches you what each stage leaves
  behind, which is the point of the [purple team](../50-purple-team/index.md) section.
- **Frameworks to study** (in the lab): [Sliver](https://sliver.sh/),
  [Havoc](https://github.com/HavocFramework/Havoc) and
  [Mythic](https://docs.mythic-c2.net/version-4.0/home) are open-source and well-documented free
  stand-ins for commercial kits; the [C2 Matrix](https://howto.thec2matrix.com/) compares them. Read
  their docs to understand listeners, redirectors and beaconing — not to tune evasion.
- **Scope note:** this cookbook stops at architecture and operation in a closed lab. It does not
  document implant development, malleable profiles, or techniques for evading specific EDR/AV
  products. Using C2 outside a lab you own is an intrusion.
- For red team *operators*, the real skill that matters for a report is explaining the channel so
  the blue team can detect this class of traffic, not just one tool.

## Blue view
- **Artifacts:**
    - **Beaconing:** regular connections to one destination with low timing variance, small
      consistent request sizes, long total duration.
    - **Suspicious TLS:** self-signed or newly registered certificates, odd JA3/JA4 client
      fingerprints, SNI that doesn't match the destination.
    - **DNS C2:** high query volume, long/high-entropy labels, `TXT`/`NULL` records to one domain.
    - **Host side:** a process with no business reaching the internet holding a long connection;
      unusual parent/child trees; persistence that re-launches the agent.
- **Detection:** beaconing analysis is the highest-value detection. [RITA](https://github.com/activecm/rita)
  over Zeek logs scores it directly. A SIEM sketch on connection logs:

    ```sql
    -- regular outbound to one dest: many connections, low variance in the gap between them
    SELECT id_orig_h, id_resp_h,
           COUNT(*) AS conns,
           STDDEV(gap_seconds) / NULLIF(AVG(gap_seconds),0) AS variation
    FROM (SELECT *, ts - LAG(ts) OVER (PARTITION BY id_orig_h, id_resp_h ORDER BY ts) AS gap_seconds
          FROM zeek_conn)
    GROUP BY id_orig_h, id_resp_h
    HAVING COUNT(*) > 50 AND variation < 0.1;   -- near-constant interval = beacon-like
    ```

    [JA4+](https://github.com/FoxIO-LLC/ja4) fingerprints add a second signal: the same client
    fingerprint across many hosts, or one associated with known tooling.
- **Prevention / hardening:**
    - **Egress control:** force web through an inspecting proxy, allow outbound DNS only to approved
      resolvers, block servers from arbitrary outbound.
    - **TLS inspection** at the boundary where policy and privacy allow; log SNI and certificates.
    - **Application allow-listing** and least privilege so an implant can't persist or run easily.
    - **Threat intel:** block/alert on known C2 infrastructure and newly registered domains.
    - Hunt beaconing routinely; it survives most evasion because the behaviour is intrinsic to C2.
- **D3FEND:** Network Traffic Analysis, Outbound/Inbound Traffic Filtering, DNS Traffic Analysis,
  Per Host Download-Upload Ratio Analysis (see [D3FEND](https://d3fend.mitre.org/)).

## Lab it
1. **Lab:** a fully **isolated** lab (no internet route out) with a victim VM, a Linux C2 host, and
   Zeek/Suricata on the link ([SIEM stack](../lab/siem-stack.md)).
2. **Generate telemetry:** stand up [Sliver](https://sliver.sh/) in the lab, get a benign agent
   beaconing on a short interval over HTTPS between two VMs you own. You're producing traffic to
   study, nothing more.
3. **Detect it:** run [RITA](https://github.com/activecm/rita) over the Zeek logs and find the
   beacon; build the variance query above; capture the TLS fingerprint. Then raise the jitter and
   see how your detection holds up.
4. **Write it up** purple-team style: the channel, the artifacts, the detection, and the one egress
   control that would have stopped it. Carry this into the [purple team](../50-purple-team/index.md) section.

## Check yourself
1. What is a redirector, and why do operators put one in front of the team server?
2. Why is beaconing the defender's best handle on C2, and what do operators do to blur it?
3. When would an adversary choose DNS over HTTPS for C2, and what's the trade-off?
4. What TLS-layer signals can suggest C2 without decrypting the traffic?
5. Why does egress control defeat more C2 than signature detection does?

## Go deeper
- [MITRE ATT&CK - Command and Control](https://attack.mitre.org/tactics/TA0011/): the full technique list.
- [The C2 Matrix](https://howto.thec2matrix.com/): compare frameworks and their features.
- [RITA](https://github.com/activecm/rita) · [JA4+](https://github.com/FoxIO-LLC/ja4): the detection toolkit.
- [The DFIR Report](https://thedfirreport.com/): real intrusions with the C2 traffic described.
- Next: [OPSEC & detection awareness](opsec-detection-awareness.md) · [purple team](../50-purple-team/index.md)
