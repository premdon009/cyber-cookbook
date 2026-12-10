# Incident response lifecycle & playbooks

**Level:** L2 · **Platforms:** Linux / Windows · **ATT&CK:** IR responds across the whole [matrix](https://attack.mitre.org/) · **Lab:** [DFIR-IRIS](https://www.dfir-iris.org/), [TheHive](https://docs.strangebee.com/thehive/), [CyberDefenders](https://cyberdefenders.org/)

## What & why
Incident response (IR) is the structured way an organisation handles a confirmed security incident —
from the moment triage escalates it to the write-up that makes the next one less likely. Without a
lifecycle, responders improvise under pressure, destroy evidence, tip off the attacker, or recover
onto a still-compromised system. The value is a shared, rehearsed sequence and a set of **playbooks**
(per-incident-type checklists) so that the decisions are made calmly in advance, not at 3 a.m. This
L2 note sits between [triage](soc-workflow-triage.md) (where incidents are declared) and the
forensics notes (where evidence is analysed); it uses the widely adopted
[NIST SP 800-61r2](https://csrc.nist.gov/pubs/sp/800/61/r2/final) lifecycle.

## How it works
NIST SP 800-61r2 defines four phases; the middle one is a loop you repeat until the incident is
contained and eradicated. (SANS teaches a very similar PICERL: Preparation, Identification,
Containment, Eradication, Recovery, Lessons learned.)

```mermaid
flowchart LR
  P[1. Preparation] --> DA[2. Detection & Analysis]
  DA --> CER[3. Containment, Eradication & Recovery]
  CER --> DA
  CER --> PI[4. Post-incident activity]
  PI --> P
```

| Phase | What happens | Common mistake |
|---|---|---|
| Preparation | Playbooks, contacts, tooling, backups, access, drills | Building it during the incident |
| Detection & analysis | Confirm, scope, determine entry and blast radius, set severity | Reacting before scoping |
| Containment | Stop the spread — short-term (isolate) then long-term | Containing before evidence is captured |
| Eradication | Remove persistence, close the entry vector, reset credentials | Missing one persistence foothold |
| Recovery | Restore from known-good, monitor closely, confirm clean | Restoring onto the same vulnerability |
| Post-incident | Timeline, root cause, lessons, new detections | Skipping it when "it's over" |

**Order of volatility and evidence first.** Before you pull a plug or reimage, capture what will
vanish: memory, network connections, running processes, then disk. Isolating a host (pull from the
network, *don't* power off) preserves memory and stops lateral movement at once. This is why the
[memory forensics](memory-forensics-volatility.md) and [disk forensics](disk-forensics-timelines.md)
notes matter to IR.

**Containment strategy** is a judgement call: isolate immediately (risk: tips off the attacker, who
may have a dead-man's switch) versus monitor to learn scope (risk: more damage). Decide per incident,
and record the decision and its owner.

**Scoping is the hard part.** "One infected laptop" is rarely the truth. Pivot from the first host
to every account it used, every host it talked to, and every persistence mechanism it left — then
contain *all* of them at once, or the attacker simply returns through the one you missed.

## Linux / Windows

=== "Linux"

    ```bash
    # Live triage & short-term containment (capture before you change state)
    ss -tnp; ps -ef --forest; w                    # connections, process tree, who's on
    # Capture volatile state to off-host storage BEFORE isolating
    sudo tar czf /mnt/evidence/host-$(date +%s).tgz /var/log /etc/{crontab,passwd,shadow} 2>/dev/null
    # Network isolation without losing RAM state (host stays up)
    sudo nft add rule inet filter output ip daddr != 10.0.0.9 drop   # allow only the evidence box
    # Hand off to acquisition: see forensics-live-response for memory + disk
    ```

    Full live-response collection is in [Linux forensics & live response](../10-linux/forensics-live-response.md);
    [UAC](https://github.com/tclahr/uac) automates artifact collection.

=== "Windows"

    ```powershell
    # Volatile capture first
    Get-NetTCPConnection -State Established | Select-Object LocalAddress,RemoteAddress,RemotePort,OwningProcess
    Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,CommandLine
    # Short-term containment: isolate from network, keep the box running for memory capture
    # (EDR 'isolate host' is cleaner; a firewall rule is the manual equivalent)
    New-NetFirewallRule -DisplayName "IR-isolate" -Direction Outbound -Action Block -RemoteAddress Any
    # Then acquire memory + triage collection (Velociraptor / KAPE-style) before reimaging
    ```

    Per-OS artifacts to collect and interpret are in
    [Windows forensics artifacts](../20-windows/forensics-artifacts.md); collection at scale is the
    [Velociraptor](endpoint-visibility-velociraptor.md) note.

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first.

Attackers plan for your response, so IR must assume an adversary who is watching:

- **Multiple, redundant persistence** means eradicating one foothold is not enough; this is why
  scoping before containment is non-negotiable. See [Linux persistence](../10-linux/persistence.md)
  and [Windows persistence](../20-windows/persistence.md).
- **Anti-forensics**: clearing logs ([T1070](https://attack.mitre.org/techniques/T1070/)),
  timestomping, and disabling tooling ([T1562.001 → T1685](https://attack.mitre.org/techniques/T1685/),
  formerly T1562.001). Off-host logs and memory capture beat local tampering.
- **Reaction to containment**: an attacker who notices isolation may detonate ransomware or burn
  access. This is the argument for capturing evidence and scoping *quietly* first when feasible.

## Blue view
- **Artifacts:** the case record (DFIR-IRIS / TheHive), the evidence collection with chain of
  custody (hashes, who/when), the timeline, and the final report.
- **Detection:** IR consumes detections but also produces them — every incident ends with new
  [Sigma rules](detection-engineering-sigma.md) and [hunting](threat-hunting.md) hypotheses for the
  TTPs observed.
- **Prevention / hardening:** the post-incident phase feeds back the root-cause fix (patch, config,
  segmentation, credential hygiene). An incident that doesn't change anything will recur.
- **D3FEND:** containment and recovery map to the D3FEND
  [Isolate](https://d3fend.mitre.org/tactic/d3f:Isolate/) and
  [Evict](https://d3fend.mitre.org/tactic/d3f:Evict/) tactics.

### Detection in practice
Scoping is where IR uses detections hardest. Once you have one confirmed indicator, run two
questions across the whole estate: **"who else ran this?"** and **"who else talked to that?"**
Only then contain.

=== "Elastic (ES|QL)"

    ```text
    FROM logs-*
    | WHERE process.hash.sha256 == "<sha256 from the first host>"
         OR destination.ip == TO_IP("203.0.113.50")
    | STATS first_seen = MIN(@timestamp), last_seen = MAX(@timestamp), events = COUNT(*)
          BY host.name
    | SORT first_seen
    ```

=== "Velociraptor (VQL)"

    ```sql
    -- Run as a hunt across all clients: anything currently connected to the C2 address?
    SELECT Pid, Name, Laddr.IP AS LocalIP, Raddr.IP AS RemoteIP, Raddr.Port AS RemotePort
    FROM netstat()
    WHERE Raddr.IP = "203.0.113.50"

    -- And the file, wherever it landed (scope the glob: hashing a whole disk is slow)
    SELECT OSPath, Size, hash(path=OSPath).SHA256 AS SHA256
    FROM glob(globs="C:/Users/*/AppData/**/*.exe")
    WHERE SHA256 = "<sha256 from the first host>"
    ```

The `first_seen` column of the first query gives your patient zero and the start of the timeline.
The host list is your containment set, and you isolate every host on it at the same time.
`203.0.113.50` is a documentation address (RFC 5737); swap in the real indicator.

## Lab it
1. **Lab:** stand up [DFIR-IRIS](https://www.dfir-iris.org/) or [TheHive](https://docs.strangebee.com/thehive/)
   as your case manager, or work a full incident on [CyberDefenders](https://cyberdefenders.org/).
2. **Incident:** take an incident you generated in your lab, for example the Metasploitable 3
   capstone, or drop a harmless renamed binary into two VMs' `AppData` and have it connect to a
   lab web server.
3. **Preserve, then scope:** capture volatile evidence on the first host
   ([memory](memory-forensics-volatility.md), `netstat`, process list). Then run both scoping
   queries above. Write the host list into the case *before* containing anything.
4. **Contain, eradicate, recover:** isolate the whole set at once (Velociraptor quarantine or a
   VLAN move), remove the persistence, and restore. Re-run the scoping queries to prove a clean
   state: zero hits.
5. **Close:** the case holds a timeline, the containment decision with its rationale, and at least
   one new detection. A timeline row looks like this (illustrative values):

    ```text
    2026-12-02 09:02Z  ws03  first_seen  updater.exe sha256=9f2c…  (patient zero, via phishing IR-18)
    2026-12-02 09:40Z  ws07  first_seen  same hash, lateral via SMB from ws03
    2026-12-02 11:15Z  ALL   contained   ws03+ws07 quarantined together (scope query = 2 hosts)
    ```

## Check yourself
1. Why capture memory and network state *before* isolating or powering off a host?
2. Why is "scope fully, then contain everything at once" better than containing the first host you find?
3. What belongs in the post-incident phase that, if skipped, guarantees a repeat?
4. Your scoping query returns three hosts but you only knew about one. What changes in your
   containment plan?
5. Why re-run the scoping queries after eradication, and what result do you need?

## Go deeper
- [NIST SP 800-61r2](https://csrc.nist.gov/pubs/sp/800/61/r2/final) — the incident-handling guide the
  lifecycle comes from; short and worth reading in full.
- [SANS posters & cheat sheets](https://www.sans.org/posters/) — IR and DFIR workflow references.
- [DFIR-IRIS](https://www.dfir-iris.org/) — a free platform to practise structured case handling.
- Case study: [FortiJump: FortiManager (CVE-2024-47575)](../90-case-studies/web-edge/fortijump-fortimanager.md) — why patching isn't recovery after every managed firewall's config was stolen
