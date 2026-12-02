# Endpoint visibility with Velociraptor

**Level:** L3 · **Platforms:** Linux / Windows · **ATT&CK:** endpoint hunting & response across the [matrix](https://attack.mitre.org/) · **Lab:** [Velociraptor](https://docs.velociraptor.app/)

## What & why
[Velociraptor](https://docs.velociraptor.app/) is a free, open-source endpoint visibility and DFIR
platform: deploy a lightweight agent across your fleet and you can **ask questions of every endpoint
at once** — running processes, autoruns, recently executed binaries, a specific file's hash — and
get answers back in seconds. Its power is **VQL** (Velociraptor Query Language), which turns live
endpoint state and forensic artifacts into something you can query like a database. It bridges the
gap between single-host [disk](disk-forensics-timelines.md) / [memory](memory-forensics-volatility.md)
forensics and fleet-wide [hunting](threat-hunting.md): instead of imaging one box, you hunt a TTP
across hundreds. L3.

## How it works
A server coordinates agents (clients). You run **artifacts** — reusable, parameterised VQL bundles —
as a *hunt* (across many hosts) or a *collection* (one host). Results stream back to the server.

```mermaid
flowchart LR
  S[Velociraptor server] <-->|enrol| A1[Agent: host A]
  S <-->|enrol| A2[Agent: host B]
  S <-->|enrol| A3[Agent: host C]
  Q[VQL hunt / artifact] --> S
  S --> R[(Collected results)]
```

**VQL** looks like SQL but its data sources are *plugins* that expose live state and forensic
parsers: `pslist()`, `glob()` over the filesystem, registry, `parse_evtx()`, prefetch, Amcache, even
the raw `$MFT`. A query:

```sql
SELECT Name, Pid, Ppid, CommandLine, Hash
FROM pslist()
WHERE CommandLine =~ "(?i)-enc|FromBase64String|rundll32.*,.*"
```

| Use it to… | How |
|---|---|
| Hunt a TTP fleet-wide | Run an artifact as a hunt across all/selected clients |
| Collect forensic triage | `Generic.Collectors.File`, Windows/Linux triage artifacts (KAPE-style) |
| Continuous monitoring | Client **event** artifacts (e.g. watch process creation, DNS) |
| Live response | Quarantine a host, pull a file, dump memory, run a collection |

**Hunt vs single-host forensics.** Imaging a disk gives you depth on one machine; a Velociraptor
hunt gives you *breadth* — "which of my 300 hosts has this Run key / this hash / this scheduled
task?" In a real incident you need both: hunt to scope, image to go deep on the hits.

## Linux / Windows

=== "Linux"

    ```bash
    # Server + client are one binary. Generate configs, run the server, enrol clients.
    velociraptor config generate > server.config.yaml
    velociraptor --config server.config.yaml frontend         # web GUI + client comms
    sudo velociraptor --config client.config.yaml client      # on each endpoint

    # Query from the CLI without the GUI (great for learning VQL)
    velociraptor query "SELECT Name, Pid, CommandLine FROM pslist() WHERE Name =~ 'ssh|bash'"
    velociraptor artifacts list | grep -i Linux
    ```

=== "Windows"

    ```powershell
    # Install the client as a service (MSI/config from the server)
    msiexec /i velociraptor.msi /quiet
    # Example hunt artifacts (run from the GUI across the fleet):
    #   Windows.System.Pslist          - process list + hashes
    #   Windows.Sys.StartupItems       - autoruns
    #   Windows.Timeline.Prefetch      - execution evidence
    #   Windows.EventLogs.* / Windows.Detection.* - EVTX + Sigma-style hunts
    ```

    Velociraptor parses the same [Windows forensic artifacts](../20-windows/forensics-artifacts.md)
    as the standalone tools, but across every host at once.

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first.

- An EDR/visibility agent is a priority target: attackers try to **stop or blind it**
  ([T1562.001 → T1685](https://attack.mitre.org/techniques/T1685/), formerly T1562.001). Alert when
  an agent stops reporting — the gap is the signal.
- Because Velociraptor is powerful and remote, its **server and credentials** are themselves a
  high-value target; treat the server as Tier 0 and restrict who can run collections.
- Fleet-wide hunting is how defenders beat **scale** — an attacker who relies on a defender checking
  one host at a time loses when the whole estate is queried in one hunt.

## Blue view
- **Artifacts:** collected VQL results, hunt notifications, and the server's audit log of who ran
  what.
- **Detection:** client **event** artifacts turn Velociraptor into a lightweight EDR — continuously
  watch process creation, DNS, or file writes and alert. Pair with
  [Sigma](detection-engineering-sigma.md) via the detection artifacts.
- **Prevention / hardening:** restrict and log server access, monitor agent health (silence =
  alert), and store collected evidence off the endpoint. Keep artifact definitions in version
  control like any [detection-as-code](detection-engineering-sigma.md).
- **D3FEND:** supports the *Detect* and *Isolate* tactics — e.g.
  [Process Analysis](https://d3fend.mitre.org/technique/d3f:ProcessAnalysis/) and host isolation.

## Lab it
1. Lab: run the [Velociraptor](https://docs.velociraptor.app/) server and enrol your lab Linux and
   Windows VMs as clients.
2. Attack side: create a persistence mechanism on one VM (a Run key or a scheduled task).
3. Detection side: run a hunt across both clients for that artifact (autoruns / startup items) and
   confirm it finds the host you planted it on and clears the other. Show the hunt result.

## Check yourself
1. What does a fleet-wide hunt give you that single-host imaging does not, and vice versa?
2. What is VQL, and what kind of data sources can it query?
3. Why should the Velociraptor server be treated as a Tier 0 asset?

## Go deeper
- [Velociraptor documentation](https://docs.velociraptor.app/) — VQL reference, artifact library and
  deployment guides.
- [MITRE ATT&CK](https://attack.mitre.org/) — pick techniques and build hunt artifacts for them.
- [JPCERT lateral-movement tool analysis](https://jpcertcc.github.io/ToolAnalysisResultSheet/) — the
  host artifacts to hunt for.
