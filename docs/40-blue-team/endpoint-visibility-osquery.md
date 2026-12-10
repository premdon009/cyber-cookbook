# Endpoint visibility with osquery

**Level:** L2 · **Platforms:** Linux / Windows / macOS · **ATT&CK:** [T1057](https://attack.mitre.org/techniques/T1057/), [T1049](https://attack.mitre.org/techniques/T1049/), [T1547.001](https://attack.mitre.org/techniques/T1547/001/) · **Lab:** [osquery](https://www.osquery.io/)

## What & why
[osquery](https://www.osquery.io/) exposes the operating system as a **SQL database**: processes,
listening sockets, logged-in users, autoruns, kernel modules and hundreds more become **tables** you
`SELECT` from. The same query runs unchanged on Linux, Windows and macOS, which makes it the cheapest
way to get consistent endpoint visibility across a mixed fleet. Run it interactively (`osqueryi`) to
answer a question now, or as a daemon (`osqueryd`) that runs **scheduled queries** and streams the
results to your [SIEM](siem-wazuh-elastic-splunk.md). It sits beside
[Velociraptor](endpoint-visibility-velociraptor.md) (osquery = lightweight SQL polling; Velociraptor =
richer DFIR artifacts and live response) and feeds [threat hunting](threat-hunting.md). L2.

## How it works
`osqueryi` gives a SQL shell over live OS state. `osqueryd` reads a **query pack** (a schedule of
queries) and, with **differential** logging, emits only what *changed* between runs — so a scheduled
"listening ports" query tells you when a *new* port opens, not the whole list every time.

```mermaid
flowchart LR
  OS[OS state: procs, sockets, files, registry] --> OSQ[osquery tables]
  OSQ --> I[osqueryi: ask now]
  OSQ --> D[osqueryd: scheduled pack]
  D -->|differential results| LOG[(Logger: file / SIEM)]
```

A query is ordinary SQL; the power is in the tables:

```sql
SELECT p.pid, p.name, p.path, p.cmdline
FROM processes p
WHERE p.on_disk = 0;   -- the executable is gone from disk: deleted or memory-only
```

| Table | Tells you |
|---|---|
| `processes` | running procs, `path`, `cmdline`, `on_disk` (0 = backing file missing) |
| `listening_ports` / `process_open_sockets` | who is listening / connected, joined to the process |
| `crontab`, `systemd_units`, `startup_items` | persistence (Linux + macOS + Windows) |
| `registry` (Windows) | Run keys, services, autoruns |
| `file` / `hash` | integrity-check a path and hash it |

## Linux / Windows

=== "Linux"

    ```bash
    osqueryi                      # interactive SQL shell
    # listening services joined to the owning process
    osqueryi "SELECT lp.port, lp.protocol, p.name, p.path, p.cmdline
              FROM listening_ports lp JOIN processes p USING (pid)
              WHERE lp.address NOT IN ('127.0.0.1','::1');"
    # user crontabs (persistence)
    osqueryi "SELECT * FROM crontab;"
    ```

=== "Windows"

    ```powershell
    # Same SQL, Windows tables. Run via osqueryi.exe
    osqueryi.exe "SELECT name, path, source FROM autoexec;"   # merged autoruns view
    # Run keys straight from the registry table
    osqueryi.exe "SELECT key, name, data FROM registry
                  WHERE key LIKE 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run%';"
    # Services whose binary is unsigned / in a user-writable path is a good follow-up query
    ```

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first.

- **Unbacked / fileless processes** (`on_disk = 0`) are how injected or in-memory payloads show up —
  the backing executable was deleted or never written ([T1055](https://attack.mitre.org/techniques/T1055/)).
  osquery makes "which host has a process with no file on disk?" a one-line fleet query.
- Attackers enumerate the same things osquery surfaces — processes
  ([T1057](https://attack.mitre.org/techniques/T1057/)), network connections
  ([T1049](https://attack.mitre.org/techniques/T1049/)), autoruns — so defenders who query first win.
- Like any agent, `osqueryd` can be stopped or its config tampered with
  ([T1562.001 → T1685](https://attack.mitre.org/techniques/T1685/), formerly T1562.001); monitor the
  service and treat silence as a signal.

## Blue view
- **Artifacts:** scheduled-query results in the osquery log (JSON), with `added`/`removed` rows when
  differential logging is on; forward these to your SIEM for retention and alerting.
- **Detection:** ship query packs for persistence, new listeners and unbacked processes; alert on the
  `added` rows. Pair with [Sigma](detection-engineering-sigma.md) on the forwarded logs.
- **Prevention / hardening:** sign and lock the osquery config/flags (so an attacker can't quietly
  rewrite the schedule), run the daemon as a protected service, and keep packs in version control like
  any [detection-as-code](../50-purple-team/detection-as-code.md).
- **D3FEND:** [Process Analysis](https://d3fend.mitre.org/technique/d3f:ProcessAnalysis/) and
  [Operating System Monitoring](https://d3fend.mitre.org/technique/d3f:OperatingSystemMonitoring/).

### Detection in practice
A scheduled query that returns, each interval, any process whose backing file is missing — the classic
"deleted-binary / fileless" lead — scoped to exclude the noisy kernel pseudo-processes:

```json
{
  "schedule": {
    "unbacked_processes": {
      "query": "SELECT pid, name, path, cmdline, uid FROM processes WHERE on_disk = 0 AND path != '';",
      "interval": 300,
      "description": "Processes whose executable is no longer on disk (T1055 / fileless).",
      "snapshot": false
    }
  }
}
```

With `snapshot: false`, osqueryd logs only *new* `added` rows between runs, so each alert is a process
that just appeared in this state. Forward the log to the SIEM and alert on any `"action":"added"`.

## Lab it
1. **Lab:** install osquery on your lab
   [Linux](https://osquery.readthedocs.io/en/stable/installation/install-linux/) and
   [Windows](https://osquery.readthedocs.io/en/stable/installation/install-windows/) VMs.
2. **Baseline:** run `SELECT pid, name, path FROM processes;` and
   `SELECT port, address FROM listening_ports;` to see normal state.
3. **Simulate:** start a listener (`nc -lvnp 4444` on Linux) and, separately, copy a binary, run it, then
   delete the binary while the process stays running (so `on_disk` becomes 0).
4. **Detect:** run the listening-ports join and the `on_disk = 0` query; confirm both the new listener
   and the unbacked process appear.
5. **Expected result** (illustrative), then stop the process and re-query to confirm it clears:

    ```text
    pid    name       path                 cmdline               on_disk
    48213  tmp_payload /tmp/tmp_payload     ./tmp_payload         0
    ```

## Check yourself
1. What does `on_disk = 0` in the `processes` table indicate, and why is it interesting?
2. How does `osqueryi` differ from `osqueryd`, and when would you use each?
3. What does differential (non-snapshot) logging give you over logging the full result set each time?
4. How would you tie a listening port back to the exact process and command line that opened it?
5. Why should the osquery config and flags be signed/locked down on an endpoint?

## Go deeper
- [osquery SQL & schema introduction](https://osquery.readthedocs.io/en/stable/introduction/sql/) — the query language and how tables map to OS state.
- [osquery documentation](https://osquery.readthedocs.io/) — packs, TLS remote, logging, deployment.
- [palantir/osquery-configuration](https://github.com/palantir/osquery-configuration) — a real-world, battle-tested pack set to learn from.
