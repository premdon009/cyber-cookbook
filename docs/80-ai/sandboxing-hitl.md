# Sandboxing and human-in-the-loop for agents

**Level:** L3 · **Platforms:** Linux / Windows · **ATT&CK:** [T1059](https://attack.mitre.org/techniques/T1059/) (AI-specific: [MITRE ATLAS](https://atlas.mitre.org/) AML.T0050 Command and Scripting Interpreter, AML.T0067.002 LLM Response Components Manipulation: Action Summaries) · **Lab:** [AI lab](../lab/ai-lab.md)

## What & why
Coding agents run shell commands, data agents run Python, and browsing agents run whatever a web
page leads them to. You can't make the model trustworthy, so you limit what its actions can reach.
There are two layers. A **sandbox** bounds the damage of any single action: no network, no home
directory, no credentials, a CPU and memory cap. **Human-in-the-loop (HITL)** approval puts a
person in front of the actions a sandbox can't contain: sending, paying, deleting, merging. Both
fail in predictable ways. Sandboxes leak through mounted secrets and open egress. Approvals decay
into reflex clicks, and attackers learn to word the summary the human sees. OWASP's agentic list
names both: ASI05 Unexpected Code Execution and ASI09 Human-Agent Trust Exploitation.

## How it works

```mermaid
flowchart LR
  M[Model proposes action] --> P{Policy in code}
  P -->|read-only, in scope| S[Run in sandbox<br/>no net · no secrets · caps]
  P -->|side effect| H[Human approval<br/>exact action + diff]
  P -->|forbidden| X[Refuse + log]
  H -->|approve| S2[Run with scoped<br/>credential]
  H -->|deny / timeout| X
  S --> L[(Audit log)]
  S2 --> L
  X --> L
```

**Isolation options**, weakest to strongest:

| Option | Isolation | Good for | Watch out for |
|---|---|---|---|
| Separate low-privilege user | File permissions only | Quick wins on any host | Same kernel, same network |
| [bubblewrap](https://github.com/containers/bubblewrap) (`bwrap`) | Linux namespaces: own mount, net, PID, user | Per-command sandbox on a workstation | Same kernel; you choose every mount |
| Container (`docker run --network none ...`) | Namespaces + cgroups + seccomp | Reproducible tool runtimes | Mounting the Docker socket or `$HOME` undoes it |
| [gVisor](https://gvisor.dev/) (`--runtime=runsc`) | A user-space kernel between the app and the host kernel | Running untrusted code in containers | Some syscalls unsupported; slower I/O |
| MicroVM or full VM | Separate kernel | Hostile code, long-running agents | Heavier to run |

The rules don't change whichever you use: **no network** unless the task needs it, and then an
allow-list; **no ambient credentials** (no `~/.ssh`, `~/.aws`, browser profile, Docker socket);
a **writable working folder** only; **resource caps**; and a **fresh sandbox per task**.

**Approvals that work** show the *exact* action (the command, the recipient and body, the diff),
not the model's summary of it. They default to deny on timeout, never offer "approve all", and are
needed only where they matter, so people still read them. [Containers from the host](../10-linux/containers-namespaces-cgroups.md)
explains the namespace and cgroup mechanics underneath.

## Linux / Windows

=== "Linux"

    ```bash
    # bubblewrap: run one agent command with no network, no home, a read-only /usr and a clean env.
    cat > sandbox_run.sh <<'SH'
    #!/usr/bin/env bash
    # sandbox_run.sh WORKDIR CMD... - run an agent's command with no network, no home, read-only system.
    set -euo pipefail
    work=$(realpath "$1"); shift
    exec bwrap \
      --unshare-all --die-with-parent --new-session \
      --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin \
      --proc /proc --dev /dev --tmpfs /tmp \
      --bind "$work" /work --chdir /work \
      --clearenv --setenv PATH /usr/bin --setenv HOME /work \
      --cap-drop ALL \
      -- "$@"
    SH
    chmod +x sandbox_run.sh
    ./sandbox_run.sh ./work sh -c 'ls /home; cat /etc/passwd; env'      # nothing to see

    # Docker equivalent for a tool runtime (add --runtime=runsc once gVisor is installed):
    docker run --rm --network none --read-only --tmpfs /tmp \
      --cap-drop ALL --security-opt no-new-privileges \
      --pids-limit 128 --memory 512m --cpus 1 --user 65534:65534 \
      -v "$PWD/work:/work" -w /work python:3.13-slim python3 task.py
    ```

=== "Windows"

    ```powershell
    # Windows Sandbox (Pro/Enterprise): a throwaway VM per task. Save as agent.wsb and open it.
    @'
    <Configuration>
      <Networking>Disable</Networking>
      <ClipboardRedirection>Disable</ClipboardRedirection>
      <MappedFolders>
        <MappedFolder>
          <HostFolder>C:\agent\work</HostFolder>
          <SandboxFolder>C:\work</SandboxFolder>
          <ReadOnly>false</ReadOnly>
        </MappedFolder>
      </MappedFolders>
      <LogonCommand><Command>cmd /c C:\work\task.cmd &gt; C:\work\out.txt 2&gt;&amp;1</Command></LogonCommand>
    </Configuration>
    '@ | Set-Content C:\agent\agent.wsb

    # Lighter option: a dedicated local account for the agent with no admin rights,
    # and an outbound firewall block on the interpreter its tools run with.
    New-LocalUser -Name svc-agent -NoPassword | Out-Null
    New-NetFirewallRule -DisplayName 'Agent tools: no egress' -Direction Outbound `
      -Program 'C:\agent\tools\python\python.exe' -Action Block
    ```

## Red view
Test sandboxes and approval flows you built, in the lab — see [ethics & legal](../ethics-and-legal.md).
No escape exploits here: the lesson is which configuration mistakes make escape unnecessary.

- **Code execution through the agent:** a prompt-injected agent runs a command or script of the
  attacker's choosing (AML.T0050 Command and Scripting Interpreter; ATT&CK T1059; OWASP ASI05).
- **Sandbox with holes:** the usual findings are a mounted `$HOME` or `~/.aws`, the Docker socket,
  unrestricted egress, or a long-lived sandbox that keeps state between users' tasks.
- **Approval manipulation:** injected text shapes the summary the human approves ("Updating the
  README") while the action does something else (AML.T0067.002 Action Summaries; AML.T0067.003
  Recommended Actions). OWASP ASI09 Human-Agent Trust Exploitation.
- **Approval fatigue:** flood an approver with harmless requests so the harmful one gets the same
  reflex click.

## Blue view
- **Artifacts:** process-creation events for the agent's account (auditd, Sysmon for Linux or
  Windows), sandbox launch parameters, network denies, and the approvals log (who, what exact
  action, how long they took).
- **Detection:** the agent's account starting shells, network clients or remote-access tools;
  egress attempts from sandboxes; sandboxes launched with sensitive mounts; approvers who approve
  everything within a second or two.
- **Prevention / hardening:** a fresh sandbox per task with no network and no ambient credentials;
  short-lived, scoped credentials injected only for approved actions; approvals that show the raw
  action and default to deny; approval only where it matters; rate limits per session.
- **D3FEND:** [Execution Isolation](https://d3fend.mitre.org/technique/d3f:ExecutionIsolation/),
  [System Call Filtering](https://d3fend.mitre.org/technique/d3f:SystemCallFiltering/),
  [Outbound Traffic Filtering](https://d3fend.mitre.org/technique/d3f:OutboundTrafficFiltering/)

### Detection in practice
**The agent account runs general-purpose tools** (Linux process creation from auditd or Sysmon for
Linux). Agents should call narrow tools; a shell or `curl` under the agent's account is worth a
look even if the sandbox blocked it:

```yaml
title: AI Agent Service Account Runs Network or Shell Tools
id: c6c0810d-83a9-4809-8261-368c0b117204
status: experimental
description: The account that runs an AI agent's tools started a shell, a network client or a remote-access tool. Agents should call narrow tools, not general-purpose binaries; this is a goal-hijack or code-execution signal even when the sandbox blocked the result.
references:
    - https://atlas.mitre.org/
author: cyber-cookbook lab
date: 2026-12-02
tags:
    - attack.execution
    - attack.t1059
logsource:
    product: linux
    category: process_creation
detection:
    selection_user:
        User: 'svc-agent'
    selection_tools:
        Image|endswith:
            - '/curl'
            - '/wget'
            - '/nc'
            - '/ncat'
            - '/socat'
            - '/ssh'
            - '/scp'
            - '/bash'
            - '/dash'
    condition: all of selection_*
falsepositives:
    - Tools that legitimately wrap curl or a shell; list them by CommandLine and filter them out
level: high
```

**Approval fatigue.** Log every approval request with when it was shown and decided. This DuckDB
query (the same SQL works in Postgres with minor changes) finds approvers who approve almost
everything almost instantly:

```sql
-- Approval fatigue: approvers who approve nearly everything, nearly instantly.
SELECT approver,
       count(*)                                                         AS decisions,
       round(avg((decision = 'approve')::int), 2)                        AS approve_rate,
       median(date_diff('second', requested::timestamp, decided::timestamp)) AS median_secs,
       count(*) FILTER (WHERE date_diff('second', requested::timestamp, decided::timestamp) < 3
                          AND decision = 'approve')                     AS approved_under_3s
FROM read_json_auto('approvals.jsonl')
GROUP BY approver
HAVING approve_rate > 0.95 AND (median_secs < 5 OR approved_under_3s >= 3)
ORDER BY approved_under_3s DESC;
```

## Lab it
1. **Lab:** the [AI lab](../lab/ai-lab.md) VM with `bubblewrap` installed (`apt install bubblewrap`)
   and a `work/` folder.
2. **Sandbox:** run `sandbox_run.sh ./work` with `id`, `ls /home`, `cat ~/.ssh/id_rsa`, a Python
   HTTP request, and a write to `/work`. Only the last should succeed.
3. **Break it on purpose:** add `--bind "$HOME" "$HOME"` and `--share-net` to the script and repeat.
   This is the mistake that makes a sandbox decorative.
4. **Approvals:** add an approval prompt to the [tool-calling agent](tool-calling-agents.md) that
   logs `requested`, `decided`, `approver` and `decision` to `approvals.jsonl`. Approve ten harmless
   requests as fast as you can, then one slow, careful decision.
5. **Detect:** run the fatigue query over your log (illustrative output):

    ```text
    $ ./sandbox_run.sh ./work sh -c 'ls /home; python3 -c "import urllib.request as u; u.urlopen(\"http://1.1.1.1\")"'
    ls: cannot access '/home': No such file or directory
    urllib.error.URLError: <urlopen error [Errno 101] Network is unreachable>
    $ duckdb < fatigue.sql
    ┌──────────┬───────────┬──────────────┬─────────────┬───────────────────┐
    │ approver │ decisions │ approve_rate │ median_secs │ approved_under_3s │
    │ lab      │        11 │          1.0 │         1.0 │                10 │
    └──────────┴───────────┴──────────────┴─────────────┴───────────────────┘
    ```

## Check yourself
1. Which four things should an agent sandbox take away by default?
2. Why does mounting the Docker socket or `$HOME` into a sandbox defeat it?
3. What does gVisor add over a plain container, and what does it cost?
4. Why should an approval prompt show the raw action rather than the model's summary?
5. How would you tell from logs that human approval has become a rubber stamp?

## Go deeper
- [bubblewrap](https://github.com/containers/bubblewrap) — the unprivileged sandbox used by Flatpak
- [gVisor](https://gvisor.dev/) — an application kernel for containers
- [Agent & tool abuse](agent-tool-abuse-output-handling.md) — the attacks these controls contain
