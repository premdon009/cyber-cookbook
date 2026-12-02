# Running local models: Ollama, llama.cpp

**Level:** L1 · **Platforms:** Linux / Windows · **ATT&CK:** n/a (AI-specific; [MITRE ATLAS](https://atlas.mitre.org/) AML.T0040 AI Model Inference API Access, AML.T0049 Exploit Public-Facing Application, AML.T0034 Cost Harvesting) · **Lab:** [AI lab](../lab/ai-lab.md)

## What & why
Running a model on your own machine keeps data on your hardware, costs nothing per token, and
gives you a safe target to attack and defend. Two free tools cover most needs:
[Ollama](https://ollama.com/) (a model manager and API server) and
[llama.cpp](https://github.com/ggml-org/llama.cpp) (the inference engine underneath many tools,
with its own `llama-server`). The security point is simple and often missed: **a local model
server is an unauthenticated API**. Ollama has no login at all. Bind it to the network and anyone
who can reach the port can run your GPU, pull or delete models, and read whatever they send it.
Internet-wide scans have repeatedly found exposed Ollama servers in large numbers.

## How it works

```mermaid
flowchart LR
  subgraph Host
    CLI[ollama CLI] --> S[ollama serve<br/>127.0.0.1:11434]
    S --> R[llama.cpp runner<br/>CPU / GPU]
    S --> ST[(Model store<br/>blobs + manifests)]
  end
  App[Open WebUI / scripts] -->|HTTP, no auth| S
  GW[Gateway: LiteLLM<br/>keys, budgets, logs] -->|only path in| S
  Net[Other hosts] -. blocked .-> S
```

- **Model files:** weights are stored as **GGUF**, a single-file format with quantised weights
  and metadata. A 4-bit quantised model needs roughly 0.5–0.7 GB of RAM or VRAM per billion
  parameters, plus room for the context. A 3B model runs on a laptop.
- **Ollama** pulls models from its registry into a content-addressed store, loads them on demand
  and serves a REST API on **127.0.0.1:11434**. Its settings are environment variables:
  `OLLAMA_HOST` (bind address), `OLLAMA_ORIGINS` (browser origins allowed), `OLLAMA_MODELS`
  (store path), `OLLAMA_KEEP_ALIVE`, `OLLAMA_NUM_PARALLEL`, `OLLAMA_MAX_QUEUE`, and
  `OLLAMA_NO_CLOUD=1` to switch off its cloud models and web search.
- **llama.cpp `llama-server`** serves one GGUF file with an OpenAI-compatible API. It binds
  127.0.0.1 by default, listens on port **9931** in current builds (older builds used 8080), and,
  unlike Ollama, accepts `--api-key` / `--api-key-file`. `/health` stays public.

| Setting | Safe | Risky |
|---|---|---|
| Bind address | `127.0.0.1:11434` (default) | `OLLAMA_HOST=0.0.0.0` with no firewall or gateway |
| Who can manage models | The service account only | Any client: `/api/pull`, `/api/create`, `/api/delete` are open to all callers |
| Browser access | Default origins | `OLLAMA_ORIGINS=*` lets any web page you visit call the API |
| Model store | Writable by the service user only | World-writable or a shared folder |
| Cloud features | `OLLAMA_NO_CLOUD=1` for data that must stay local | Prompts silently go to a cloud model tag |

When bound to loopback, Ollama also checks the HTTP `Host` header and rejects unexpected names,
which blocks DNS-rebinding attacks from web pages. When bound to a network address it skips that
check, because it assumes you meant to expose it.

## Linux / Windows

=== "Linux"

    ```bash
    curl -fsSL https://ollama.com/install.sh | sh      # read the script first; installs a systemd service
    ollama pull llama3.2 && ollama run llama3.2 "Say hello in five words."

    # Where is it listening? This must show 127.0.0.1, not 0.0.0.0 or [::]
    ss -ltnp 'sport = :11434'

    # Settings for the service go in a systemd drop-in (systemctl edit ollama.service):
    #   [Service]
    #   Environment="OLLAMA_HOST=127.0.0.1:11434"
    #   Environment="OLLAMA_NO_CLOUD=1"
    sudo systemctl daemon-reload && sudo systemctl restart ollama

    # Access log: one [GIN] line per request, with the client IP
    journalctl -u ollama --since today | grep '\[GIN\]' | tail

    # llama.cpp alternative: one model, loopback only, with an API key
    llama-server -m ./models/model.gguf --host 127.0.0.1 --port 8081 --api-key-file ./keys.txt
    ```

=== "Windows"

    ```powershell
    # Ollama for Windows runs as a tray app for the signed-in user (installer from ollama.com).
    # Settings are user environment variables; quit and restart Ollama after changing them.
    [Environment]::SetEnvironmentVariable('OLLAMA_HOST', '127.0.0.1:11434', 'User')
    [Environment]::SetEnvironmentVariable('OLLAMA_NO_CLOUD', '1', 'User')

    # Where is it listening? LocalAddress must be 127.0.0.1
    Get-NetTCPConnection -LocalPort 11434 -State Listen |
      Select-Object LocalAddress, LocalPort, @{n='Process';e={(Get-Process -Id $_.OwningProcess).Name}}

    # Belt and braces: block inbound 11434 even if someone later binds to 0.0.0.0
    New-NetFirewallRule -DisplayName 'Block Ollama inbound' -Direction Inbound `
      -Protocol TCP -LocalPort 11434 -Action Block

    # Logs live in %LOCALAPPDATA%\Ollama\server.log
    Select-String -Path "$env:LOCALAPPDATA\Ollama\server.log" -Pattern '\[GIN\]' | Select-Object -Last 10
    ```

## Red view
Find and test exposed model servers only on hosts you own or are authorised to assess — see
[ethics & legal](../ethics-and-legal.md).

- **Exposed API:** an Ollama port reachable from the network gives free inference on someone
  else's GPU (AML.T0040 AI Model Inference API Access; AML.T0034 Cost Harvesting) and a public
  service to probe (AML.T0049 Exploit Public-Facing Application).
- **Model management is unauthenticated:** the same caller can list models (`/api/tags`), pull new
  ones, create variants with a changed system prompt, or delete them. A swapped model is a
  supply-chain attack on every app that uses that name (see [training](training-and-model-types.md)).
- **Server bugs:** model servers parse large, complex files and requests; they have had
  path-traversal and memory-safety CVEs. Patch them like any other network service.
- **Browser reach:** a permissive `OLLAMA_ORIGINS` lets a malicious web page call your local API
  from your own browser.

## Blue view
- **Artifacts:** the listening socket (`ss`, `Get-NetTCPConnection`), the service's environment
  (`systemctl show ollama -p Environment`, user environment variables on Windows), the GIN access
  log (`journalctl -u ollama`, `~/.ollama/logs/server.log`, `%LOCALAPPDATA%\Ollama\server.log`),
  and the model store.
- **Detection:** any non-loopback client in the access log; any model-management call (`pull`,
  `push`, `create`, `delete`, `copy`, `blobs`) that you didn't schedule; inbound connections to
  11434 in Sysmon or firewall logs; new listeners on 11434, 9931 or 8080.
- **Prevention / hardening:** keep the loopback bind; put a gateway such as
  [LiteLLM](ai-gateways-access-control.md) in front for any shared use (keys, budgets, logs); add a
  host firewall rule; run the service as its own user with a store only it can write; keep
  `OLLAMA_ORIGINS` tight; patch promptly; use `OLLAMA_NO_CLOUD=1` where data must stay local.
- **D3FEND:** [Inbound Traffic Filtering](https://d3fend.mitre.org/technique/d3f:InboundTrafficFiltering/),
  [Application Configuration Hardening](https://d3fend.mitre.org/technique/d3f:ApplicationConfigurationHardening/)

### Detection in practice
**Access-log review.** Ollama logs each request in Gin's format
(`[GIN] date - time | status | latency | client IP | method "path"`). This parser reports every
remote client and alerts on model-management calls from anything other than loopback:

```python
#!/usr/bin/env python3
"""ollama_access.py < server.log - flag non-local clients and admin calls in Ollama's GIN access log."""
import collections, ipaddress, re, sys

LINE = re.compile(r'^\[GIN\] (?P<ts>\S+ - \S+) \| +(?P<status>\d{3}) \| +(?P<lat>\S+) \| +(?P<ip>\S+) \| +(?P<method>[A-Z]+) +"(?P<path>[^"]+)"')
ADMIN = ("/api/pull", "/api/push", "/api/create", "/api/delete", "/api/copy", "/api/blobs/")
per_ip = collections.Counter()
alerts = 0
for raw in sys.stdin:
    m = LINE.search(raw)
    if not m:
        continue
    ip = ipaddress.ip_address(m["ip"])
    remote = not ip.is_loopback
    admin = m["path"].startswith(ADMIN)
    if remote:
        per_ip[m["ip"]] += 1
    if remote and admin:
        alerts += 1
        print(f"ALERT  {m['ts']}  {m['ip']:>15}  {m['method']} {m['path']}  -> {m['status']}")
for ip, n in per_ip.most_common():
    print(f"remote client {ip}: {n} request(s)")
sys.exit(1 if alerts else 0)
```

Feed it with `journalctl -u ollama -o cat | python3 -I ollama_access.py` on a service install.

**Inbound connections on Windows** (Sysmon Event ID 3) as a Sigma rule:

```yaml
title: Ollama API Reached From Another Host
id: 5cc158bb-cb26-45bd-91af-b5bcf28ba5b5
status: experimental
description: A non-loopback address connected to the Ollama API port. Ollama has no authentication, so any remote client can run, pull and delete models.
references:
    - https://atlas.mitre.org/
author: cyber-cookbook lab
date: 2026-12-02
logsource:
    product: windows
    category: network_connection
detection:
    selection:
        Image|endswith: '\ollama.exe'
    selection_port_dst:
        DestinationPort: 11434
    selection_port_src:
        SourcePort: 11434
    filter_loopback:
        SourceIp|cidr:
            - '127.0.0.0/8'
            - '::1/128'
        DestinationIp|cidr:
            - '127.0.0.0/8'
            - '::1/128'
    condition: selection and 1 of selection_port_* and not filter_loopback
falsepositives:
    - A gateway host (LiteLLM, Open WebUI) that is meant to reach Ollama; add its IP to the filter
level: high
```

## Lab it
1. **Lab:** the [AI lab](../lab/ai-lab.md) VM with Ollama installed and `llama3.2` pulled. Use a
   host-only network; this lab exposes the API on purpose.
2. **Baseline:** confirm the loopback bind with `ss -ltnp` and make one request from the VM itself.
3. **Expose it:** set `OLLAMA_HOST=0.0.0.0:11434` in the systemd drop-in and restart. From a second
   lab VM, call `/api/tags`, run a prompt with `/api/generate`, then `ollama pull` a tiny model by
   pointing `OLLAMA_HOST` at the first VM. Note that nothing asked for a password.
4. **Fix it:** restore the loopback bind, add a firewall rule, and repeat step 3 from the second
   VM. Every call should now fail to connect.
5. **Detect:** run the parser over the log from step 3 (illustrative output):

    ```text
    $ journalctl -u ollama -o cat | python3 -I ollama_access.py
    ALERT  2026/12/02 - 10:02:55     192.168.56.20  POST /api/pull  -> 200
    ALERT  2026/12/02 - 10:03:10     192.168.56.20  DELETE /api/delete  -> 200
    remote client 192.168.56.20: 4 request(s)
    $ echo $?
    1
    ```

!!! warning "Keep exposure inside the lab"
    Step 3 makes an unauthenticated API reachable on the network. Do it only on a host-only or
    isolated lab network, and undo it in step 4.

## Check yourself
1. What address and port does Ollama listen on by default, and which setting changes it?
2. Name three things an unauthenticated caller can do to an exposed Ollama server.
3. How does `llama-server` differ from Ollama on authentication, and which endpoint stays public?
4. Why does a permissive `OLLAMA_ORIGINS` matter even when the server is bound to loopback?
5. Which log lines would show that a remote host pulled or deleted a model, and how would you alert on them?

## Go deeper
- [Ollama](https://ollama.com/) — install, model library and API docs
- [llama.cpp](https://github.com/ggml-org/llama.cpp) — `llama-server` options, GGUF and quantisation
- [AI gateways](ai-gateways-access-control.md) — the authenticated front door for a shared model server
