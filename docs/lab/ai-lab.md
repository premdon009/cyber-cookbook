# AI lab: Ollama, LiteLLM, Open WebUI and a toy MCP server

**Level:** AI track · **Goal:** a self-hosted LLM stack you can attack, defend and log, with no
paid API keys and no data leaving the lab.

```mermaid
flowchart LR
  subgraph vm[AI lab VM - every service on 127.0.0.1]
    O[Ollama :11434<br/>llama3.2, llama-guard3:1b,<br/>nomic-embed-text]
    G[LiteLLM gateway :4000<br/>keys, budgets, logs]
    P[(Postgres :5432)]
    W[Open WebUI :8080<br/>users, roles, audit log]
    M[Toy MCP server :8000]
    T[Tools: garak venv, promptfoo,<br/>bubblewrap, uv, scripts]
    W --> G --> O
    G --- P
    T --> O
    T --> G
  end
  you[You: browser / PowerShell<br/>via SSH tunnel] --> W
  you -.-> G
```

## What each note needs

| Component | Used by |
|---|---|
| Ollama + `llama3.2` | Almost every note: [prompting](../80-ai/using-models-prompting.md), [prompt injection](../80-ai/prompt-injection.md), [tool-calling agents](../80-ai/tool-calling-agents.md), [guardrails](../80-ai/ai-defences-guardrails.md), [AI for security work](../80-ai/ai-for-security-work.md) |
| `nomic-embed-text` | [How models work](../80-ai/how-models-work.md), [RAG](../80-ai/rag-retrieval.md), [gateways](../80-ai/ai-gateways-access-control.md) |
| `llama-guard3:1b` | [Guardrails](../80-ai/ai-defences-guardrails.md) |
| LiteLLM + Postgres | [AI gateways](../80-ai/ai-gateways-access-control.md), [RBAC, secrets & audit](../80-ai/rbac-secrets-audit.md), [governance](../80-ai/ai-governance.md) |
| Open WebUI | [RBAC, secrets & audit](../80-ai/rbac-secrets-audit.md), [governance](../80-ai/ai-governance.md) |
| Toy MCP server + Inspector | [MCP](../80-ai/mcp-model-context-protocol.md) |
| bubblewrap | [Sandboxing & HITL](../80-ai/sandboxing-hitl.md) |
| garak, promptfoo | [Red-teaming AI](../80-ai/red-teaming-ai-tools.md) |
| `uv` only | [Model supply chain](../80-ai/model-supply-chain.md), [OWASP LLM & ATLAS](../80-ai/owasp-llm-atlas.md) |

## Hardware

| Size | RAM | Disk | Runs |
|---|---|---|---|
| Minimum | 8 GB | 40 GB | Ollama with `llama3.2` (2.0 GB) and the scripts, one service at a time |
| Comfortable | 16 GB | 60 GB | Everything on this page at once, plus `llama-guard3:1b` (1.6 GB) and `nomic-embed-text` (274 MB) |
| DVLA | +8 GB | +10 GB | `mistral-nemo` (7.1 GB), which DVLA's authors found reliable enough as an agent |

A GPU is optional. Every note works on CPU, just slower: expect a few seconds per short answer from
`llama3.2` on a recent laptop CPU.

## 1. The VM
- Ubuntu Server 24.04 LTS, 4 vCPU, RAM and disk from the table, on the lab's host-only network
  ([hypervisor & network](hypervisor-and-network.md)). Give it NAT only while you download models
  and packages, then take it off.
- Base packages and `uv`:

    ```bash
    sudo apt update && sudo apt install -y python3-venv bubblewrap jq sqlite3 postgresql curl
    curl -LsSf https://astral.sh/uv/install.sh | sh        # read it first, as with any pipe-to-shell
    ```

- Node.js only if you want promptfoo. promptfoo needs Node 22.22+ or 24.15+, and Ubuntu 24.04's
  packaged Node 18 is too old: install a current LTS from nodejs.org.

## 2. Ollama
Install it, keep it on loopback, and pull the three models. The [running local
models](../80-ai/running-local-models.md) note explains every setting.

```bash
curl -fsSL https://ollama.com/install.sh | sh      # installs a systemd service
sudo systemctl edit ollama.service                 # add the two lines below, then save
#   [Service]
#   Environment="OLLAMA_HOST=127.0.0.1:11434"
#   Environment="OLLAMA_NO_CLOUD=1"
sudo systemctl daemon-reload && sudo systemctl restart ollama
ollama pull llama3.2 && ollama pull llama-guard3:1b && ollama pull nomic-embed-text
ollama run llama3.2 "Say hello in five words."
```

## 3. LiteLLM gateway and Postgres
Postgres listens on localhost by default. Create a database for LiteLLM's keys, budgets and spend
logs, then use the `config.yaml` from [AI gateways](../80-ai/ai-gateways-access-control.md):

```bash
sudo -u postgres createuser --pwprompt litellm      # choose a lab password
sudo -u postgres createdb -O litellm litellm
uv tool install 'litellm[proxy]'
export LITELLM_MASTER_KEY="sk-$(openssl rand -hex 24)"
export DATABASE_URL="postgresql://litellm:YOUR_LAB_PASSWORD@127.0.0.1:5432/litellm"
litellm --config config.yaml --host 127.0.0.1 --port 4000
```

## 4. Open WebUI
Install it with `uv tool install --python 3.11 open-webui` and start it with the hardened
`webui.env` from [RBAC, secrets & audit](../80-ai/rbac-secrets-audit.md). It talks to LiteLLM with
a virtual key, not to Ollama directly. Its default bind is all interfaces, so always pass
`--host 127.0.0.1`. Create the admin account before you turn sign-up off.

## 5. Toy MCP server, sandbox and red-team tools
- **MCP:** the ticket server and Inspector from [MCP](../80-ai/mcp-model-context-protocol.md)
  (`uv init mcp-lab`, then `uv run mcp dev server.py`). Its HTTP transport serves
  `http://localhost:8000/mcp`.
- **bubblewrap:** installed in step 1. [Sandboxing & HITL](../80-ai/sandboxing-hitl.md) wraps
  agent tools in it.
- **garak** in its own venv, CPU-only PyTorch first to save several GB:

    ```bash
    python3 -m venv ~/venvs/garak && . ~/venvs/garak/bin/activate
    pip install --index-url https://download.pytorch.org/whl/cpu torch
    pip install -U garak && garak --version
    ```

- **promptfoo:** `npx promptfoo@latest` (needs the Node.js above). Set
  `PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION=true` to keep test generation local.

## 6. Windows side
The notes' Windows tabs call the same APIs from PowerShell. Two options:

- **Keep the lab on the VM** and forward the ports over SSH from Windows, so nothing has to listen
  on the network: `ssh -N -L 11434:127.0.0.1:11434 -L 4000:127.0.0.1:4000 -L 8080:127.0.0.1:8080 student@ai-lab`
  (the OpenSSH client is built into Windows 10 and 11). Then use `http://127.0.0.1:11434` on Windows
  as if Ollama were local.
- **Run Ollama for Windows** from [ollama.com/download/windows](https://ollama.com/download/windows)
  on a Windows lab VM. It also listens on `127.0.0.1:11434` by default.

## 7. Smoke test
Every service must answer, and none may listen beyond loopback. Save and run `lab_check.sh` on the
VM:

```bash
#!/usr/bin/env bash
# lab_check.sh - is the AI lab up, and does every service listen on loopback only?
bad=0
check_port() {                       # PORT NAME
  local binds; binds=$(ss -ltnH "sport = :$1" | awk '{print $4}' | sort -u)
  if [ -z "$binds" ]; then
    printf 'DOWN     %-5s %s\n' "$1" "$2"
  elif grep -qvE '^(127\.0\.0\.1|\[::1\]):' <<<"$binds"; then
    printf 'EXPOSED  %-5s %s listens on %s\n' "$1" "$2" "$(tr '\n' ' ' <<<"$binds")"; bad=1
  else
    printf 'OK       %-5s %s (loopback only)\n' "$1" "$2"
  fi
}
check_port 11434 Ollama;   check_port 4000 LiteLLM;    check_port 5432 Postgres
check_port 8080 "Open WebUI"; check_port 8000 "MCP toy server"

have=$(curl -fsS http://127.0.0.1:11434/api/tags 2>/dev/null |
       python3 -I -c 'import json,sys; print(" ".join(m["name"] for m in json.load(sys.stdin)["models"]))' 2>/dev/null)
for m in llama3.2:latest llama-guard3:1b nomic-embed-text:latest; do
  case " $have " in
    *" $m "*) echo "OK       model $m" ;;
    *)        echo "MISSING  model $m   (ollama pull ${m%:latest})" ;;
  esac
done
for t in uv bwrap node; do
  command -v "$t" >/dev/null && echo "OK       $t" || echo "MISSING  $t"
done
[ -x ~/venvs/garak/bin/garak ] && echo "OK       garak venv" || echo "MISSING  garak venv (~/venvs/garak)"
exit $bad
```

A healthy lab looks like this (illustrative):

```text
OK       11434 Ollama (loopback only)
OK       4000  LiteLLM (loopback only)
OK       5432  Postgres (loopback only)
OK       8080  Open WebUI (loopback only)
OK       8000  MCP toy server (loopback only)
OK       model llama3.2:latest
OK       model llama-guard3:1b
OK       model nomic-embed-text:latest
OK       uv
OK       bwrap
OK       node
OK       garak venv
```

Any `EXPOSED` line means a service is reachable from the network: fix its bind address before
going on. When everything is `OK`, snapshot the VM as `ai-lab-ready`.

## Practice targets
Free targets built to be attacked. Use these, not real products, for prompt-injection practice
(see [ethics & legal](../ethics-and-legal.md)):

| Target | What it teaches | Runs |
|---|---|---|
| [Lakera Gandalf / Agent Breaker](https://play.lakera.ai/) | Prompt injection and guardrail evasion, level by level | Online, free |
| [PortSwigger Web LLM attacks](https://portswigger.net/web-security/llm-attacks) | LLM APIs, excessive agency, indirect injection, insecure output handling | Online, free account |
| [Damn Vulnerable LLM Agent](https://github.com/ReversecLabs/damn-vulnerable-llm-agent) | Thought/Action/Observation injection against a ReAct agent | On the VM with Ollama (`mistral-nemo`); start Streamlit with `--server.address 127.0.0.1` |

More AI tools and courses are in the [AI catalog](../resources/ai.md).

## Lab rules for the AI track
1. **Loopback by default.** Every service binds to `127.0.0.1`. Reach it through an SSH tunnel,
   not by opening a port. The [running local models](../80-ai/running-local-models.md) note shows
   why exposed Ollama servers get found.
2. **No real data and no real keys.** Fake tickets, fake salaries, fake AWS key *patterns*. If you
   try a hosted model, use a key with a small budget behind the gateway, never in a script or a
   prompt.
3. **Snapshot before supply-chain labs.** The pickle canary in [model supply
   chain](../80-ai/model-supply-chain.md) is harmless, but get used to loading untrusted model
   files only in a VM you can roll back.
4. **Keep the logs.** Ollama's journal, LiteLLM's spend logs, Open WebUI's audit log and the
   guard and triage logs from the notes are the evidence the blue views hunt in.
