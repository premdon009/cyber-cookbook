# RBAC, secrets, audit logging and data-leak controls in self-hosted AI UIs

**Level:** L3 · **Platforms:** Linux / Windows · **ATT&CK:** [T1078](https://attack.mitre.org/techniques/T1078/), [T1098](https://attack.mitre.org/techniques/T1098/) (AI-specific: [MITRE ATLAS](https://atlas.mitre.org/) AML.T0012 Valid Accounts, AML.T0055 Unsecured Credentials, AML.T0085.002 Data from AI Services: Conversation Context and Memory) · **Lab:** [AI lab](../lab/ai-lab.md)

## What & why
A self-hosted chat front end such as [Open WebUI](https://docs.openwebui.com/) quickly becomes a
store of sensitive data: every chat, every uploaded file, every knowledge base, and the keys that
reach your models. It is also a place where admins can add **server-side Python** (Tools and
Functions). So it needs the same controls as any business application: roles and groups, careful
secret handling, an audit trail, and controls that stop sensitive data going into prompts. This
note hardens Open WebUI (v0.13.x setting names, checked against its source). It sits behind the
[AI gateway](ai-gateways-access-control.md), which handles keys, budgets and model access.

## How it works

```mermaid
flowchart LR
  U[Users] -->|HTTPS, SSO| RP[Reverse proxy<br/>TLS · X-Forwarded-For]
  RP --> W[Open WebUI 127.0.0.1:8080<br/>roles · groups · model permissions<br/>filters · audit.log]
  W -->|gateway virtual key<br/>+ X-OpenWebUI-User-* headers| G[LiteLLM gateway]
  G --> M[Models]
  W --> D[(DATA_DIR<br/>webui.db · uploads · vectors)]
```

**Roles.** Open WebUI has three roles: `admin`, `user` and `pending`. **The first account created
becomes admin**, so create it yourself before anyone else can reach the sign-up page. New sign-ups
get `DEFAULT_USER_ROLE` (default `pending`, which means waiting for approval). **Groups** then
grant workspace permissions and access to individual models, knowledge bases and tools.

| Setting (env var) | Default | Harden to | Why |
|---|---|---|---|
| `ENABLE_SIGNUP` | `true` | `false` after the first admin exists | Stops strangers creating accounts |
| `DEFAULT_USER_ROLE` | `pending` | `pending` | New accounts can't chat until approved |
| `ENABLE_API_KEYS` | `false` | `false` unless needed | Per-user keys bypass SSO and MFA |
| `ENABLE_ADMIN_CHAT_ACCESS` | `true` | `false` | Admins can otherwise read everyone's chats |
| `ENABLE_ADMIN_EXPORT` | `true` | `false` | One-click export of every chat and user |
| `ENABLE_COMMUNITY_SHARING` | `true` | `false` | Chats shared to an external community site |
| `BYPASS_MODEL_ACCESS_CONTROL` | `false` | `false` | `true` lets every user use every model |
| `USER_PERMISSIONS_WORKSPACE_TOOLS_ACCESS` | `false` | `false` | Tools run Python **on the server** |
| `FORWARDED_ALLOW_IPS` | `*` | your reverse proxy's IP | Otherwise any client can forge its `source_ip` |
| `ENABLE_PERSISTENT_CONFIG` | `true` | `false` (or manage in the UI only) | With `true`, values saved in the admin UI override env vars after the first start |

**Secrets** the deployment holds:

| Secret | Where it lives | If it leaks |
|---|---|---|
| `WEBUI_SECRET_KEY` | Env var, or `.webui_secret_key` in the start directory if unset | Anyone can forge a session token for any user, including admin |
| Gateway virtual key | `OPENAI_API_KEY` env / admin connection settings | Model use billed to the UI (limited by the key's budget) |
| User API keys (`sk-...`) | Database | Full access as that user, without SSO or MFA |
| Database and uploads | `DATA_DIR` (`webui.db`, `uploads/`, vector store) | Every chat and every file anyone uploaded |

**Audit logging** (off by default) writes one JSON line per request to `DATA_DIR/audit.log`:

| `AUDIT_LOG_LEVEL` | Records |
|---|---|
| `NONE` (default) | Nothing |
| `METADATA` | `timestamp`, `user` (id, name, email, role), `verb`, `request_uri`, `response_status_code`, `source_ip`, `user_agent` |
| `REQUEST` | Plus `request_object`: the request body, cut at `MAX_BODY_LOG_SIZE` (2048 bytes) |
| `REQUEST_RESPONSE` | Plus `response_object` |

Only `POST`, `PUT`, `PATCH` and `DELETE` are logged (`ENABLE_AUDIT_GET_REQUESTS=true` adds `GET`).
Chat paths are excluded by default (`AUDIT_EXCLUDED_PATHS=/chats,/chat,/folders`), so prompts stay
out of the log. Sign-in, sign-up and sign-out are always logged, even for anonymous callers, but
the bodies of `/api/v1/auths/*` are never captured, so passwords never reach the file. Secrets in
other bodies are redacted before writing.

## Linux / Windows

=== "Linux"

    ```bash
    # Open WebUI needs Python 3.11 or 3.12. Run it as an unprivileged user, on loopback.
    uv tool install --python 3.11 open-webui
    cat > webui.env <<'ENV'
    # webui.env - Open WebUI hardening for a shared lab instance (v0.13.x names).
    # Comments sit on their own lines: env files don't strip trailing comments.
    # signs session JWTs; a leak lets anyone forge logins
    WEBUI_SECRET_KEY=CHANGE_ME_openssl_rand_hex_32
    # pip installs otherwise write inside site-packages
    DATA_DIR=/srv/open-webui/data
    # create the first account (it becomes admin) BEFORE setting this
    ENABLE_SIGNUP=false
    # anyone who does get in waits for approval
    DEFAULT_USER_ROLE=pending
    # per-user API keys: off unless you need them
    ENABLE_API_KEYS=false
    # admins can't read users' chats
    ENABLE_ADMIN_CHAT_ACCESS=false
    # no one-click export of every chat
    ENABLE_ADMIN_EXPORT=false
    # no sharing chats to the public community site
    ENABLE_COMMUNITY_SHARING=false
    # keep per-model group permissions enforced
    BYPASS_MODEL_ACCESS_CONTROL=false
    # Tools are server-side Python: admins only
    USER_PERMISSIONS_WORKSPACE_TOOLS_ACCESS=false
    # the LiteLLM gateway, not a provider
    OPENAI_API_BASE_URL=http://127.0.0.1:4000/v1
    # a gateway virtual key, never a provider key
    OPENAI_API_KEY=sk-CHANGE_ME_virtual_key
    # no direct path to Ollama around the gateway
    ENABLE_OLLAMA_API=false
    # sends X-OpenWebUI-User-* headers so the gateway can attribute each call
    ENABLE_FORWARD_USER_INFO_HEADERS=true
    # NONE | METADATA | REQUEST | REQUEST_RESPONSE
    AUDIT_LOG_LEVEL=REQUEST
    # env wins over values saved in the admin UI
    ENABLE_PERSISTENT_CONFIG=false
    # trust X-Forwarded-For only from your reverse proxy, or audit source_ip can be forged
    FORWARDED_ALLOW_IPS=127.0.0.1
    ENV
    sed -i "s/CHANGE_ME_openssl_rand_hex_32/$(openssl rand -hex 32)/" webui.env && chmod 600 webui.env
    set -a; . ./webui.env; set +a
    open-webui serve --host 127.0.0.1 --port 8080    # the default host is 0.0.0.0 (all interfaces)

    # Afterwards: who can read the secrets and the data?
    stat -c '%A %U %n' webui.env "$DATA_DIR" "$DATA_DIR/webui.db"
    ```

=== "Windows"

    ```powershell
    # Install and run with a fixed data folder (Open WebUI needs Python 3.11 or 3.12):
    #   uv tool install --python 3.11 open-webui
    $data = 'C:\OpenWebUI\data'
    New-Item -ItemType Directory -Force $data | Out-Null
    # Only the service account and Administrators may read the database, uploads and audit log:
    icacls $data /inheritance:r /grant:r "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "${env:USERNAME}:(OI)(CI)M" | Out-Null

    $bytes = New-Object byte[] 32
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $env:WEBUI_SECRET_KEY = -join ($bytes | ForEach-Object { $_.ToString('x2') })
    $env:DATA_DIR = $data; $env:ENABLE_SIGNUP = 'false'; $env:DEFAULT_USER_ROLE = 'pending'
    $env:AUDIT_LOG_LEVEL = 'REQUEST'; $env:ENABLE_PERSISTENT_CONFIG = 'false'
    # open-webui serve --host 127.0.0.1 --port 8080

    # Role changes and server-side code changes from the audit log (Windows PowerShell 5.1 or 7):
    Get-Content "$data\audit.log" | ForEach-Object { $_ | ConvertFrom-Json } |
      Where-Object { $_.request_uri -match '/api/v1/(users/[^/]+/update|functions/|tools/)' -and $_.verb -eq 'POST' } |
      ForEach-Object {
        $role = try { ($_.request_object | ConvertFrom-Json).role } catch { $null }
        [pscustomobject]@{
          Time   = [DateTimeOffset]::FromUnixTimeSeconds($_.timestamp).UtcDateTime.ToString('s')
          Actor  = $_.user.email; From = $_.source_ip; Status = $_.response_status_code
          Path   = ([uri]$_.request_uri).AbsolutePath; NewRole = $role }
      } | Format-Table -AutoSize
    ```

## Red view
Test your own lab instance only — see [ethics & legal](../ethics-and-legal.md).

- **Open sign-up and unclaimed installs:** a fresh instance hands admin to whoever registers
  first; an instance with sign-up on and a weak default role hands out access (AML.T0012 Valid
  Accounts; T1078).
- **Password spraying** against `/api/v1/auths/signin` (T1110.003), then **privilege changes**
  from a compromised admin: promoting a second account or issuing an API key for persistence
  (T1098 Account Manipulation).
- **Admin features as a data grab:** chat access and export turn one admin account into every
  user's conversation history (AML.T0085.002 Data from AI Services: Conversation Context and Memory).
- **Server-side code:** an admin (or a user wrongly given Tools access) who installs a Function or
  Tool runs Python as the service account, which can read `webui.db` and the secret key.
- **Secrets left lying around:** `.webui_secret_key` in a shared folder, provider keys pasted into
  connection settings, keys in prompts and uploads (AML.T0055 Unsecured Credentials; T1552.001).

## Blue view
- **Artifacts:** `DATA_DIR/audit.log` (JSON lines), `webui.db` (users, roles, groups, API keys,
  chats), server stdout (filter messages, errors), the reverse proxy's access log, and the
  gateway's spend logs keyed by the forwarded user headers.
- **Detection:** role changes and new API keys; Functions or Tools created, imported or
  globally enabled; bursts of failed sign-ins; admin sign-ins from new addresses; prompts carrying
  secrets (blocked by a filter and logged).
- **Prevention / hardening:** the settings table above; SSO with MFA in front (OAuth/OIDC, or
  trusted headers from the proxy); a gateway virtual key instead of provider keys; `DATA_DIR`
  readable only by the service account; secrets in an env file with mode `600` or a secret store;
  audit at `REQUEST` level, shipped to the SIEM; a global filter that keeps secrets out of prompts.
- **D3FEND:** [User Account Permissions](https://d3fend.mitre.org/technique/d3f:UserAccountPermissions/),
  [Authorization Event Thresholding](https://d3fend.mitre.org/technique/d3f:AuthorizationEventThresholding/),
  [Content Filtering](https://d3fend.mitre.org/technique/d3f:ContentFiltering/)

### Detection in practice
**Security-relevant changes in the audit log** (needs `AUDIT_LOG_LEVEL=REQUEST` so the new role is
in `request_object`). Save it as `admin_actions.jq` and run `jq -r -f admin_actions.jq audit.log`:

```text
# admin_actions.jq - security-relevant changes in an Open WebUI audit.log (AUDIT_LOG_LEVEL=REQUEST or higher)
. as $r
| (.request_uri | sub("^https?://[^/]+"; "") | sub("\\?.*$"; "")) as $p
| (.request_object | fromjson? // {}) as $b
| [ (if ($p | test("^/api/v1/users/[^/]+/update$")) and $b.role then "role-change:\($b.role)" else empty end),
    (if ($p | test("^/api/v1/users/[^/]+$")) and .verb == "DELETE" then "user-deleted" else empty end),
    (if ($p | test("/api_key(/rotate)?$")) and .verb == "POST" then "api-key-issued" else empty end),
    (if ($p | test("^/api/v1/auths/(add|admin/config)")) then "auth-admin" else empty end),
    (if ($p | test("^/api/v1/(functions|tools)/(create|load/url|sync|id/[^/]+/(update|toggle))")) then "server-code" else empty end) ]
| select(length > 0)
| [($r.timestamp | todate), ($r.user.email // "-"), $r.source_ip, ($r.response_status_code | tostring), $p, join(",")]
| @tsv
```

**Sign-in failure bursts per address** (wrong password returns 400, the built-in rate limit
returns 429). Run as `jq -rs -f signin_burst.jq audit.log`:

```text
# signin_burst.jq - failed sign-ins (400) and rate-limit hits (429) per source IP; run with jq -rs
map(select((.request_uri | test("/api/v1/auths/signin")) and (.response_status_code == 400 or .response_status_code == 429)))
| group_by(.source_ip)[]
| select(length >= 10)
| "SIGNIN-FAIL-BURST\t\(.[0].source_ip)\t\(length) failures\t\(.[0].timestamp | todate) .. \(.[-1].timestamp | todate)"
```

**Keep secrets out of prompts.** A global Open WebUI *Filter* function. Its `inlet` runs before a
turn reaches the model, and raising an exception aborts the turn. Install it under
*Admin Panel → Functions*, enable it, and switch on **Global**:

```python
"""
title: Block secrets in prompts
description: Stops a chat turn when the user's message contains credentials or card numbers.
"""
import re
from typing import Optional
from pydantic import BaseModel, Field

PATTERNS = {
    "aws-access-key": r"\b(AKIA|ASIA)[0-9A-Z]{16}\b",
    "github-token":   r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
    "openai-style":   r"\bsk-[A-Za-z0-9_-]{20,}\b",
    "slack-token":    r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b",
    "private-key":    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
    "jwt":            r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    "card-number":    r"\b(?:\d[ -]?){13,19}\b",
}

def luhn_ok(digits: str) -> bool:
    nums = [int(c) for c in digits][::-1]
    total = sum(n if i % 2 == 0 else (n * 2 - 9 if n * 2 > 9 else n * 2) for i, n in enumerate(nums))
    return total % 10 == 0

class Filter:
    class Valves(BaseModel):
        priority: int = Field(default=0, description="Run before other filters")
        block: bool = Field(default=True, description="Block the turn (False = log only)")

    def __init__(self):
        self.valves = self.Valves()

    def _text(self, message: dict) -> str:
        content = message.get("content", "")
        if isinstance(content, list):          # multimodal: [{"type":"text","text":...}, ...]
            content = " ".join(p.get("text", "") for p in content if isinstance(p, dict))
        return content or ""

    async def inlet(self, body: dict, __user__: Optional[dict] = None) -> dict:
        user_msgs = [m for m in body.get("messages", []) if m.get("role") == "user"]
        text = self._text(user_msgs[-1]) if user_msgs else ""
        found = []
        for name, rx in PATTERNS.items():
            for m in re.finditer(rx, text):
                if name == "card-number" and not luhn_ok(re.sub(r"\D", "", m.group())):
                    continue
                found.append(name)
                break
        if found:
            who = (__user__ or {}).get("email", "?")
            print(f"secret_filter: user={who} types={','.join(found)}")   # goes to the server log
            if self.valves.block:
                raise Exception(f"Blocked: your message looks like it contains {', '.join(found)}. "
                                "Remove it and use the secret store instead.")
        return body
```

The patterns are examples, not a full secret scanner. Compare them with
[Gitleaks](https://github.com/gitleaks/gitleaks) rules and tune them on your own traffic.

## Lab it
1. **Lab:** the [AI lab](../lab/ai-lab.md) with LiteLLM running. Start Open WebUI with `webui.env`,
   but leave `ENABLE_SIGNUP=true` for now. Register `admin@lab.local` first and confirm it is admin.
   Register `bob@lab.local` and confirm Bob lands in `pending`. Then set sign-up off and restart.
2. **Roles:** approve Bob as `user`. Create a group that may use only `llama3.2` and put Bob in it.
   Sign in as Bob and confirm no other model is listed.
3. **Filter:** install the secret filter globally. As Bob, paste the AWS example key
   `AKIAIOSFODNN7EXAMPLE` into a chat and confirm the turn is blocked.
4. **Attack your own instance:** from a second VM, send 15 wrong passwords for `admin@lab.local`.
   Then sign in as admin from that VM, promote Bob to `admin`, issue yourself an API key and create
   a dummy Function.
5. **Detect:** run both `jq` filters over `audit.log` (illustrative output):

    ```text
    $ jq -rs -f signin_burst.jq audit.log
    SIGNIN-FAIL-BURST	192.168.56.66	15 failures	2026-12-02T10:01:00Z .. 2026-12-02T10:01:28Z
    $ jq -r -f admin_actions.jq audit.log
    2026-12-02T10:02:00Z	admin@lab.local	192.168.56.66	200	/api/v1/users/7f3c.../update	role-change:admin
    2026-12-02T10:02:10Z	admin@lab.local	192.168.56.66	200	/api/v1/auths/api_key	api-key-issued
    2026-12-02T10:02:20Z	admin@lab.local	192.168.56.66	200	/api/v1/functions/create	server-code
    ```

## Check yourself
1. Why must you create the first Open WebUI account yourself, before the UI is reachable by others?
2. What can an attacker do with `WEBUI_SECRET_KEY`, and where might it be stored without you setting it?
3. Which audit level do you need to see *what role* an admin granted, and why are passwords never in the log?
4. Why does `FORWARDED_ALLOW_IPS=*` make the audit log's `source_ip` untrustworthy?
5. Why is permission to create Tools or Functions effectively permission to run code on the server?

## Go deeper
- [Open WebUI docs](https://docs.openwebui.com/) — environment variables, roles and groups, SSO, Functions
- [AI gateways & access control](ai-gateways-access-control.md) — the keys and budgets behind the UI
- [Defences: guardrails, filtering, monitoring](ai-defences-guardrails.md) — filters beyond secrets
