# AI gateways and access control

**Level:** L2 · **Platforms:** Linux / Windows · **ATT&CK:** n/a (AI-specific; [MITRE ATLAS](https://atlas.mitre.org/) AML.T0034 Cost Harvesting, AML.T0055 Unsecured Credentials, AML.T0029 Denial of AI Service) · **Lab:** [AI lab](../lab/ai-lab.md)

## What & why
Once more than one person or app uses a model, you need what every other shared service has:
identities, permissions, quotas and logs. A model server like [Ollama](running-local-models.md)
has none of these, and hosted provider keys are all-or-nothing. An **AI gateway** sits in front of
every model and adds them. Each user or app gets its own **virtual key** with a model allow-list,
a budget and rate limits; the real provider keys never leave the gateway; and every call is
logged with who made it and what it cost. This note uses [LiteLLM](https://docs.litellm.ai/), an
open-source, OpenAI-compatible proxy. The same ideas apply to other gateways. Without a gateway,
a leaked key or a runaway agent is an open-ended bill (OWASP LLM10:2025 Unbounded Consumption).

## How it works

```mermaid
flowchart LR
  U1[Analyst<br/>key: sk-ana...] --> G
  U2[Agent<br/>key: sk-agt...] --> G
  G[LiteLLM proxy :4000<br/>auth · model allow-list<br/>budget · rpm/tpm · guardrails] --> O[Ollama<br/>127.0.0.1:11434]
  G --> P[Hosted provider<br/>real key stays here]
  G --> DB[(Postgres<br/>keys · budgets ·<br/>LiteLLM_SpendLogs)]
```

| Control | LiteLLM setting | What it prevents |
|---|---|---|
| One key per user or app | `/key/generate` with `user_id`, `team_id`, `metadata` | Shared keys nobody can attribute or revoke |
| Model allow-list | `models: [...]` on the key | An intern's key calling the most expensive model |
| Budget | `max_budget`, `budget_duration` | Open-ended spend from a leak or a loop |
| Rate limits | `rpm_limit`, `tpm_limit`, `max_parallel_requests` | Denial of service, scripted abuse |
| Ceilings on key creation | `litellm_settings.upperbound_key_generate_params` | Admins issuing keys with no limits (rejected with HTTP 400) |
| Route restrictions | `allowed_routes` on the key | An inference key calling management routes |
| Guardrails | `guardrails:` with `mode: pre_call / during_call / post_call` | PII reaching a model, unsafe output reaching users |
| Spend and request logs | `LiteLLM_SpendLogs` table | "Who sent what, when, from where, at what cost?" |

The **master key** (`general_settings.master_key`, must start with `sk-`) can do everything:
treat it like a domain admin password and never hand it to an app. Spend logs store the key's
**hash**, not the key, so you can attribute calls without the log becoming a credential store.

## Linux / Windows

=== "Linux"

    ```bash
    uv tool install 'litellm[proxy]'
    cat > config.yaml <<'YAML'
    model_list:
      - model_name: llama3.2                 # the name clients ask for
        litellm_params:
          model: ollama/llama3.2             # where it really goes
          api_base: http://127.0.0.1:11434
      - model_name: embed
        litellm_params:
          model: ollama/nomic-embed-text
          api_base: http://127.0.0.1:11434

    general_settings:
      master_key: os.environ/LITELLM_MASTER_KEY    # must start with sk-
      database_url: os.environ/DATABASE_URL        # Postgres: keys, budgets, spend logs

    litellm_settings:
      upperbound_key_generate_params:              # no key can be issued above these
        max_budget: 10
        budget_duration: 30d
        rpm_limit: 60
        tpm_limit: 100000
        max_parallel_requests: 4

    guardrails:
      - guardrail_name: presidio-pii               # needs Presidio analyzer + anonymizer running
        litellm_params:
          guardrail: presidio
          mode: pre_call
          default_on: true
          pii_entities_config:
            CREDIT_CARD: MASK
            EMAIL_ADDRESS: MASK
    YAML
    export LITELLM_MASTER_KEY="sk-$(openssl rand -hex 24)"
    export DATABASE_URL="postgresql://litellm:CHANGE_ME@127.0.0.1:5432/litellm"
    litellm --config config.yaml --host 127.0.0.1 --port 4000 &

    # Issue a scoped key for one analyst: one model, $2 a month, 20 requests a minute.
    curl -s http://127.0.0.1:4000/key/generate \
      -H "Authorization: Bearer $LITELLM_MASTER_KEY" -H 'Content-Type: application/json' \
      -d '{"models":["llama3.2"],"max_budget":2,"budget_duration":"30d","rpm_limit":20,
           "user_id":"ana","metadata":{"purpose":"alert triage"}}' | jq -r .key
    ```

=== "Windows"

    ```powershell
    # The proxy runs the same way on Windows (uv tool install 'litellm[proxy]'). Using a key:
    $key = 'sk-...'        # the analyst's virtual key, never the master key
    $h = @{ Authorization = "Bearer $key" }
    $body = @{ model = 'llama3.2'; messages = @(@{ role = 'user'; content = 'Say OK' }) } | ConvertTo-Json -Depth 5
    (Invoke-RestMethod http://127.0.0.1:4000/v1/chat/completions -Method Post -Headers $h `
       -Body $body -ContentType 'application/json').choices[0].message.content

    # Negative tests: a model the key isn't allowed, then no key at all. Both must fail.
    foreach ($t in @(@{ m = 'embed'; h = $h }, @{ m = 'llama3.2'; h = @{} })) {
      try {
        Invoke-RestMethod http://127.0.0.1:4000/v1/chat/completions -Method Post -Headers $t.h `
          -Body (@{ model = $t.m; messages = @(@{ role = 'user'; content = 'hi' }) } | ConvertTo-Json -Depth 5) `
          -ContentType 'application/json' | Out-Null
        "UNEXPECTED SUCCESS for model $($t.m)"
      } catch { "blocked: $($_.Exception.Response.StatusCode.value__) for model $($t.m)" }
    }
    ```

## Red view
Test gateways you run, with keys you issued, in the lab — see [ethics & legal](../ethics-and-legal.md).

- **Leaked keys:** provider or gateway keys in repos, client-side code, notebooks and CI logs are
  harvested and resold for free inference (AML.T0055 Unsecured Credentials; AML.T0034 Cost
  Harvesting). Secret-scanning tools such as [Gitleaks](https://github.com/gitleaks/gitleaks)
  catch many of them.
- **Resource exhaustion:** long prompts, maximum output lengths and parallel requests run up cost
  or starve other users (AML.T0034.001 Resource-Intensive Queries; AML.T0029 Denial of AI Service).
- **Privilege mix-ups:** an app given the master key, a key with no model allow-list, or a key
  that can call management routes.
- **Bypassing the gateway:** if the model server behind it is also reachable directly, every
  control above is optional.

## Blue view
- **Artifacts:** the `LiteLLM_SpendLogs` table (hashed key, user, team, model group, tokens,
  spend, `requester_ip_address`, start and end time), key records (budgets, limits, models),
  the proxy's access log (status codes per client IP), and guardrail results.
- **Detection:** a key used from an IP it has never used; spend or token rate far above a key's
  baseline; bursts of 401/403 from one address (key guessing or a revoked key still in use);
  calls straight to the model server that bypass the gateway.
- **Prevention / hardening:** one key per person or app with a model allow-list, budget and rate
  limits; ceilings via `upperbound_key_generate_params`; master key in a secret store; bind the
  model servers to loopback so the gateway is the only way in; revoke keys on leaver events.
- **D3FEND:** [Authorization Event Thresholding](https://d3fend.mitre.org/technique/d3f:AuthorizationEventThresholding/),
  [Resource Access Pattern Analysis](https://d3fend.mitre.org/technique/d3f:ResourceAccessPatternAnalysis/),
  [User Account Permissions](https://d3fend.mitre.org/technique/d3f:UserAccountPermissions/)

### Detection in practice
**Key used from a new address**, the classic sign of a leaked key. Run against the gateway's
Postgres database:

```sql
-- Virtual keys used today from an IP address they never used in the previous 7 days.
WITH recent AS (
  SELECT api_key, requester_ip_address AS ip, count(*) AS calls, sum(spend) AS spend
  FROM "LiteLLM_SpendLogs"
  WHERE "startTime" > NOW() - INTERVAL '1 day'
  GROUP BY api_key, requester_ip_address
), baseline AS (
  SELECT DISTINCT api_key, requester_ip_address AS ip
  FROM "LiteLLM_SpendLogs"
  WHERE "startTime" BETWEEN NOW() - INTERVAL '8 days' AND NOW() - INTERVAL '1 day'
)
SELECT r.api_key, r.ip AS new_ip, r.calls, round(r.spend::numeric, 4) AS spend_usd
FROM recent r
LEFT JOIN baseline b ON b.api_key = r.api_key AND b.ip = r.ip
WHERE b.ip IS NULL
  AND r.api_key IN (SELECT api_key FROM baseline)      -- skip brand-new keys
ORDER BY r.calls DESC;
```

**Authentication-failure bursts** in the proxy's access log (uvicorn format; needs GNU `awk`):

```awk
# auth_fail.awk - count 401/403 responses per client IP in a uvicorn access log (LiteLLM proxy stdout).
match($0, /INFO: +([0-9a-fA-F.:]+):[0-9]+ - "[A-Z]+ [^ ]+ HTTP\/[0-9.]+" (401|403)/, m) { fails[m[1]]++ }
END { for (ip in fails) if (fails[ip] >= 20) printf "AUTH-FAIL-BURST  %-15s  %d\n", ip, fails[ip] }
```

The token-flood query in [how models work](how-models-work.md) runs on the same table and catches
the resource-exhaustion side.

## Lab it
1. **Lab:** the [AI lab](../lab/ai-lab.md) with Ollama on loopback, Postgres, and LiteLLM using the
   config above.
2. **Keys:** issue two keys: `ana` (only `llama3.2`, $2, 20 rpm) and `agent` (only `embed`). Try to
   issue a third with `max_budget: 500` and note the HTTP 400 from the upper bound.
3. **Enforcement:** run the Windows negative tests (or the same with `curl`). Then send 30
   requests in a minute with `ana`'s key and watch the rate limit return 429.
4. **Simulate a leak:** use `ana`'s key from a second lab VM, and send 25 requests with a wrong
   key from it.
5. **Detect:** run the SQL and the `awk` script (illustrative output):

    ```text
     api_key           | new_ip         | calls | spend_usd
    -------------------+----------------+-------+-----------
     88c1f0...e2a9     | 192.168.56.20  |    12 |    0.0000
    $ gawk -f auth_fail.awk proxy.log
    AUTH-FAIL-BURST  192.168.56.20    25
    ```

## Check yourself
1. What can a gateway virtual key restrict that a raw provider API key can't?
2. Why must the model servers behind a gateway stay unreachable from users directly?
3. What makes the master key different from a virtual key, and how should it be stored?
4. Which spend-log fields would you use to investigate a suspected leaked key?
5. How does `upperbound_key_generate_params` protect you from your own administrators?

## Go deeper
- [LiteLLM docs](https://docs.litellm.ai/) — virtual keys, budgets, guardrails and logging
- [Microsoft Presidio](https://github.com/data-privacy-stack/presidio) — the PII engine behind the guardrail above
- [RBAC, secrets & audit](rbac-secrets-audit.md) — roles and audit logging in the chat front end
