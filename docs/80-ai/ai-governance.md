# Governance: NIST AI RMF, ISO/IEC 42001 and EU AI Act basics

**Level:** L3 · **Platforms:** Linux / Windows · **ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/) for unapproved data flows to AI services (governance itself has no technique ID) · **Lab:** [AI lab](../lab/ai-lab.md)

## What & why
Governance answers four questions about every AI system: **does it exist** (inventory), **who owns
it**, **how risky is it**, and **which controls apply, with what evidence**. Security teams end up
doing much of the work, because the controls are mostly security controls: access, logging,
supply chain, testing and incident response. Three references come up again and again:

| | NIST AI RMF 1.0 | ISO/IEC 42001:2023 | EU AI Act |
|---|---|---|---|
| What it is | Voluntary US framework (Jan 2023) | International standard for an AI **management system** | EU **regulation**: binding law |
| Who uses it | Anyone, any sector | Organisations that want a certifiable system | Providers, deployers, importers of AI placed on or used in the EU market |
| Shape | Four functions: Govern, Map, Measure, Manage | Clauses 4–10 (like ISO 27001) + Annex A reference controls | Risk tiers with obligations per tier |
| Certification | No | Yes, by accredited bodies | Conformity assessment for high-risk systems |
| GenAI detail | NIST AI 600-1 *Generative AI Profile* (Jul 2024): 12 GenAI risks | Generic to all AI | Separate obligations for general-purpose AI (GPAI) models |

!!! note "Not legal advice"
    This note teaches the structure so you can talk to your legal and compliance teams. Dates
    were checked against the European Commission's AI Act page on 2026-12-02. They were changed once already
    by the 2026 Digital Omnibus, so check again before relying on them.

## How it works

```mermaid
flowchart LR
  I[Inventory<br/>AI register] --> C[Classify<br/>risk tier, data]
  C --> A[Assess<br/>impact, threats]
  A --> K[Controls<br/>gateway, RBAC, logging,<br/>testing, oversight]
  K --> M[Monitor<br/>logs, drift, incidents]
  M --> R[Review<br/>yearly or on change]
  R --> I
```

**NIST AI RMF**, with a security reading of each function:

| Function | Purpose | What security contributes |
|---|---|---|
| **Govern** | Policies, roles, accountability, culture | AI acceptable-use policy, an owner per system, AI in the incident-response plan |
| **Map** | Context: purpose, users, data, impacts | The AI register, data classification, threat model per system |
| **Measure** | Test and track risks | [Red-teaming](red-teaming-ai-tools.md), evaluations, monitoring metrics |
| **Manage** | Prioritise and treat risks, respond | Controls from this section, incident handling, decommissioning |

AI 600-1 names 12 risks that generative AI creates or makes worse. Among them are confabulation,
data privacy, information integrity, **information security** and **value chain and component
integration**, which is the supply chain.

**ISO/IEC 42001** is a management system, so it asks for the same machinery as ISO 27001: scope,
policy, risk assessment and treatment, an **AI system impact assessment**, Annex A controls
(chosen through a statement of applicability), internal audit and continual improvement. An
organisation that already runs ISO 27001 reuses most of that machinery.

**EU AI Act** risk tiers:

| Tier | Examples | Obligations (simplified) |
|---|---|---|
| **Prohibited** (Art. 5) | Social scoring, manipulative techniques causing harm, most real-time remote biometric ID in public for policing | Banned |
| **High-risk** (Art. 6, Annex I and III) | AI in safety components of regulated products; Annex III uses such as employment, education, credit, essential services, law enforcement | Risk management (Art. 9), data governance (Art. 10), logging (Art. 12), human oversight (Art. 14), accuracy, robustness and **cybersecurity** (Art. 15); deployer duties (Art. 26) |
| **Transparency** (Art. 50) | Chatbots, generated or manipulated content | Tell people they are dealing with AI; mark synthetic content |
| **Minimal** | Spam filters, most internal tools | Only the AI literacy duty (Art. 4), which applies to every provider and deployer |
| **GPAI models** (Art. 53, 55) | Foundation models | Documentation, copyright policy; extra evaluation and security duties for models with systemic risk |

Timeline: in force 1 Aug 2024 · prohibitions and AI literacy 2 Feb 2025 · GPAI obligations 2 Aug
2025 · most other rules 2 Aug 2026 · Annex III high-risk 2 Dec 2027 · Annex I (product) high-risk
2 Aug 2028. The last two dates come from the Digital Omnibus (Regulation (EU) 2026/1744), which also softened
Art. 4 from *ensuring* staff AI literacy to *taking measures to support* it. Fines
for prohibited practices reach EUR 35 million or 7 % of worldwide turnover.

**One control, three frameworks.** Most work counts towards all three at once:

| Control in this cookbook | NIST AI RMF | ISO/IEC 42001 | EU AI Act (high-risk) |
|---|---|---|---|
| AI register and owners | Govern, Map | Scope, AI system inventory | Art. 9, Art. 26 |
| [Gateway](ai-gateways-access-control.md), [RBAC & audit](rbac-secrets-audit.md) | Manage | Annex A controls | Art. 12 logging, Art. 15 |
| [Human approval](sandboxing-hitl.md) | Manage | Annex A controls | Art. 14 human oversight |
| [Supply-chain checks](model-supply-chain.md) | Map, Manage | Annex A controls | Art. 15 |
| [Red-teaming](red-teaming-ai-tools.md) and evaluations | Measure | Performance evaluation | Art. 15 robustness |

## Linux / Windows
Governance starts with knowing what is running. Run these on hosts you manage to find local
model servers, model files and AI clients that are missing from the register.

=== "Linux"

    ```bash
    # Inventory local AI on a Linux host: listeners, processes, model files, client libraries.
    ss -ltnpH '( sport = :11434 or sport = :1234 or sport = :9931 or sport = :8080 or sport = :4000 )'
    pgrep -a -f 'ollama|llama-server|vllm|lm-studio|open-webui|litellm' | grep -v pgrep
    find / -xdev \( -name '*.gguf' -o -name '*.safetensors' -o -name '*.pt' -o -name '*.ckpt' \) \
      -size +50M -printf '%s\t%u\t%p\n' 2>/dev/null | sort -rn | head -20
    ls -d /home/*/.cache/huggingface/hub/models--* /home/*/.ollama/models /usr/share/ollama/.ollama/models 2>/dev/null
    pip list 2>/dev/null | grep -iE '^(openai|anthropic|langchain|llama-index|transformers|litellm) '
    ```

=== "Windows"

    ```powershell
    # Inventory local AI on a Windows host: listeners, installed apps, model files, recent AI lookups.
    Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
      Where-Object LocalPort -in 11434, 1234, 9931, 8080, 4000 |
      Select-Object LocalAddress, LocalPort, @{n='Process';e={(Get-Process -Id $_.OwningProcess).ProcessName}}

    $uninstall = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
                 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
                 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
    Get-ItemProperty $uninstall -ErrorAction SilentlyContinue |
      Where-Object DisplayName -match 'Ollama|LM Studio|GPT4All|Jan|AnythingLLM|ChatGPT|Claude|Copilot' |
      Select-Object DisplayName, DisplayVersion, Publisher

    Get-ChildItem C:\Users\*\.ollama\models, C:\Users\*\.cache\huggingface\hub -Directory -ErrorAction SilentlyContinue |
      Select-Object FullName, LastWriteTime

    # Which AI services has this host resolved recently? (DNS client cache)
    Get-DnsClientCache -ErrorAction SilentlyContinue |
      Where-Object Entry -match 'openai\.com|anthropic\.com|claude\.ai|generativelanguage\.googleapis\.com|mistral\.ai|openrouter\.ai|deepseek\.com|huggingface\.co' |
      Select-Object -Unique Entry
    ```

## Red view
There is no attack on a framework, but attackers and auditors look for the same gaps. Test only
systems you are responsible for — see [ethics & legal](../ethics-and-legal.md).

- **Shadow AI:** staff paste data into public AI services or run unregistered local models, so
  data leaves the network with no contract, logging or retention control (T1567 Exfiltration
  Over Web Service, when it is deliberate).
- **Unowned systems:** a pilot that became production with no owner, so nobody patches the model
  server or reviews its access.
- **No evidence:** controls that exist but leave no logs, so neither an incident responder nor an
  auditor can show what happened.
- **Untested claims:** "the model refuses harmful requests" written into a risk assessment that
  nobody has [red-teamed](red-teaming-ai-tools.md).

## Blue view
- **Artifacts:** the AI register, impact assessments, model cards and licences, the gateway's
  spend logs (which models are really used), proxy and DNS logs (which AI services are reached),
  red-team reports, AI literacy training records.
- **Detection:** AI API traffic that bypasses the gateway; models in use that are not in the
  register; register entries past their review date; high-risk systems without an impact
  assessment or human oversight.
- **Prevention / hardening:** route all AI traffic through the gateway and block direct egress
  to AI APIs; make "in the register" a precondition for a gateway key; review yearly and on every
  model or purpose change; give each system an owner who signs off on the controls.
- **D3FEND:** [Asset Inventory](https://d3fend.mitre.org/technique/d3f:AssetInventory/),
  [Software Inventory](https://d3fend.mitre.org/technique/d3f:SoftwareInventory/),
  [Outbound Traffic Filtering](https://d3fend.mitre.org/technique/d3f:OutboundTrafficFiltering/)

### Detection in practice
**Shadow AI at the web proxy.** A Sigma rule for direct calls to public AI APIs from anything
other than the gateway. Edit the host list and the gateway's address for your environment:

```yaml
title: Generative AI API Traffic Not Routed Through the Approved Gateway
id: 0b9c4e2a-6f1d-4c8e-9a57-3d2e8f41b6c0
status: experimental
description: >
  A client called a public generative-AI API directly instead of through the organisation's AI
  gateway. Direct calls skip the gateway's keys, budgets, logging and data-leak filters, and send
  data to a provider that may not be in the AI register ("shadow AI").
author: Cyber Cookbook
date: 2026-12-02
tags:
  - attack.exfiltration
  - attack.t1567
logsource:
  category: proxy
detection:
  selection:
    cs-host|endswith:
      - api.openai.com
      - api.anthropic.com
      - generativelanguage.googleapis.com
      - api.mistral.ai
      - api.cohere.com
      - api.groq.com
      - openrouter.ai
      - api.deepseek.com
      - api.together.xyz
  filter_gateway:
    src_ip:
      - 10.20.0.15   # the AI gateway's egress address
  condition: selection and not filter_gateway
falsepositives:
  - Teams with an approved exception that is recorded in the AI register
  - Developer tools that call a provider during an approved pilot
level: medium
```

**Gaps in the AI register.** A register is only useful if someone checks it. This script flags
missing fields, overdue reviews, high-risk systems without an impact assessment or oversight, and
models that the gateway has seen but that no entry covers:

```yaml
# ai_register.yaml - one entry per AI system in use (the inventory every framework starts from)
- id: AI-001
  name: SOC triage assistant
  owner: soc-lead@lab.local
  purpose: Summarise and score SIEM alerts for analysts
  models: [llama3.2]
  provider: self-hosted (Ollama via LiteLLM)
  data: [security-logs, internal]
  eu_ai_act: minimal               # prohibited | high | limited | minimal | gpai
  human_oversight: Analyst approves every verdict
  impact_assessment: 2026-09-14
  last_review: 2026-09-14
- id: AI-002
  name: CV screening helper
  owner: hr-ops@lab.local
  purpose: Rank job applicants
  models: [hosted-model-x]
  provider: Example AI Ltd
  data: [personal-data, special-category]
  eu_ai_act: high                  # Annex III point 4: employment
  human_oversight: ""
  last_review: 2025-06-01
```

```python
#!/usr/bin/env python3
"""check_register.py REGISTER.yaml [MODELS_SEEN.txt] - find gaps in an AI register.

MODELS_SEEN.txt is one model name per line, e.g. exported from the gateway:
  SELECT DISTINCT model_group FROM "LiteLLM_SpendLogs" WHERE "startTime" > NOW() - INTERVAL '30 days';
"""
import datetime as dt, sys, yaml

REQUIRED = ["id", "name", "owner", "purpose", "models", "provider", "data", "eu_ai_act", "last_review"]
TIERS = {"prohibited", "high", "limited", "minimal", "gpai"}
today = dt.date.today()
register = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))
findings = []

for s in register:
    sid = s.get("id", "?")
    for field in REQUIRED:
        if s.get(field) in (None, "", []):
            findings.append((sid, f"missing {field}"))
    tier = s.get("eu_ai_act")
    if tier not in TIERS:
        findings.append((sid, f"unknown EU AI Act tier {tier!r}"))
    if tier == "prohibited":
        findings.append((sid, "PROHIBITED practice: stop and escalate to legal"))
    if tier == "high":
        if not s.get("impact_assessment"):
            findings.append((sid, "high-risk without an impact assessment"))
        if not s.get("human_oversight"):
            findings.append((sid, "high-risk without documented human oversight"))
    last = s.get("last_review")
    if isinstance(last, dt.date) and (today - last).days > 365:
        findings.append((sid, f"review overdue ({(today - last).days} days)"))

if len(sys.argv) > 2:
    registered = {m for s in register for m in s.get("models", [])}
    for model in sorted({l.strip() for l in open(sys.argv[2]) if l.strip()} - registered):
        findings.append(("-", f"model {model!r} is in use but in no register entry (shadow AI?)"))

for sid, msg in findings:
    print(f"{sid:7} {msg}")
print(f"{len(register)} systems, {len(findings)} finding(s)")
sys.exit(1 if findings else 0)
```

## Lab it
1. **Lab:** the [AI lab](../lab/ai-lab.md) with Ollama, LiteLLM and Open WebUI running.
2. **Inventory:** run the Linux or Windows commands on the lab hosts. Every listener and model
   store you find becomes a register entry (or is removed).
3. **Register and classify:** write `ai_register.yaml` for the lab: the SOC triage assistant from
   [AI for security work](ai-for-security-work.md), the chat UI, and one invented HR use case.
   Decide the EU AI Act tier of each and map one control per NIST function.
4. **Find real usage:** export the models seen in the last 30 days from the gateway (the SQL is in
   the script's docstring) to `models_seen.txt`. Pull a model that is not in the register and
   use it once.
5. **Detect:** run the checker, then call an AI API directly from a lab VM and check that the
   Sigma rule fires in your SIEM (illustrative output):

    ```text
    $ python3 -I check_register.py ai_register.yaml models_seen.txt
    AI-002  high-risk without an impact assessment
    AI-002  high-risk without documented human oversight
    AI-002  review overdue (549 days)
    -       model 'qwen3-coder' is in use but in no register entry (shadow AI?)
    2 systems, 4 finding(s)
    ```

## Check yourself
1. How do NIST AI RMF, ISO/IEC 42001 and the EU AI Act differ in nature (guidance, standard, law)?
2. Name the four AI RMF functions and one security activity that belongs to each.
3. Which EU AI Act tier would a CV-ranking tool fall into, and which articles then apply to it?
4. Why is an AI register the first control in every framework, and how can you check it against reality?
5. Which controls from this section would you show an auditor as evidence for Art. 12 and Art. 14?

## Go deeper
- [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework) and the [AI 600-1 Generative AI Profile](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf)
- [EU AI Act — Commission overview](https://digital-strategy.ec.europa.eu/en/policies/regulatory-framework-ai) — tiers and the current application dates
- ISO/IEC 42001:2023 is a paid standard; the [ISO page](https://www.iso.org/standard/42001) summarises its scope
- [Compliance & product security: CSF, CRA, SSDLC](../40-blue-team/compliance-standards.md) — the same governance discipline for non-AI systems and products
