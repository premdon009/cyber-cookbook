# OWASP LLM Top 10, Agentic Top 10 & MITRE ATLAS

**Level:** L2 · **Platforms:** Linux / Windows · **ATT&CK:** n/a (AI-specific; this note maps the AI frameworks themselves: [MITRE ATLAS](https://atlas.mitre.org/) tactics AML.TA0000–AML.TA0015, OWASP LLM01–LLM10 and ASI01–ASI10) · **Lab:** [AI lab](../lab/ai-lab.md)

## What & why
The earlier notes in this section each cite a few ATLAS IDs and OWASP risks. This note shows how
the frameworks fit together, so you can use them as working tools:

- **OWASP Top 10 for LLM Applications (2025)** is a list of the risks that matter most for apps
  built on an LLM. Use it for design reviews, threat models and test plans.
- **OWASP Top 10 for Agentic Applications (2026)**, released in December 2025, covers what changes
  when the model can plan and act: tools, memory, identities and multi-agent systems.
- **MITRE ATLAS** is the AI counterpart of ATT&CK. It lists adversary tactics and techniques
  against AI systems, real-world case studies, and mitigations. Its IDs look like `AML.T0051.001`.
  Use it for detection coverage, threat-intel tagging and red-team planning, the same way you use
  [ATT&CK Navigator](../50-purple-team/attack-navigator-coverage.md).

Rule of thumb: OWASP answers *"what can go wrong in what we are building?"*; ATLAS answers *"what
does an attacker do, step by step, and which steps can we see?"*.

## How it works

```mermaid
flowchart LR
  subgraph Build["Design & test (OWASP)"]
    L[LLM Top 10 2025<br/>LLM01–LLM10] --> TM[Threat model<br/>+ test plan]
    A[Agentic Top 10 2026<br/>ASI01–ASI10] --> TM
  end
  subgraph Operate["Detect & respond (ATLAS)"]
    T[ATLAS tactics<br/>AML.TA00xx] --> TE[Techniques<br/>AML.Txxxx.yyy] --> D[Your detections<br/>tagged with IDs]
    CS[Case studies<br/>AML.CSxxxx] --> TE
    M[Mitigations<br/>AML.Mxxxx] --> TE
  end
  TM -->|each risk maps to<br/>techniques| TE
  D --> C[Coverage report<br/>+ Navigator layer]
```

**ATLAS** (release 2026.11 at the time of writing) has 16 tactics, 235 techniques and
sub-techniques, 44 mitigations and 85 case studies. Besides AI-specific tactics such as *AI Model
Access* and *AI Attack Adaptation*, it reuses ATT&CK's tactics (Reconnaissance through Impact).
Where a technique is the same as an ATT&CK one, ATLAS records the ATT&CK ID. Each technique has a
**maturity**: *Feasible* (shown in research), *Demonstrated* (shown against a real system in a
test) or *Realized* (seen in the wild). Use maturity to rank gaps. The data is published as YAML
at [mitre-atlas/atlas-data](https://github.com/mitre-atlas/atlas-data). Use the `dist/v6/` files;
the older `dist/ATLAS.yaml` is deprecated. The website is a single-page app, so this cookbook
writes ATLAS IDs as plain text rather than deep links.

**How the lists map** (this cookbook's mapping, not an official crosswalk):

| OWASP LLM Top 10 2025 | ATLAS techniques | Cookbook note |
|---|---|---|
| LLM01 Prompt Injection | AML.T0051 LLM Prompt Injection (.000 Direct, .001 Indirect), AML.T0054 LLM Jailbreak | [Prompt injection](prompt-injection.md) |
| LLM02 Sensitive Information Disclosure | AML.T0024 Exfiltration via AI Inference API, AML.T0085 Data from AI Services | [RBAC & audit](rbac-secrets-audit.md), [RAG](rag-retrieval.md) |
| LLM03 Supply Chain | AML.T0010 Supply Chain Compromise, AML.T0109 AI Supply Chain Rug Pull | [Supply chain](model-supply-chain.md) |
| LLM04 Data and Model Poisoning | AML.T0020 Training Data Poisoning, AML.T0018 Manipulate AI Model Artifact | [Training](training-and-model-types.md) |
| LLM05 Improper Output Handling | AML.T0077 LLM Response Rendering, AML.T0050 Command and Scripting Interpreter | [Agent & tool abuse](agent-tool-abuse-output-handling.md) |
| LLM06 Excessive Agency | AML.T0053 AI Agent Tool Invocation, AML.T0101 Data Destruction via AI Agent Tool Invocation | [Tool calling](tool-calling-agents.md) |
| LLM07 System Prompt Leakage | AML.T0069.002 System Prompt, AML.T0085.003 System Instructions | [Using models](using-models-prompting.md) |
| LLM08 Vector and Embedding Weaknesses | AML.T0066 Retrieval Content Crafting, AML.T0070 RAG Poisoning | [RAG](rag-retrieval.md) |
| LLM09 Misinformation | AML.T0062 Discover LLM Hallucinations, AML.T0060 Publish Hallucinated Entities | [AI for security work](ai-for-security-work.md) |
| LLM10 Unbounded Consumption | AML.T0034 Cost Harvesting, AML.T0029 Denial of AI Service | [AI gateways](ai-gateways-access-control.md) |

| OWASP Agentic Top 10 2026 | ATLAS techniques | Cookbook note |
|---|---|---|
| ASI01 Agent Goal Hijack | AML.T0051, AML.T0080 AI Agent Context Poisoning | [Prompt injection](prompt-injection.md) |
| ASI02 Tool Misuse and Exploitation | AML.T0053, AML.T0086 Exfiltration via AI Agent Tool Invocation | [Agent & tool abuse](agent-tool-abuse-output-handling.md) |
| ASI03 Identity and Privilege Abuse | AML.T0012 Valid Accounts, AML.T0083 Credentials from AI Agent Configuration, AML.T0098 AI Agent Tool Credential Harvesting | [RBAC & audit](rbac-secrets-audit.md) |
| ASI04 Agentic Supply Chain Vulnerabilities | AML.T0110 AI Agent Tool Poisoning, AML.T0109, AML.T0010.005 AI Agent Tool | [MCP](mcp-model-context-protocol.md) |
| ASI05 Unexpected Code Execution | AML.T0050, AML.T0105 Escape to Host | [Sandboxing & HITL](sandboxing-hitl.md) |
| ASI06 Memory & Context Poisoning | AML.T0080.000 Memory, AML.T0070 | [RAG](rag-retrieval.md) |
| ASI07 Insecure Inter-Agent Communication | AML.T0118 Autonomous AI Agent Communication | [Tool calling](tool-calling-agents.md) |
| ASI08 Cascading Failures | AML.T0034.002 Agentic Resource Consumption, AML.T0029 | [AI gateways](ai-gateways-access-control.md) |
| ASI09 Human-Agent Trust Exploitation | AML.T0067.002 Action Summaries, AML.T0067.003 Recommended Actions | [Sandboxing & HITL](sandboxing-hitl.md) |
| ASI10 Rogue Agents | AML.T0103 Deploy AI Agent, AML.T0081 Modify AI Agent Configuration | [Defences](ai-defences-guardrails.md) |

!!! note "IDs move"
    ATLAS, like ATT&CK, renames and retires IDs between releases (for example, AML.T0056 and
    AML.T0057 are not in release 2026.11). Pin the release you mapped against and re-check your
    tags when a new one ships. The stale-ID checks below do that.

## Linux / Windows

=== "Linux"

    ```bash
    # Get the current ATLAS release (the v6 YAML; the older dist/ATLAS.yaml is deprecated):
    base=https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6
    v=$(curl -s $base/ATLAS-latest.yaml)          # prints the current file name, e.g. ATLAS-2026.11.yaml
    curl -sO "$base/$v"

    # What is in it?
    uvx --with pyyaml python -I -c 'import yaml, sys; d = yaml.safe_load(open(sys.argv[1]))
    print(d["collection"]["version"], len(d["techniques"]), "techniques,", len(d["tactics"]), "tactics,",
          len(d["case-studies"]), "case studies,", len(d["mitigations"]), "mitigations")' "$v"

    # Look up a technique, then the mitigations ATLAS links to it (or to its parent):
    grep -m1 -A1 '^  AML.T0051.001:' "$v"
    uvx --with pyyaml python -I -c 'import yaml, sys; d = yaml.safe_load(open(sys.argv[1])); t = sys.argv[2]
    for m, rels in d["relationships"].items():
        for r in rels.get("mitigates", []):
            if r["target"] in (t, t.rsplit(".", 1)[0]): print(m, d["mitigations"][m]["name"], "->", r["target"])
    ' "$v" AML.T0051.001
    ```

=== "Windows"

    ```powershell
    # Which ATLAS IDs cited in my detection repo no longer exist in the current ATLAS release?
    $atlas = 'ATLAS-2026.11.yaml'          # from github.com/mitre-atlas/atlas-data, dist/v6/
    $repo  = '.\detections'                # Sigma rules, scripts, playbooks...

    # Technique IDs are the two-space-indented keys under "techniques:" in the v6 YAML.
    $valid = @{}
    Select-String -Path $atlas -Pattern '^  (AML\.T\d{4}(\.\d{3})?):\s*$' |
      ForEach-Object { $valid[$_.Matches[0].Groups[1].Value] = $true }
    "{0} technique IDs in {1}" -f $valid.Count, $atlas

    Get-ChildItem $repo -Recurse -File |
      Select-String -Pattern 'AML\.T\d{4}(\.\d{3})?' -AllMatches |
      ForEach-Object { foreach ($m in $_.Matches) {
          [pscustomobject]@{ Id = $m.Value; File = $_.Filename; Line = $_.LineNumber } } } |
      Where-Object { -not $valid.ContainsKey($_.Id) } |
      Sort-Object Id, File | Format-Table -AutoSize
    ```

    `Select-String` is enough here because the v6 YAML puts each technique ID on its own line as a
    two-space-indented key. For anything deeper (relationships, case studies), run the Python
    scripts below with `py -m pip install pyyaml` and `py atlas_coverage.py ...`.

## Red view
On lab targets only (your own [AI lab](../lab/ai-lab.md), Gandalf, PortSwigger's LLM labs, Damn
Vulnerable LLM Agent) — see [ethics & legal](../ethics-and-legal.md).

- **Plan the test from OWASP.** For each Top 10 item that applies to the target (a RAG chatbot
  rarely needs ASI07), write one or more test cases. That keeps an AI assessment from turning into
  an afternoon of jailbreak attempts.
- **Report in ATLAS.** Tag each finding with the technique it shows (e.g. AML.T0051.001 Indirect
  prompt injection leading to AML.T0077 LLM Response Rendering for exfiltration). The defenders can
  then check each step against their coverage.
- **Borrow real attack chains.** ATLAS case studies are worked kill chains. *AML.CS0020* (Bing Chat
  "Data Pirate") and *AML.CS0059* (EchoLeak, zero-click prompt injection against Microsoft 365
  Copilot) show how indirect injection, poisoned retrieval and rendered links combine. Replay the
  *pattern* on your own lab app, not on the product.
- The tools that automate this, garak, PyRIT and promptfoo, are in
  [red-teaming AI](red-teaming-ai-tools.md). promptfoo has `owasp:llm`, `owasp:agentic` and
  `mitre:atlas` presets that pick tests by framework.

## Blue view
- **Artifacts:** your detection inventory (rules, scripts, queries) tagged with ATLAS IDs, the
  ATLAS release you mapped against, a Navigator layer, and the application's threat model tagged
  with OWASP IDs.
- **Detection:** measure coverage per tactic, then rank the gaps: *Realized* techniques first,
  then the ones in case studies that look like your system. Replay a case study step by step and
  mark which steps your logs would have shown.
- **Prevention / hardening:** ATLAS mitigations (`AML.Mxxxx`) are linked to the techniques they
  address. AML.M0024 *AI Telemetry Logging and Monitoring* is the one that makes the rest
  measurable. OWASP gives a concrete prevention checklist for each risk.
- **D3FEND:** [Asset Inventory](https://d3fend.mitre.org/technique/d3f:AssetInventory/) (you can't
  map what you haven't found; see [governance](ai-governance.md)),
  [Content Validation](https://d3fend.mitre.org/technique/d3f:ContentValidation/)

### Detection in practice
**Coverage report.** Keep an inventory of the detections you actually run, each tagged with the
ATLAS IDs it gives you visibility of. This one lists the detections from the earlier notes in this
section:

```yaml
# One entry per detection you actually run. atlas: the ATLAS IDs it gives you visibility of.
- name: hidden_chars.py
  note: how-models-work
  atlas: [AML.T0068]
- name: oversized_prompts.sql
  note: how-models-work
  atlas: [AML.T0034.001, AML.T0029]
- name: leak_check.py
  note: using-models-prompting
  atlas: [AML.T0069.002, AML.T0085.003]
- name: verify_ollama_blobs.py
  note: training-and-model-types
  atlas: [AML.T0018]
- name: ollama_access_log.py
  note: running-local-models
  atlas: [AML.T0040, AML.T0049]
- name: rag_acl_violation.jq
  note: rag-retrieval
  atlas: [AML.T0085.000]
- name: ingest_gate.py
  note: rag-retrieval
  atlas: [AML.T0070, AML.T0071, AML.T0051.001]
- name: risky_tool_calls.jq
  note: tool-calling-agents
  atlas: [AML.T0053, AML.T0086, AML.T0101]
- name: mcp_pin.py
  note: mcp-model-context-protocol
  atlas: [AML.T0110, AML.T0109]
- name: agent_shell.yml
  note: sandboxing-hitl
  atlas: [AML.T0050]
- name: auth_fail.awk
  note: ai-gateways-access-control
  atlas: [AML.T0055, AML.T0034]
- name: admin_actions.jq
  note: rbac-secrets-audit
  atlas: [AML.T0012]
```

The script reads the ATLAS v6 YAML and the inventory, prints coverage per tactic, lists gaps,
walks a case study step by step, and writes an ATLAS Navigator layer
(`mitre-atlas.github.io/atlas-navigator`). It exits `1` if the inventory cites an ID that isn't
in the release, so it can run in CI next to `sigma check`:

```python
#!/usr/bin/env python3
"""atlas_coverage.py ATLAS.yaml detections.yaml [--gaps TACTIC] [--case AML.CSxxxx] [--layer out.json]

Coverage of MITRE ATLAS (v6 data, e.g. ATLAS-2026.11.yaml) by your detection inventory.
A technique counts as covered if it, or any of its sub-techniques, is listed in the inventory.
"""
import argparse, json, sys
from collections import defaultdict
import yaml

ap = argparse.ArgumentParser()
ap.add_argument("atlas"); ap.add_argument("inventory")
ap.add_argument("--gaps", help="list uncovered techniques for this tactic (name or ID)")
ap.add_argument("--case", help="walk a case study's steps and mark which ones you would see")
ap.add_argument("--layer", help="write an ATLAS Navigator layer to this file")
a = ap.parse_args()

atlas = yaml.safe_load(open(a.atlas, encoding="utf-8"))
tech, tactics, rel = atlas["techniques"], atlas["tactics"], atlas["relationships"]
parent = lambda t: t.split(".")[0] + "." + t.split(".")[1]       # AML.T0051.001 -> AML.T0051

# Top-level techniques per tactic, from the "achieves" relationships.
by_tactic = defaultdict(set)
for tid in tech:
    if tid.count(".") == 1:
        for r in rel.get(tid, {}).get("achieves", []):
            by_tactic[r["target"]].add(tid)

inventory = yaml.safe_load(open(a.inventory, encoding="utf-8"))
seen, unknown = defaultdict(list), []
for det in inventory:
    for tid in det.get("atlas", []):
        if tid not in tech:
            unknown.append((tid, det["name"]))        # typo, or retired in this release
        else:
            seen[tid].append(det["name"])
covered = {parent(t) for t in seen}

print(f"ATLAS {atlas['collection']['version']}: {len(inventory)} detections, "
      f"{len(covered)} of {sum(1 for t in tech if t.count('.') == 1)} techniques covered\n")
print(f"{'TACTIC':38} {'COVERED':>8}")
for ta in sorted(tactics):
    have = by_tactic[ta] & covered
    bar = "#" * len(have) + "." * (len(by_tactic[ta]) - len(have))
    print(f"{ta + ' ' + tactics[ta]['name']:38} {len(have):>3}/{len(by_tactic[ta]):<4} {bar}")

if a.gaps:
    ta = next((k for k, v in tactics.items() if a.gaps in (k, v["name"])), None)
    if not ta:
        sys.exit(f"unknown tactic: {a.gaps}")
    print(f"\nUncovered in {tactics[ta]['name']}:")
    for tid in sorted(by_tactic[ta] - covered):
        print(f"  {tid:12} {tech[tid]['name']}  [{tech[tid].get('maturity', '?')}]")

if a.case:
    steps = sorted(rel.get(a.case, {}).get("employs", []), key=lambda r: r["step-id"])
    if not steps:
        sys.exit(f"unknown case study: {a.case}")
    print(f"\n{a.case} {atlas['case-studies'][a.case]['name']}")
    for r in steps:
        t = r["target"]
        hit = "SEEN  " if t in seen or parent(t) in seen else "BLIND "
        print(f"  {r['step-id']} {hit}{t:15} {tech[t]['name']:40} ({tactics[r['tactic']]['name']})")

for tid, det in unknown:
    print(f"UNKNOWN  {tid} in '{det}': not in ATLAS {atlas['collection']['version']}")

if a.layer:
    json.dump({"name": "Detection coverage", "domain": "atlas-atlas",
               "versions": {"layer": "4.5"},
               "techniques": [{"techniqueID": t, "score": len(d), "comment": ", ".join(d)}
                              for t, d in sorted(seen.items())],
               "gradient": {"colors": ["#ffffff", "#66b1ff"], "minValue": 0, "maxValue": 3}},
              open(a.layer, "w"), indent=1)
sys.exit(1 if unknown else 0)
```

## Lab it
1. **Lab:** any machine with `uv`. The [AI lab](../lab/ai-lab.md) isn't needed for this note.
   Download the current ATLAS YAML with the Linux tab commands.
2. **Map your app:** take the lab's Open WebUI + LiteLLM + RAG setup. For each OWASP LLM and
   Agentic item, write one line: applies or not, and why. Keep the ones that apply as your test plan.
3. **Measure:** save the inventory above as `detections.yaml` and run
   `uvx --with pyyaml python -I atlas_coverage.py ATLAS-2026.11.yaml detections.yaml --gaps Execution --layer layer.json`.
   Open `layer.json` in the ATLAS Navigator (*Open Existing Layer → Upload from local*).
4. **Replay a case study:** run it again with `--case AML.CS0059` (EchoLeak). Which steps would
   you have seen?
5. **Catch a stale ID:** add a detection tagged `AML.T0056` to the inventory and run the script and
   `stale_ids.ps1` (illustrative output):

    ```text
    $ uvx --with pyyaml python -I atlas_coverage.py ATLAS-2026.11.yaml detections.yaml | head -4
    ATLAS 2026.11: 13 detections, 19 of 137 techniques covered

    TACTIC                                  COVERED
    AML.TA0000 AI Model Access               1/4    #...
    $ uvx --with pyyaml python -I atlas_coverage.py ATLAS-2026.11.yaml detections.yaml | tail -1
    UNKNOWN  AML.T0056 in 'old_rule.yml': not in ATLAS 2026.11
    PS> .\stale_ids.ps1
    235 technique IDs in ATLAS-2026.11.yaml

    Id        File         Line
    --        ----         ----
    AML.T0056 old_rule.yml    2
    ```

## Check yourself
1. When would you reach for the OWASP LLM Top 10, and when for MITRE ATLAS?
2. What does the Agentic Top 10 add that the LLM Top 10 doesn't cover well? Name two items.
3. What do ATLAS maturity levels mean, and how would you use them to rank coverage gaps?
4. Why does counting "techniques covered" overstate how well you would see a real attack, and how does replaying a case study help?
5. Why pin the ATLAS release you mapped against, and how do you catch IDs that have since been retired?

## Go deeper
- [OWASP GenAI Security Project](https://genai.owasp.org/) — the [LLM Top 10 2025](https://genai.owasp.org/llm-top-10/) and the [Agentic Top 10 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/), each with mitigations (catalog: AI)
- [MITRE ATLAS](https://atlas.mitre.org/) — matrix, case studies and mitigations; data at [mitre-atlas/atlas-data](https://github.com/mitre-atlas/atlas-data) (catalog: AI)
- [ATT&CK Navigator coverage](../50-purple-team/attack-navigator-coverage.md) — the same coverage method for ATT&CK
- [Prompt injection](prompt-injection.md) — LLM01 / AML.T0051 in depth
