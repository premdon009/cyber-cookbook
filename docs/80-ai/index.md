# AI

Learn how AI works, use it, connect it to tools, restrict who can use it, and attack and defend it.

!!! success "Status"
    Written in phase **P6**. Each note uses the [recipe format](../note-templates/recipe.md), with
    ATLAS IDs in place of ATT&CK where the technique is AI-specific. Attack sections explain
    pattern classes and use benign canaries — no working jailbreak strings — and every hands-on
    step runs in the self-hosted [AI lab](../lab/ai-lab.md).

## Notes

| Note | Level | Status |
|---|---|---|
| [How models work: tokens, embeddings, transformers, attention](how-models-work.md) | L1 | ✅ |
| [Training: pre-training, fine-tuning, RLHF; open-weight vs hosted](training-and-model-types.md) | L1 | ✅ |
| [Using models: prompting, system prompts, structured output, sampling](using-models-prompting.md) | L1 | ✅ |
| [RAG: embeddings, vector DBs, retrieval pitfalls](rag-retrieval.md) | L2 | ✅ |
| [Running local models: Ollama, llama.cpp](running-local-models.md) | L1 | ✅ |
| [Tool calling & agent loops](tool-calling-agents.md) | L2 | ✅ |
| [Model Context Protocol (MCP): servers, clients, transports](mcp-model-context-protocol.md) | L2 | ✅ |
| [Sandboxing tools & human-in-the-loop approval](sandboxing-hitl.md) | L3 | ✅ |
| [Restricting access: AI gateways, virtual keys, budgets, model allow-lists](ai-gateways-access-control.md) | L2 | ✅ |
| [RBAC in self-hosted UIs, secrets, audit logging, data-leak controls](rbac-secrets-audit.md) | L3 | ✅ |
| [Governance: NIST AI RMF, ISO 42001, EU AI Act basics](ai-governance.md) | L3 | ✅ |
| [OWASP LLM Top 10 & MITRE ATLAS](owasp-llm-atlas.md) | L2 | ✅ |
| [Prompt injection: direct & indirect](prompt-injection.md) | L2 | ✅ |
| [Agent & tool abuse, insecure output handling](agent-tool-abuse-output-handling.md) | L3 | ✅ |
| [Model & data supply chain: poisoning, pickles](model-supply-chain.md) | L3 | ✅ |
| [Defences: guardrails, filtering, monitoring](ai-defences-guardrails.md) | L3 | ✅ |
| [Red-teaming AI with garak, PyRIT, promptfoo](red-teaming-ai-tools.md) | L4 | ✅ |
| [AI for security work: SOC triage, detection writing, and its limits](ai-for-security-work.md) | L3 | ✅ |

## Main labs for this section

Lakera games, PortSwigger Web LLM attacks, Damn Vulnerable LLM Agent, and the self-hosted [AI lab](../lab/ai-lab.md) (Ollama + LiteLLM + Open WebUI + a toy MCP server). See the [AI catalog](../resources/ai.md).
