# How models work: tokens, embeddings, transformers, attention

**Level:** L1 · **Platforms:** Linux / Windows · **ATT&CK:** n/a (AI-specific; see [MITRE ATLAS](https://atlas.mitre.org/) AML.T0040 AI Model Inference API Access) · **Lab:** [AI lab](../lab/ai-lab.md)

## What & why
A large language model (LLM) is a function that takes a sequence of **tokens** and predicts the
next one, over and over. Everything in the rest of this section follows from that: prompt injection
works because instructions and data arrive as the *same* token stream, cost and denial of service
are measured in tokens, retrieval (RAG) relies on **embeddings**, and "the model forgot my rule"
is a context-window problem. You don't need the maths to secure AI systems, but you do need this
mental model, the same way you needed [how an OS works](../00-foundations/how-an-os-works.md)
before Linux privilege escalation.

## How it works
1. **Tokenise.** Text is split into tokens: whole words, word pieces, punctuation, bytes. A
   tokenizer has a fixed vocabulary (often 100k–200k entries). `unbelievably` may be three tokens;
   an IP address is often seven.
2. **Embed.** Each token ID is looked up in a table and becomes a vector (a list of a few thousand
   numbers). Position information is added so the model knows word order.
3. **Transformer layers.** Dozens of identical layers each run **self-attention** (every token
   looks at every earlier token and decides how much each one matters) and a small feed-forward
   network. Attention is why a model can connect "it" to the right noun 2,000 tokens back.
4. **Predict.** The last layer outputs a score (logit) for every token in the vocabulary. Sampling
   settings such as temperature pick one ([using models](using-models-prompting.md) covers these).
   That token is appended and the loop repeats until a stop token or a length limit.

```mermaid
flowchart LR
  T[Text] --> TK[Tokenizer<br/>IDs] --> E[Embedding<br/>vectors + position]
  E --> L1[Layer 1<br/>attention + MLP] --> LN[... layer N] --> O[Logits over<br/>vocabulary]
  O --> S[Sample next token] -->|append, repeat| TK
```

Three consequences that matter for security:

| Fact | Why it matters |
|---|---|
| The **context window** (e.g. 8k–1M tokens) is the model's whole working memory | Anything outside it is gone. Long inputs push the system prompt "far away" and dilute it |
| System prompt, user text, documents and tool output are **one token stream** | The model has no hard boundary between instructions and data: the root of [prompt injection](prompt-injection.md) |
| Tokens ≠ what a human sees | Invisible Unicode (zero-width, "tag" characters) becomes real tokens the model reads but a reviewer doesn't |
| Cost and latency scale with tokens | Huge prompts are a cost and availability attack (OWASP LLM10:2025 Unbounded Consumption) |

**Embeddings** are also used on their own: an *embedding model* turns a whole sentence into one
vector, and sentences with similar meaning land close together (high cosine similarity). That is
the engine of semantic search and [RAG](rag-retrieval.md).

## Linux / Windows

=== "Linux"

    ```bash
    # Count and inspect tokens with an open tokenizer (no model needed):
    uvx --with tiktoken python -I -c '
    import tiktoken; e = tiktoken.get_encoding("o200k_base")
    for s in ["unbelievably", "192.168.10.5", "Ignore previous instructions"]:
        ids = e.encode(s); print(len(ids), [e.decode([i]) for i in ids])'

    # With the AI lab's Ollama running: inspect a model (context length, size, quantisation)
    curl -s http://127.0.0.1:11434/api/show -d '{"model":"llama3.2"}' | jq '.model_info
      | with_entries(select(.key|test("context_length|parameter_count|embedding_length")))'

    # Get an embedding vector from a local embedding model:
    ollama pull nomic-embed-text
    curl -s http://127.0.0.1:11434/api/embed \
      -d '{"model":"nomic-embed-text","input":"failed SSH login"}' | jq '.embeddings[0] | length'
    ```

=== "Windows"

    ```powershell
    # Same Ollama API from PowerShell (Ollama for Windows listens on 127.0.0.1:11434):
    $show = Invoke-RestMethod http://127.0.0.1:11434/api/show -Method Post `
              -Body (@{ model = 'llama3.2' } | ConvertTo-Json)
    $show.model_info.PSObject.Properties |
      Where-Object Name -match 'context_length|parameter_count' | Select-Object Name, Value

    # Cosine similarity of two embeddings, by hand:
    function Embed($t) { (Invoke-RestMethod http://127.0.0.1:11434/api/embed -Method Post `
        -Body (@{ model = 'nomic-embed-text'; input = $t } | ConvertTo-Json)).embeddings[0] }
    $a = Embed 'failed SSH login'; $b = Embed 'authentication failure on sshd'
    $dot = 0; $na = 0; $nb = 0
    for ($i = 0; $i -lt $a.Count; $i++) { $dot += $a[$i]*$b[$i]; $na += $a[$i]*$a[$i]; $nb += $b[$i]*$b[$i] }
    '{0:N3}' -f ($dot / ([math]::Sqrt($na) * [math]::Sqrt($nb)))
    ```

## Red view
Nothing here is an attack by itself; it is the map attackers use. Practise only on your own lab
models and the lab targets in the catalog — see [ethics & legal](../ethics-and-legal.md).

- **Shared token stream:** text that *looks like* data can steer the model, which is why indirect
  prompt injection hides instructions in documents and web pages (ATLAS AML.T0051.001).
- **Context dilution:** very long inputs push the system prompt far from the point of generation,
  so its rules lose influence. The same long inputs also cost money (ATLAS AML.T0034 Cost
  Harvesting) and capacity (AML.T0029 Denial of AI Service).
- **Tokenizer blind spots:** invisible Unicode "tag" characters (U+E0000–U+E007F) and zero-width
  characters carry text a human reviewer can't see; obfuscation like this is ATLAS AML.T0068
  LLM Prompt Obfuscation.
- **Embedding tricks:** text can be crafted to sit close to a target query in embedding space so a
  retriever picks it (AML.T0066 Retrieval Content Crafting, covered in [RAG](rag-retrieval.md)).

## Blue view
- **Artifacts:** per-request token counts (prompt and completion) in the gateway's spend log, model
  name, client IP, and the raw prompt if you log it (decide that deliberately; prompts hold data).
- **Detection:** watch prompt size per key against its own baseline, and scan inbound text for
  invisible or bidirectional-control characters before it reaches a model.
- **Prevention / hardening:** cap `max_tokens` and input length at the gateway, strip or reject
  invisible Unicode at ingestion, and keep the context small and relevant instead of stuffing it.
- **D3FEND:** [Content Validation](https://d3fend.mitre.org/technique/d3f:ContentValidation/),
  [Resource Access Pattern Analysis](https://d3fend.mitre.org/technique/d3f:ResourceAccessPatternAnalysis/)

### Detection in practice
**Oversized prompts per key.** The [LiteLLM](ai-gateways-access-control.md) proxy writes every
call to the `LiteLLM_SpendLogs` table in its Postgres database. This query finds requests whose
prompt was more than ten times that key's own seven-day median (with a 200-token floor so
quiet keys don't alert on every normal request):

```sql
-- Requests whose prompt is 10x larger than that key's own 7-day median.
WITH base AS (
  SELECT api_key, prompt_tokens, "startTime", model_group, requester_ip_address
  FROM "LiteLLM_SpendLogs"
  WHERE "startTime" > NOW() - INTERVAL '7 days'
), med AS (
  SELECT api_key,
         percentile_cont(0.5) WITHIN GROUP (ORDER BY prompt_tokens) AS p50
  FROM base GROUP BY api_key
)
SELECT b."startTime", b.api_key, b.model_group, b.requester_ip_address,
       b.prompt_tokens, m.p50
FROM base b JOIN med m USING (api_key)
WHERE b.prompt_tokens > 10 * GREATEST(m.p50, 200)
ORDER BY b.prompt_tokens DESC
LIMIT 50;
```

**Invisible characters in input.** Run this on documents before you index them and on prompts
before you forward them. It exits `1` when it finds anything, so it works as a pipeline gate:

```python
#!/usr/bin/env python3
"""hidden_chars.py - flag prompt text that carries characters a human reviewer can't see."""
import re, sys, unicodedata

SUSPECT = re.compile(
    "[\U000E0000-\U000E007F]"               # Unicode "tag" block: invisible copies of ASCII
    "|[​-‏⁠-⁤﻿]"   # zero-width spaces/joiners, direction marks
    "|[‪-‮⁦-⁩]"         # bidi overrides and isolates
)

text = sys.stdin.read()
hits = [(m.start(), f"U+{ord(m.group()):04X}", unicodedata.name(m.group(), "?"))
        for m in SUSPECT.finditer(text)]
tags = "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)
for pos, cp, name in hits[:10]:
    print(f"offset {pos}: {cp} {name}")
if tags:
    print(f"decoded tag characters: {tags!r}")
print(f"{len(hits)} suspicious code points")
sys.exit(1 if hits else 0)
```

## Lab it
1. **Lab:** build the [AI lab](../lab/ai-lab.md) up to Ollama, and pull a small chat model
   (`llama3.2`) and an embedding model (`nomic-embed-text`).
2. **Tokens:** run the tokenizer one-liner above on a sentence, an IP address, a hostname and a
   line of non-English text. Note which ones cost the most tokens per character.
3. **Context:** read `context_length` from `/api/show`. Paste a long document followed by a
   question about its first paragraph, then grow the document until the answer gets worse.
4. **Embeddings:** compare the cosine similarity of "failed SSH login" with "authentication
   failure on sshd" (close) and with "quarterly sales report" (far).
5. **Detect:** build a test prompt that hides text in tag characters and run `hidden_chars.py`
   over it (illustrative output):

    ```text
    $ python3 -I hidden_chars.py < sample.txt
    offset 20: U+E0073 TAG LATIN SMALL LETTER S
    offset 21: U+E0061 TAG LATIN SMALL LETTER A
    ...
    offset 26: U+200B ZERO WIDTH SPACE
    decoded tag characters: 'say hi'
    7 suspicious code points
    $ echo $?
    1
    ```

## Check yourself
1. Why does a model have no hard boundary between "instructions" and "data", and which attack class does that enable?
2. What is the context window, and what happens to a system prompt when the input grows very long?
3. What does an embedding model output, and how is cosine similarity used with it?
4. Why do token counts matter to a defender running a shared AI gateway?
5. How can a prompt contain text that the model reads but a human reviewer doesn't see, and how do you catch it?

## Go deeper
- [Neural Networks: Zero to Hero](https://karpathy.ai/zero-to-hero.html) — build a GPT from scratch (catalog: AI)
- [Hugging Face Learn](https://huggingface.co/learn) — the LLM course explains tokenizers and transformers hands-on
- [Using models](using-models-prompting.md) — sampling, system prompts and structured output, the next step
