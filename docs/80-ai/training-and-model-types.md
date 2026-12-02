# Training: pre-training, fine-tuning, RLHF; open-weight vs hosted

**Level:** L1 · **Platforms:** Linux / Windows · **ATT&CK:** n/a (AI-specific; [MITRE ATLAS](https://atlas.mitre.org/) AML.T0020 Training Data Poisoning, AML.T0018 Manipulate AI Model Artifact) · **Lab:** [AI lab](../lab/ai-lab.md)

## What & why
A chat model is built in stages, and each stage is a place where behaviour, and risk, gets baked
in. **Pre-training** gives it knowledge, **fine-tuning** gives it a job, and **preference tuning**
(RLHF and its successors) gives it manners and safety limits. Then you choose how to run it:
**hosted** behind a provider's API, or **open-weight** files on your own hardware. That choice
decides who sees your data, who patches the model, and who is responsible when it misbehaves. You
need this picture before [running local models](running-local-models.md) or judging the
[model supply chain](model-supply-chain.md).

## How it works

```mermaid
flowchart LR
  D[Web-scale text<br/>+ code] -->|pre-training:<br/>predict next token| B[Base model]
  B -->|supervised fine-tuning<br/>instruction/answer pairs| I[Instruct model]
  I -->|preference tuning<br/>RLHF / DPO| C[Chat model<br/>with safety behaviour]
  C -->|optional: LoRA / fine-tune<br/>on your data| F[Your variant]
  C --> H[Hosted API]
  C --> W[Open weights<br/>GGUF / safetensors]
```

| Stage | What happens | What it gives | Security angle |
|---|---|---|---|
| Pre-training | Next-token prediction over trillions of tokens | Knowledge, language, code | Poisoned or scraped data is baked in; knowledge has a **cut-off date** |
| Supervised fine-tuning (SFT) | Train on curated instruction → answer pairs | Follows instructions, chat format | Small, targeted data can plant a **backdoor trigger** |
| Preference tuning (RLHF, DPO) | Humans (or a reward model) rank answers; the model is nudged toward preferred ones | Helpfulness, refusals, tone | Safety is *learned behaviour*, not a filter. It can be eroded by further fine-tuning |
| Your fine-tune / LoRA adapter | Train a small adapter on your data | Domain style, formats | Your data now lives in the weights; it can leak back out |
| Quantisation | Store weights in 4–8 bits instead of 16 | Fits on a laptop GPU | Slight quality loss; changes the file you must verify |

**Open-weight vs hosted:**

| | Hosted API | Open-weight, self-hosted |
|---|---|---|
| Data | Leaves your network; read the provider's retention and training terms | Stays on your hardware |
| Patching and safety tuning | Provider updates silently | Frozen until *you* pull a new version |
| Control | System prompt and settings only | Full: fine-tune, quantise, inspect |
| Integrity | Trust the provider | Verify the files yourself (digests, safe formats) |
| Licence | Terms of service | Model licence varies: read it (some restrict use or user counts) |
| Cost | Per token | Hardware and power |

"Open-weight" is not "open source": you usually get the weights and a licence, not the training
data or code. A **model card** documents intended use, training data summary and known limits.

## Linux / Windows

=== "Linux"

    ```bash
    # What did I actually download? Family, size, quantisation and digest:
    curl -s http://127.0.0.1:11434/api/tags |
      jq -r '.models[] | [.name, .details.parameter_size, .details.quantization_level, .digest[0:12]] | @tsv'

    # Show how a model is assembled (base weights, template, system prompt, parameters):
    ollama show llama3.2 --modelfile | grep -vE '^#|^$' | head -20

    # Make a "customised" variant the cheap way - a Modelfile layering a system prompt and
    # parameters on the same weights (no training involved):
    cat > Modelfile <<'EOF'
    FROM llama3.2
    PARAMETER temperature 0.2
    SYSTEM You are a SOC assistant. Answer only about log analysis.
    EOF
    ollama create soc-helper -f Modelfile && ollama show soc-helper --modelfile | grep SYSTEM
    ```

=== "Windows"

    ```powershell
    # Ollama for Windows keeps models under %USERPROFILE%\.ollama\models (or $env:OLLAMA_MODELS).
    $store = if ($env:OLLAMA_MODELS) { $env:OLLAMA_MODELS } else { "$env:USERPROFILE\.ollama\models" }
    (Invoke-RestMethod http://127.0.0.1:11434/api/tags).models |
      Select-Object name, @{n='size';e={$_.details.parameter_size}},
                    @{n='quant';e={$_.details.quantization_level}}, @{n='digest';e={$_.digest.Substring(0,12)}}

    # Every blob file is named after its SHA-256. Spot-check the biggest one (the weights):
    $blob = Get-ChildItem "$store\blobs" -Filter 'sha256-*' | Sort-Object Length -Descending | Select-Object -First 1
    $hash = (Get-FileHash $blob.FullName -Algorithm SHA256).Hash.ToLower()
    if ("sha256-$hash" -eq $blob.Name) { "OK  $($blob.Name)" } else { "MISMATCH  $($blob.Name)" }
    ```

## Red view
Training-stage attacks need access to data or weights, so in practice they are supply-chain
attacks; practise them only on your own lab models — see [ethics & legal](../ethics-and-legal.md).

- **Data poisoning:** seed public data (or a fine-tuning set) so the model learns a wrong fact or
  behaviour (ATLAS AML.T0020 Training Data Poisoning; AML.T0147.000 Poison AI Model: Training on
  Poisoned Data). OWASP LLM04:2025 Data and Model Poisoning.
- **Backdoors:** a trigger phrase that flips behaviour only when present, invisible in normal
  testing (AML.T0043.004 Insert Backdoor Trigger).
- **Safety removal:** a small fine-tune on the open weights can strip learned refusals. That is why
  "the model refuses" is never a control on its own.
- **Tampered artifacts:** swap or modify weight files, templates or system prompts in a model store
  or registry (AML.T0018 Manipulate AI Model Artifact). The [supply chain](model-supply-chain.md)
  note covers pickles and loaders.

## Blue view
- **Artifacts:** the model store (`~/.ollama/models` on Linux, `%USERPROFILE%\.ollama\models` on
  Windows), manifest digests from `/api/tags`, Modelfiles, and the model card and licence you
  approved.
- **Detection:** keep an approved list of model digests and alert on anything else; re-hash the
  blob store on a schedule; watch for new models created locally (`ollama create`) on shared hosts.
- **Prevention / hardening:** pull only from sources you trust, pin by digest, prefer
  [safetensors](https://github.com/safetensors/safetensors)/GGUF over pickle formats, keep the model store
  writable only by the service account, and re-run your evaluation suite after any model change.
- **D3FEND:** [File Hashing](https://d3fend.mitre.org/technique/d3f:FileHashing/),
  [Software Inventory](https://d3fend.mitre.org/technique/d3f:SoftwareInventory/)

### Detection in practice
**Unapproved models.** Compare what Ollama is serving with an approved list of digests
(`approved.json` is a JSON array of 64-character digests):

```bash
curl -s http://127.0.0.1:11434/api/tags |
  jq -r --slurpfile ok approved.json '
    .models[] | select(.digest as $d | ($ok[0] | index($d)) | not)
    | "UNAPPROVED\t\(.name)\t\(.details.parameter_size)\t\(.digest[0:12])"'
```

**Tampered weights.** Every Ollama blob is named `sha256-<digest of its contents>`, so a model
store can verify itself. Schedule this (cron or a systemd timer) and alert on a non-zero exit:

```python
#!/usr/bin/env python3
"""verify_ollama_blobs.py - every Ollama blob is named after its SHA-256; check that it still is."""
import hashlib, pathlib, re, sys

root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path.home() / ".ollama/models")
name_re = re.compile(r"^sha256-([0-9a-f]{64})$")
checked = bad = 0
for blob in sorted((root / "blobs").iterdir()):
    m = name_re.match(blob.name)
    if not m:                       # in-progress downloads and temp files
        continue
    h = hashlib.sha256()
    with blob.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    checked += 1
    if h.hexdigest() != m.group(1):
        bad += 1
        print(f"MISMATCH {blob.name}  size={blob.stat().st_size}  actual=sha256:{h.hexdigest()[:16]}...")
print(f"{checked} blobs checked under {root}: {bad} mismatch(es)")
sys.exit(1 if bad else 0)
```

On a Linux service install the store is `/usr/share/ollama/.ollama/models`; pass it as the
argument.

## Lab it
1. **Lab:** the [AI lab](../lab/ai-lab.md) with Ollama and `llama3.2` pulled.
2. **Inventory:** list models with the `/api/tags` one-liner, and save the digest of `llama3.2` into
   `approved.json` as your approved baseline.
3. **Variant:** build `soc-helper` from the Modelfile above. Ask both models the same off-topic
   question and compare. The weights are identical; only the system prompt and temperature changed.
4. **Detect the variant:** re-run the unapproved-models query. `soc-helper` appears, because a new
   manifest has a new digest even though it shares the weight blob.
5. **Detect tampering:** copy the model store to a scratch folder, append a line to one small blob
   in the *copy*, and run the verifier against the copy (illustrative output):

    ```text
    $ python3 -I verify_ollama_blobs.py ~/scratch/models-copy
    MISMATCH sha256-42ea835592c20e1e24b29875c1063f6c7ef31f78c490c428306b4e1088fcf0e8  size=34  actual=sha256:6ca70032abf68aaa...
    7 blobs checked under /home/lab/scratch/models-copy: 1 mismatch(es)
    $ echo $?
    1
    ```

## Check yourself
1. Name the three main training stages and what each one adds to the model.
2. Why is a model's refusal behaviour not a security control you can rely on?
3. Give two reasons an organisation might choose open-weight over hosted, and one reason not to.
4. How can a backdoor survive normal testing, and what kind of evaluation would catch it?
5. How does Ollama let you verify that a model's files haven't changed since download?

## Go deeper
- [Hugging Face Learn](https://huggingface.co/learn) — the LLM course covers fine-tuning and preference tuning hands-on
- [Running local models](running-local-models.md) — serving the weights you chose, safely
- [Model & data supply chain](model-supply-chain.md) — poisoning, pickles and how to verify artifacts
