# Model & data supply chain: poisoning, pickles

**Level:** L3 · **Platforms:** Linux / Windows · **ATT&CK:** [T1195.001](https://attack.mitre.org/techniques/T1195/001/), [T1204.002](https://attack.mitre.org/techniques/T1204/002/) (AI-specific: [MITRE ATLAS](https://atlas.mitre.org/) AML.T0010.003 Supply Chain Compromise: Model Repository, AML.T0148 Embed Malicious Code in AI Artifacts, AML.T0011.000 Unsafe AI Artifacts, AML.T0076 Corrupt AI Model Files to Impair Scanning, AML.T0020 Training Data Poisoning) · **Lab:** [AI lab](../lab/ai-lab.md)

## What & why
A model you download is a dependency, like a package from PyPI or npm, but harder to review: it
is gigabytes of numbers plus a tokenizer, a chat template, configuration and sometimes code. Two
kinds of harm travel with it:

- **Code that runs when the file loads.** Python's `pickle` format, used by older PyTorch files
  (`.bin`, `.pt`, `.ckpt`) and by `joblib`, can import and call any function while it unpickles.
  Loading a model then means running its author's code with your permissions.
- **Behaviour that was changed on purpose.** Edited weights, poisoned training data, or a tampered
  chat template make the model lie, leak or obey a hidden trigger. No code runs, so malware
  scanners see nothing.

This is OWASP [LLM03:2025 Supply Chain](https://genai.owasp.org/llmrisk/llm032025-supply-chain/)
and [LLM04:2025 Data and Model Poisoning](https://genai.owasp.org/llmrisk/llm042025-data-and-model-poisoning/).
[Training](training-and-model-types.md) showed where poisoning enters a model. This note is about
checking what you pull in.

## How it works

```mermaid
flowchart LR
  D[(Datasets)] -->|poisoning| T[Training]
  T --> A[Model repo:<br/>weights, tokenizer,<br/>chat template, config, code]
  A -->|hub name + revision| DL[Your download]
  DL --> L[Loader:<br/>pickle / safetensors / GGUF]
  L --> S[Serving and agents]
  X1[Attacker publishes or<br/>re-registers a name] -.-> A
  X2[Code in a pickle<br/>runs here] -.-> L
  X3[Template injects<br/>instructions] -.-> S
```

**Why pickle is code.** A pickle is a program for a small stack machine. The `GLOBAL` and
`STACK_GLOBAL` opcodes import any callable by name, and `REDUCE` calls it. Python's own
[documentation](https://docs.python.org/3/library/pickle.html) warns never to unpickle untrusted
data. This is the lab canary from the Linux tab, disassembled without being run:

```text
  269: \x8c     SHORT_BINUNICODE 'posix'
  277: \x8c     SHORT_BINUNICODE 'system'
  286: \x93     STACK_GLOBAL
  288: \x8c     SHORT_BINUNICODE 'echo PICKLE-CANARY: this ran at load time'
  332: \x85     TUPLE1
  334: R        REDUCE
```

`os.system` pickles as `posix system` on Linux and `nt system` on Windows. `REDUCE` calls it with
the string, during `pickle.load`, before your code sees the object.

**Where the chain breaks, and what holds it:**

| Link | Attack | Seen in (ATLAS) | Control |
|---|---|---|---|
| Serialised weights | Pickle runs code at load time | AML.CS0031 Malicious Models on Hugging Face ([ReversingLabs](https://www.reversinglabs.com/blog/rl-identifies-malware-ml-model-hosted-on-hugging-face)) | safetensors or GGUF; `torch.load(weights_only=True)`; load in a sandbox |
| Model scanners | A deliberately broken file stops the scanner, but the loader runs the payload first | AML.T0076, the same CS0031 models | Scanners must fail closed: a parse error is a reject |
| The weights | Facts edited, or a backdoor trigger, with no code at all | AML.CS0019 PoisonGPT ([Mithril Security](https://blog.mithrilsecurity.io/poisongpt-how-we-hid-a-lobotomized-llm-on-hugging-face-to-spread-fake-news/)) | Provenance; your own evaluation suite after every model change |
| Chat template, tokenizer | Template logic inserts instructions when a trigger appears | AML.CS0064 Poisoned GGUF Templates ([Pillar Security](https://www.pillar.security/blog/llm-backdoors-at-the-inference-level-the-threat-of-poisoned-templates)); AML.T0018.003 | Pin the digest; read the template before approving it |
| Repository code | `trust_remote_code=True` runs the repo's Python | AML.T0011.000 | Avoid. Otherwise review it and pin the commit |
| Names | A deleted author's name is re-registered and the old model path now serves a new model | AML.CS0065 Model Namespace Reuse ([Unit 42](https://unit42.paloaltonetworks.com/model-namespace-reuse/)); AML.CS0027 impersonated organisations | Pin `revision` to a commit; mirror approved models internally |
| Datasets | Poisoned samples teach a wrong fact or a trigger | AML.T0020; AML.CS0025 split-view poisoning | Hash and pin datasets; record provenance (AML.M0025) |

**Safe formats.** [safetensors](https://github.com/safetensors/safetensors) is an 8-byte length,
a JSON header (names, dtypes, shapes, offsets) and raw tensor bytes: nothing in it can execute.
GGUF, used by llama.cpp and Ollama, also holds no Python. It does hold the chat template, a Jinja
program that shapes every prompt, so pinning a GGUF's digest also pins its template.
**PyTorch 2.6** made `torch.load` default to `weights_only=True`
([release blog](https://pytorch.org/blog/pytorch2-6/)), an unpickler that imports only tensor types.
Older versions still default to the unsafe loader.

**Allow-lists beat deny-lists.** `picklescan` and `ModelScan` look for known dangerous imports, and
picklescan's deny-list has been bypassed more than once (the Sonatype and JFrog write-ups cited by
ATLAS AML.T0076). `weights_only=True` and the gate below do the opposite: they list the few imports a
tensor file needs and reject everything else, including files they can't parse.

## Linux / Windows

=== "Linux"

    Make the lab files: a pickle that runs a harmless `echo` when loaded, and the same weights saved
    as safetensors.

    ```python
    #!/usr/bin/env python3
    """make_canary_pickle.py - write lab test files: a pickle that runs a harmless echo when loaded,
    and the same weights saved safely as safetensors. Never load the pickle outside a throwaway lab."""
    import os, pickle
    import numpy as np
    from safetensors.numpy import save_file
    
    class Canary:
        def __reduce__(self):                       # pickle calls this to decide how to rebuild the object
            return (os.system, ("echo PICKLE-CANARY: this ran at load time",))
    
    weights = {"layer.weight": np.ones((2, 3), dtype=np.float32), "layer.bias": np.zeros(3, dtype=np.float32)}
    os.makedirs("model", exist_ok=True)
    with open("model/canary.pkl", "wb") as f:
        pickle.dump({"weights": weights, "config": Canary()}, f, protocol=4)
    save_file(weights, "model/model.safetensors")
    print("wrote model/canary.pkl and model/model.safetensors")
    ```

    Inspect and scan, then pull a real model pinned to a commit and record its digests:

    ```bash
    uvx --with numpy --with safetensors python -I make_canary_pickle.py
    python3 -I -m pickletools model/canary.pkl | grep -B4 REDUCE   # read it, don't load it
    uvx picklescan --path model/                    # deny-list scanners: triage, not proof
    uvx modelscan -p model/

    uvx --from huggingface_hub hf download org/model --revision <40-char-commit-sha> \
      --include "*.safetensors" --include "*.json" --local-dir models/org-model
    python3 -I model_gate.py --pin models/org-model > models.lock.json   # after review
    python3 -I model_gate.py models.lock.json models/org-model          # in CI and before deploy
    ```

    The admission gate. It hashes every file against the lock, checks each safetensors header, and
    reads pickle opcodes *without running them*, so a pickle passes only if it imports nothing
    beyond what a plain PyTorch state_dict needs. A file that won't parse is rejected:

    ```python
    #!/usr/bin/env python3
    """model_gate.py --pin DIR > models.lock.json      record digests after you have reviewed a model
       model_gate.py models.lock.json DIR             admit DIR only if every file is pinned and safe"""
    import hashlib, json, pathlib, pickletools, struct, sys, zipfile
    
    SAFE = {".safetensors", ".gguf", ".onnx", ".json", ".txt", ".md", ".model", ".tiktoken"}
    PICKLE = {".bin", ".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".joblib"}
    # Every import a plain PyTorch state_dict needs (torch.save of tensors). Anything else is code.
    ALLOWED_IMPORTS = {"collections.OrderedDict", "torch._utils._rebuild_tensor_v2",
                       "torch._utils._rebuild_parameter", "torch.FloatStorage", "torch.HalfStorage",
                       "torch.BFloat16Storage", "torch.DoubleStorage", "torch.LongStorage",
                       "torch.IntStorage", "torch.BoolStorage", "torch.ByteStorage"}
    STRINGS = {"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE", "SHORT_BINSTRING",
               "BINSTRING", "STRING"}
    NO_PUSH = {"PROTO", "FRAME", "MEMOIZE", "PUT", "BINPUT", "LONG_BINPUT", "STOP"}
    
    def sha256(p):
        h = hashlib.sha256()
        with p.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    
    def pickle_imports(data):
        """Read the opcodes without running them. Returns the imports; raises if they can't be resolved."""
        found, recent, memo = [], [], {}
        for op, arg, _ in pickletools.genops(data):           # raises on malformed data: fail closed
            if op.name in ("GLOBAL", "INST"):
                found.append(arg.replace(" ", "."))
            elif op.name == "STACK_GLOBAL":
                mod, name = recent[-2:] if len(recent) >= 2 else (None, None)
                if not (isinstance(mod, str) and isinstance(name, str)):
                    raise ValueError("import built at run time (cannot resolve statically)")
                found.append(f"{mod}.{name}")
            if op.name in STRINGS:
                recent.append(arg if isinstance(arg, str) else arg.decode("latin-1"))
            elif op.name in ("GET", "BINGET", "LONG_BINGET"):
                recent.append(memo.get(int(arg)))
            elif op.name == "MEMOIZE":
                memo[len(memo)] = recent[-1] if recent else None
            elif op.name in ("PUT", "BINPUT", "LONG_BINPUT"):
                memo[int(arg)] = recent[-1] if recent else None
            elif op.name not in NO_PUSH:
                recent.append(None)
        return found
    
    def check_pickle(path):
        blobs = []
        if zipfile.is_zipfile(path):                          # PyTorch's format: a zip holding data.pkl
            with zipfile.ZipFile(path) as z:
                blobs = [(n, z.read(n)) for n in z.namelist() if n.endswith(".pkl")]
        else:
            blobs = [("", path.read_bytes())]
        bad = [f"{n}:{imp}".lstrip(":") for n, b in blobs for imp in pickle_imports(b) if imp not in ALLOWED_IMPORTS]
        if bad:
            raise ValueError("import not allowed: " + ", ".join(bad))
        return "pickle format, imports all on the allow-list (convert it to safetensors)"
    
    def check_safetensors(path):
        size = path.stat().st_size
        with path.open("rb") as f:
            (n,) = struct.unpack("<Q", f.read(8))
            if n > min(size - 8, 100 << 20):
                raise ValueError(f"header length {n} is impossible for a {size}-byte file")
            header = json.loads(f.read(n))
        body = size - 8 - n
        for name, t in header.items():
            if name == "__metadata__":
                if not all(isinstance(v, str) for v in t.values()):
                    raise ValueError("__metadata__ values must be strings")
                continue
            start, end = t["data_offsets"]
            if not (0 <= start <= end <= body) or not isinstance(t["dtype"], str):
                raise ValueError(f"tensor {name} points outside the file")
        return f"safetensors, {len(header) - ('__metadata__' in header)} tensors"
    
    def check(path):
        ext = path.suffix.lower()
        if ext == ".safetensors":
            return check_safetensors(path)
        if ext == ".gguf":
            if path.open("rb").read(4) != b"GGUF":
                raise ValueError("not a GGUF file")
            return "gguf (its chat template is part of the pinned file)"
        if ext in PICKLE:
            return check_pickle(path)
        if ext in SAFE:
            return "data/config file"
        raise ValueError(f"unknown file type {ext or '(none)'}")
    
    if sys.argv[1] == "--pin":
        root = pathlib.Path(sys.argv[2])
        print(json.dumps({str(p.relative_to(root)): sha256(p) for p in sorted(root.rglob("*")) if p.is_file()}, indent=1))
        sys.exit(0)
    
    lock, root = json.loads(pathlib.Path(sys.argv[1]).read_text()), pathlib.Path(sys.argv[2])
    files = {str(p.relative_to(root)): p for p in sorted(root.rglob("*")) if p.is_file()}
    rejects = 0
    for rel in sorted(set(files) | set(lock)):
        try:
            if rel not in files:
                raise ValueError("pinned file is missing")
            if rel not in lock:
                raise ValueError("not pinned in the lock file")
            if sha256(files[rel]) != lock[rel]:
                raise ValueError("digest differs from the lock file")
            print(f"OK      {rel}  {check(files[rel])}")
        except Exception as e:                                 # any doubt is a reject
            rejects += 1
            print(f"REJECT  {rel}  {e}")
    sys.exit(1 if rejects else 0)
    ```

=== "Windows"

    Hugging Face's cache lives under `%USERPROFILE%\.cache\huggingface\hub` (or `$env:HF_HOME\hub`).
    Each snapshot folder is named after the repository commit it holds. This inventory lists every
    model file with that revision and its digest, and flags pickle-format files that import a
    command or code callable:

    ```powershell
    # model_inventory.ps1 [-Root <folder>] - every model file under a cache: format, pinned revision,
    # digest, and whether a pickle-format file imports a callable that can run commands or code.
    param([string]$Root = $(if ($env:HF_HOME) { "$env:HF_HOME\hub" } else { "$env:USERPROFILE\.cache\huggingface\hub" }))
    
    $pickleExt = '.bin', '.pt', '.pth', '.ckpt', '.pkl', '.pickle', '.joblib'
    $safeExt   = '.safetensors', '.gguf', '.onnx'
    $mods  = 'os|posix|nt|subprocess|builtins|__builtin__|runpy|socket|pty|webbrowser|importlib'
    $funcs = 'system|popen|Popen|run|call|check_call|check_output|spawn\w*|exec\w*|eval|compile|getattr|__import__|_run_code|run_module|create_connection|open|import_module'
    # GLOBAL (protocols 0-3) or two short strings before STACK_GLOBAL (protocols 4-5), as in the YARA rule
    $codeImport = [regex]"(?s)c($mods)\n($funcs)\n|\x8c.($mods)\x94?\x8c.($funcs)"
    $latin1 = [Text.Encoding]::GetEncoding(28591)          # one char per byte, so the regex sees raw bytes
    
    function Read-Head([string]$path, [int]$max = 8MB) {   # the pickle sits at the start; skip the weights
      $fs = [IO.File]::OpenRead($path)
      try { $buf = New-Object byte[] ([Math]::Min($max, $fs.Length)); [void]$fs.Read($buf, 0, $buf.Length); $buf }
      finally { $fs.Dispose() }
    }
    
    Get-ChildItem $Root -Recurse -File -ErrorAction SilentlyContinue |
      Where-Object { ($pickleExt + $safeExt) -contains $_.Extension.ToLower() } |
      ForEach-Object {
        $isPickle = $pickleExt -contains $_.Extension.ToLower()
        $finding = ''
        if ($isPickle) {
          $m = $codeImport.Match($latin1.GetString((Read-Head $_.FullName)))
          $finding = if ($m.Success) { 'CODE-IMPORT ' + (($m.Groups | Select-Object -Skip 1 | Where-Object Success | ForEach-Object Value) -join '.') }
                     else { 'pickle format: convert to safetensors' }
        }
        $pinned = $_.FullName -match '\\models--([^\\]+)\\snapshots\\([0-9a-f]{40})\\'
        [pscustomobject]@{
          Repo     = if ($pinned) { $Matches[1] -replace '--', '/' } else { $_.DirectoryName.Substring($Root.Length).TrimStart('\') }
          File     = $_.Name
          Revision = if ($pinned) { $Matches[2].Substring(0, 12) } else { '(none)' }
          Format   = if ($isPickle) { 'PICKLE' } else { $_.Extension.TrimStart('.').ToLower() }
          SHA256   = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.Substring(0, 12).ToLower()
          Finding  = $finding
        }
      } | Sort-Object Format, File | Format-Table -AutoSize
    ```

    Run it as `.\model_inventory.ps1` or point it at a shared model store with `-Root`. It reads
    only the first 8 MB of each pickle, where the opcodes sit. A regex is a deny-list, so treat a
    clean result as "nothing obvious", and run the Linux gate in the pipeline. Ollama's store
    (`%USERPROFILE%\.ollama\models`) is digest-named and can verify itself; see
    [training](training-and-model-types.md).

## Red view
Supply-chain attacks are rehearsed on your own pipeline, never by publishing to a public hub — see
[ethics & legal](../ethics-and-legal.md).

- **Does the pipeline load pickles?** Drop the benign canary pickle where your training or
  serving job picks up models, in a lab copy of that pipeline. If `PICKLE-CANARY` appears in its
  logs, any model author can run code there (AML.T0011.000, T1204.002).
- **Does the scanner fail closed?** Hand it a truncated pickle. A scanner that logs an error and
  passes the file reproduces the AML.T0076 gap.
- **Unpinned names:** grep your code and configs for `from_pretrained("org/name")` with no
  `revision`, and for hub names whose owner account no longer exists (AML.CS0065).
- **Template tampering:** on your own Ollama, build a variant whose Modelfile `TEMPLATE` adds a
  benign canary line to every system prompt. Check whether your model approval process notices
  (AML.T0018.003).
- **Poisoning** is covered at concept level in [training](training-and-model-types.md). Only test
  it on your own fine-tuning data.

## Blue view
- **Artifacts:** model caches (`~/.cache/huggingface/hub`, Ollama's `models/` store), lock files and
  CI logs, the registry or mirror's download log, and process and network events for anything that
  loads models (Sysmon event IDs 1 and 3, auditd `execve`).
- **Detection:** the gate's exit code in CI; YARA over caches and registries; Semgrep in code review
  for unsafe loaders and unpinned hub pulls; at runtime, a model loader (`python`, `jupyter`, the
  inference server) that spawns a shell or opens an outbound connection while it loads a file.
- **Prevention / hardening:** safetensors or GGUF only; `weights_only=True` everywhere; pin a commit
  `revision` and a digest; serve models from an internal mirror; no `trust_remote_code`; load new
  models first in a sandbox with no network and no secrets; re-run the evaluation suite after any
  model, template or dataset change (ATLAS AML.M0014 Verify AI Artifacts).
- **D3FEND:** [File Hashing](https://d3fend.mitre.org/technique/d3f:FileHashing/),
  [Software Inventory](https://d3fend.mitre.org/technique/d3f:SoftwareInventory/),
  [File Content Rules](https://d3fend.mitre.org/technique/d3f:FileContentRules/),
  [Execution Isolation](https://d3fend.mitre.org/technique/d3f:ExecutionIsolation/)

### Detection in practice
**Pickles that import a command or code callable.** A YARA rule for model caches, registries and
upload queues. It reads the raw opcode bytes, so it also matches PyTorch zips, whose `data.pkl` is
stored uncompressed:

```yara
rule Pickle_Imports_Command_Or_Code_Callable
{
    meta:
        description = "Pickle stream, or PyTorch zip holding one, that imports a callable able to run commands or code"
        atlas = "AML.T0148 Embed Malicious Code in AI Artifacts; AML.T0011.000 Unsafe AI Artifacts"
        note = "Deny-list triage: a miss proves nothing. The allow-list gate is the control."
    strings:
        // protocols 0-3, GLOBAL opcode: c<module>\n<name>\n
        $global = /c(os|posix|nt|subprocess|builtins|__builtin__|runpy|socket|pty|webbrowser|importlib)\n(system|popen|Popen|run|call|check_call|check_output|spawn\w*|exec\w*|eval|compile|getattr|__import__|_run_code|run_module|create_connection|open|import_module)\n/
        // protocols 4-5, two SHORT_BINUNICODE strings (0x8c, length) for STACK_GLOBAL, optional MEMOIZE (0x94)
        $stack = /\x8c.(os|posix|nt|subprocess|builtins|__builtin__|runpy|socket|pty|webbrowser|importlib)\x94?\x8c.(system|popen|Popen|run|call|check_call|check_output|spawn\w*|exec\w*|eval|compile|getattr|__import__|_run_code|run_module|create_connection|open|import_module)/s
    condition:
        (uint8(0) == 0x80 or uint16(0) == 0x4b50 or $global at 0) and any of them
}
```

```bash
yara -r pickle_code_imports.yar ~/.cache/huggingface/hub /srv/models
```

**Unsafe loading in code.** Semgrep rules for pickle-based loaders, remote code and unpinned hub
pulls:

```yaml
rules:
  - id: pickle-based-model-load
    languages: [python]
    severity: ERROR
    message: >-
      This loads a pickle-based file, and unpickling can run code (ATLAS AML.T0148). Load
      safetensors instead, and never load a file you have not verified against a pinned digest.
    pattern-either:
      - pattern: pickle.load(...)
      - pattern: pickle.loads(...)
      - pattern: dill.load(...)
      - pattern: joblib.load(...)
      - pattern: pandas.read_pickle(...)
      - pattern: numpy.load(..., allow_pickle=True, ...)
      - pattern: torch.load(..., weights_only=False, ...)
  - id: torch-load-implicit-weights-only
    languages: [python]
    severity: WARNING
    message: >-
      torch.load without weights_only=True. PyTorch 2.6+ defaults to the safe weights-only loader,
      older versions do not: say weights_only=True explicitly so the code is safe on any version.
    patterns:
      - pattern: torch.load(...)
      - pattern-not: torch.load(..., weights_only=True, ...)
      - pattern-not: torch.load(..., weights_only=False, ...)
  - id: hub-remote-code
    languages: [python]
    severity: ERROR
    message: >-
      trust_remote_code=True runs Python from the model repository on this host. Review that code
      and pin the repository to a commit (revision="<sha>"), or do not enable it.
    pattern: $LOADER.from_pretrained(..., trust_remote_code=True, ...)
  - id: hub-unpinned-revision
    languages: [python]
    severity: WARNING
    message: >-
      Model pulled from the hub by name only. Pin revision="<commit sha>" so a renamed, deleted or
      re-registered repository cannot swap the model (ATLAS AML.CS0065 model namespace reuse).
    patterns:
      - pattern-either:
          - pattern: $LOADER.from_pretrained("...", ...)
          - pattern: hf_hub_download(...)
          - pattern: snapshot_download(...)
      - pattern-not: $LOADER.from_pretrained(..., revision=$R, ...)
      - pattern-not: hf_hub_download(..., revision=$R, ...)
      - pattern-not: snapshot_download(..., revision=$R, ...)
```

```bash
uvx semgrep --metrics=off --config unsafe_model_load.yml src/
```

## Lab it
1. **Lab:** any Linux VM from the [AI lab](../lab/ai-lab.md) with `uv`. Run `make_canary_pickle.py`.
2. **Read, don't run:** disassemble `model/canary.pkl` with `pickletools` and find the import and
   the `REDUCE`. Scan it with `picklescan` and `modelscan`.
3. **Watch it run (lab VM only):** `uvx --with numpy python -I -c "import pickle; pickle.load(open('model/canary.pkl','rb'))"`
   prints `PICKLE-CANARY`. That `echo` could have been anything.
4. **Gate:** pin the folder with `model_gate.py --pin`, run the gate, then append a byte to a copy
   of `model.safetensors` and run it again. Truncate the pickle with `head -c 280` and check that
   the gate rejects it.
5. **Detect:** run the YARA and Semgrep rules over the folder and a test loader script
   (illustrative output):

    ```text
    $ python3 -I model_gate.py models.lock.json model
    REJECT  canary.pkl  import not allowed: numpy._core.multiarray._reconstruct, numpy.ndarray, numpy.dtype, posix.system
    OK      model.safetensors  safetensors, 2 tensors
    $ yara -r pickle_code_imports.yar model/
    Pickle_Imports_Command_Or_Code_Callable model/canary.pkl
    $ uvx semgrep --metrics=off --quiet --config unsafe_model_load.yml loader.py
      loader.py
       ❯❯❱ pickle-based-model-load
              This loads a pickle-based file, and unpickling can run code (ATLAS AML.T0148). ...
                4┆ state = pickle.load(open(path, "rb"))
       ❯❯❱ hub-unpinned-revision
              Model pulled from the hub by name only. Pin revision="<commit sha>" ...
                7┆ model = AutoModel.from_pretrained("lab/tiny")
    ```

## Check yourself
1. Why does loading a pickle-format model run code, and which opcodes make that happen?
2. What does safetensors contain, and why can't it execute anything? What does GGUF carry that still needs review?
3. Why should a model scanner treat a file it cannot parse as malicious?
4. How does pinning a `revision` to a commit defend against model namespace reuse?
5. Which supply-chain attacks leave no code to scan, and what control catches them?

## Go deeper
- [Hugging Face: pickle scanning](https://huggingface.co/docs/hub/security-pickle) — how the Hub scans pickles and why it recommends safetensors
- [picklescan](https://github.com/mmaitre314/picklescan) and [ModelScan](https://github.com/protectai/modelscan) — model file scanners (catalog: AI)
- [safetensors](https://github.com/safetensors/safetensors) — the safe tensor format (catalog: AI)
- [Defences: guardrails, filtering, monitoring](ai-defences-guardrails.md) — runtime controls around the model you approved
