# Coverage tracking with ATT&CK Navigator

**Level:** L4 · **Platforms:** Linux / Windows · **ATT&CK:** the [matrix](https://attack.mitre.org/) itself · **Lab:** [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)

## What & why
You can't improve what you don't measure. **ATT&CK Navigator** is a free web tool that renders the
ATT&CK matrix as a grid you can colour, score and annotate — a **layer**. Detection engineers use it
to show, at a glance, which techniques they can detect, which they only have telemetry for, and which
are blind spots. It turns a pile of [Sigma rules](../40-blue-team/detection-engineering-sigma.md) and
[purple-team](exercise-design.md) results into a coverage picture leadership can read. This is the
measurement half of detection-as-code.

## How it works
A Navigator layer is a JSON file: a list of techniques, each with a `score` and `color`, plus metadata.
You can build it by hand, export it from the UI, or — the useful part — **generate it from data** so
it stays honest. Two layers (before and after an exercise) can be combined with a score expression to
show improvement.

```mermaid
flowchart LR
  R[Sigma rules + exercise results] --> G[Generate layer JSON]
  G --> N[Navigator renders matrix]
  N --> V[Colour by coverage score]
  B[Before layer] --> C[Combine b - a]
  A2[After layer] --> C
  C --> D[Delta: what the exercise improved]
```

A common scoring scheme — keep it simple and consistent so the colours mean something:

| Score | Colour | Meaning |
|---|---|---|
| 0 | grey | No telemetry and no detection |
| 1 | red | Telemetry exists, no detection |
| 2 | amber | Detection exists but noisy / low confidence |
| 3 | green | Detection is reliable and actionable |

Avoid the classic trap: a green matrix built from *rules that exist* is a lie if those rules were never
tested. Colour green only after a [purple-team run](exercise-design.md) or [atomic](atomic-red-team.md)
proved the rule fires.

## Linux / Windows

=== "Linux"

    ```bash
    # Generate the layer from your rule set (script in Blue view below):
    pip install pyyaml
    python3 sigma2layer.py rules/ tested.txt > coverage-after.json

    # Or write a minimal one by hand: techniqueID + score is all Navigator needs.
    cat > coverage-before.json <<'EOF'
    {"name":"Coverage before","domain":"enterprise-attack","versions":{"layer":"4.5"},
     "techniques":[{"techniqueID":"T1059.001","score":3},{"techniqueID":"T1053.005","score":1}]}
    EOF

    # Run Navigator locally instead of the hosted copy (the repo ships a Dockerfile):
    git clone https://github.com/mitre-attack/attack-navigator.git && cd attack-navigator
    docker build -t attack-navigator . && docker run --rm -p 4200:4200 attack-navigator
    ```

=== "Windows"

    ```powershell
    # Same idea in PowerShell, with no YAML module: pull attack.tNNNN tags out of the rules.
    $cells = Get-ChildItem .\rules -Recurse -Filter *.yml |
      Select-String -Pattern '^\s*-\s*attack\.(t\d{4}(?:\.\d{3})?)\s*$' |
      ForEach-Object { [pscustomobject]@{
          techniqueID = $_.Matches[0].Groups[1].Value.ToUpper()
          score       = 2
          comment     = Split-Path $_.Path -Leaf } } |
      Sort-Object techniqueID -Unique

    @{ name = 'Sigma coverage'; domain = 'enterprise-attack'; versions = @{ layer = '4.5' }
       techniques = @($cells) } | ConvertTo-Json -Depth 4 | Set-Content .\coverage-after.json
    ```

## Red view
Red reads the layer to find the greenest path to the objective — the techniques least likely to be
caught — and the exercise then targets the greys and reds to close them. Used this way, Navigator keeps
emulation honest and in-scope ([ethics & legal](../ethics-and-legal.md)): you attack the gaps you
agreed to test, not everything at once.

- Use a layer to plan which techniques an [exercise](exercise-design.md) should prioritise
- Tools: [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
- ATT&CK: the layer *is* a scored subset of technique IDs

## Blue view
- **Artifacts:** the layer JSON itself, versioned in git next to the rules it scores
- **Detection:** each green cell should name the [Sigma rule](../40-blue-team/detection-engineering-sigma.md)
  (or SIEM saved search) that justifies it, in the cell comment
- **Prevention / hardening:** keep a separate layer for *prevented* techniques — prevention and
  detection are different coverage and shouldn't be blended into one colour
- **D3FEND:** n/a — Navigator tracks offensive-technique coverage; pair it with a D3FEND view of your
  deployed countermeasures for the defensive side

### Detection in practice
A layer cell that can defend itself names its evidence. Put the rule and the test that proved it
in `comment` and `metadata`, so anyone who clicks a green cell can check it:

```json
{
  "techniqueID": "T1053.005",
  "score": 3,
  "comment": "Sigma: Scheduled Task Created With schtasks.exe",
  "metadata": [
    {"name": "rule", "value": "rules/windows/schtasks_create.yml"},
    {"name": "proved by", "value": "Atomic T1053.005 test 1, 2026-12-02"},
    {"name": "gap", "value": "Register-ScheduledTask path: 4698 only, no alert"}
  ]
}
```

Better still, **generate** the layer from the rules so it can't drift. This script reads every
Sigma rule's `attack.tNNNN` tags, scores a technique 2 when a rule exists, and raises it to 3 only
when the rule's `id` is in `tested.txt` (written by your [atomic](atomic-red-team.md) or
[exercise](exercise-design.md) runs):

```python
#!/usr/bin/env python3
"""Sigma rules -> ATT&CK Navigator layer. Score 2 = a rule exists; 3 = a test proved it fires.
usage: python3 sigma2layer.py RULES_DIR [tested.txt] > layer.json   (tested.txt: one rule id per line)"""
import json, pathlib, re, sys
import yaml  # pip install pyyaml

rules = pathlib.Path(sys.argv[1])
tested = set(pathlib.Path(sys.argv[2]).read_text().split()) if len(sys.argv) > 2 else set()
cells = {}
for f in sorted(rules.rglob("*.yml")):
    rule = yaml.safe_load(f.read_text())
    for tag in rule.get("tags", []):
        m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", tag)
        if not m:
            continue                                   # tactic tags like attack.execution
        tid = m.group(1).upper()
        cell = cells.setdefault(tid, {"techniqueID": tid, "score": 2, "comment": []})
        cell["comment"].append(rule["title"])
        if rule.get("id") in tested:
            cell["score"] = 3
for cell in cells.values():
    cell["comment"] = "; ".join(cell["comment"])
json.dump({"name": "Sigma coverage", "domain": "enterprise-attack", "versions": {"layer": "4.5"},
           "gradient": {"colors": ["#d3d3d3", "#ff6666", "#ffcc66", "#66cc66"],
                        "minValue": 0, "maxValue": 3},
           "techniques": list(cells.values())}, sys.stdout, indent=1)
```

Run it in CI next to [`sigma check`](detection-as-code.md) and commit the layer with the rules: the
coverage picture then changes in the same pull request as the detection that changed it.

## Lab it
1. **Lab:** [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), hosted or run
   locally from the repo, plus the Sigma rules you've written in earlier notes.
2. **Before layer:** pick ten techniques from one CTI profile and score them honestly by hand
   (0–3, using the table above). Save it as `coverage-before.json`.
3. **Exercise:** test each technique with an [atomic](atomic-red-team.md) or a
   [Caldera](caldera.md) step. Put the `id` of every rule that fired into `tested.txt`.
4. **After layer:** generate `coverage-after.json` with `sigma2layer.py`, then load both layers
   and use *Create New Layer → Create Layer from Other Layers* with the score expression `b - a`
   (after minus before: Navigator letters layers by tab order, so open "before" first as `a`).
5. **Read the delta:** the combined layer should colour only the cells that moved. Its techniques
   list looks like this (illustrative values):

    ```json
    {"techniqueID": "T1053.005", "score": 2}
    {"techniqueID": "T1059.001", "score": 0}
    {"techniqueID": "T1218.011", "score": 1}
    ```

## Check yourself
1. Why is a fully-green matrix built only from "rules we wrote" misleading?
2. What does combining a before/after layer with `b - a` tell leadership?
3. Why keep detection coverage and prevention coverage on separate layers?
4. Why does the generator score a technique 2, not 3, just because a rule with its tag exists?
5. What belongs in a cell's `comment` and `metadata` so a reviewer can check a green cell without asking you?

## Go deeper
- [ATT&CK Navigator on GitHub](https://mitre-attack.github.io/attack-navigator/) — layer format and the combine feature
- [Purple-team exercise design](exercise-design.md) — the source of honest scores
- [Detection-as-code & regression testing](detection-as-code.md) — generate the layer from the rules automatically
