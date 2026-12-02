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
  B[Before layer] --> C[Combine a - b]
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
    # A layer is just JSON — generate it from your rule set so it can't drift from reality.
    # Minimal shape (techniqueID + score), loadable via "Open from local" in Navigator:
    cat > coverage.json <<'EOF'
    {"name":"Coverage 2026-02","domain":"enterprise-attack","versions":{"layer":"4.5"},
     "techniques":[{"techniqueID":"T1059","score":3},{"techniqueID":"T1053","score":1}]}
    EOF
    ```

=== "Windows"

    ```powershell
    # Same JSON works everywhere; Navigator is browser-based and OS-independent.
    # Tip: tag each technique with the rule ID in "comment" so the layer links back to the detection.
    Get-Content .\coverage.json | ConvertFrom-Json | Select-Object -ExpandProperty techniques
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

## Lab it
1. Lab: [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) (hosted or run locally)
2. Build a "before" layer for ten techniques scored honestly, run a [purple-team exercise](exercise-design.md) over them, build an "after" layer
3. Combine the two with the score expression `a - b` and show the delta — that delta is your exercise's value

## Check yourself
1. Why is a fully-green matrix built only from "rules we wrote" misleading?
2. What does combining a before/after layer with `a - b` tell leadership?
3. Why keep detection coverage and prevention coverage on separate layers?

## Go deeper
- [ATT&CK Navigator on GitHub](https://mitre-attack.github.io/attack-navigator/) — layer format and the combine feature
- [Purple-team exercise design](exercise-design.md) — the source of honest scores
- [Detection-as-code & regression testing](detection-as-code.md) — generate the layer from the rules automatically
