# Detection-as-code & regression testing

**Level:** L4 · **Platforms:** Linux / Windows · **ATT&CK:** every rule maps to a [technique](https://attack.mitre.org/) · **Lab:** [sigma-cli](https://github.com/SigmaHQ/sigma-cli) + [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)

## What & why
**Detection-as-code** applies software-engineering discipline to detections: rules live in git, every
change is reviewed in a pull request, and a CI pipeline **tests** each rule against known-malicious and
known-benign data before it ships. This is the operating model that keeps a detection library from
rotting. It turns [detection engineering](../40-blue-team/detection-engineering-sigma.md) from a pile
of SIEM saved-searches into a versioned, tested, reviewable codebase — and makes
[coverage tracking](attack-navigator-coverage.md) something you can generate rather than guess.

## How it works
A rule's lifecycle becomes a pipeline. On every change: lint the [Sigma](../40-blue-team/detection-engineering-sigma.md)
YAML, convert it to the target backend, run it against a **positive** corpus (it must fire) and a
**negative** corpus (it must stay quiet), and only merge if both pass. The negative test is the one
teams skip and regret — it is your false-positive regression guard.

```mermaid
flowchart LR
  PR[Pull request: new/changed rule] --> L[Lint + schema check]
  L --> C[Convert via sigma-cli]
  C --> TP[Positive test: fires on malicious sample]
  C --> TN[Negative test: silent on benign corpus]
  TP --> G{Both pass?}
  TN --> G
  G -->|yes| M[Merge + deploy to SIEM]
  G -->|no| X[Block the PR]
```

The three corpora you maintain, all in git next to the rules:

| Corpus | Purpose | Source |
|---|---|---|
| Positive | Proves the rule catches the behaviour | [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES), [OTRF datasets](https://securitydatasets.com/), your [atomic](atomic-red-team.md) runs |
| Negative | Proves it won't drown analysts | A sample of your own benign logs |
| Metadata | Maps rule → technique → coverage | Rule `tags:` field (ATT&CK ID) |

**Regression** is the whole point: when you edit a rule to cut a false positive, the positive test
stops you from quietly breaking what it used to catch.

## Linux / Windows

=== "Linux"

    ```bash
    # Lint + convert as a CI step (fails the build on a bad rule):
    pip install sigma-cli
    sigma check ./rules/                                  # schema / structure
    sigma convert -t splunk -p splunk_windows ./rules/    # backend conversion must succeed

    # A positive test, conceptually: convert the rule, run the query over a known-bad
    # dataset, assert >= 1 hit. A negative test asserts 0 hits over benign data.
    ```

=== "Windows"

    ```powershell
    # Same sigma-cli workflow in a Windows CI runner. Pin the Sigma + pySigma versions
    # so a backend change can't silently alter your converted queries:
    pip install sigma-cli==<pinned>
    sigma version
    sigma list targets          # available backends
    ```

## Red view
There is no offensive action here — but red's emulations *feed* it. The [atomic](atomic-red-team.md)
and [Caldera](caldera.md) runs from a [purple-team exercise](exercise-design.md) become the positive
test cases, so a detection that red defeated once can't silently regress later. Keep any captured
attack telemetry lab-sourced and sanitised before committing it ([ethics & legal](../ethics-and-legal.md)).

- Convert emulation output into reusable positive test fixtures
- Tools: [sigma-cli](https://github.com/SigmaHQ/sigma-cli), [SigmaHQ rules](https://sigmahq.io/) as a baseline library
- ATT&CK: the pipeline asserts each technique's rule still fires — coverage you can prove

## Blue view
- **Artifacts:** the git history *is* the artifact — who changed which rule, when, and which test run approved it
- **Detection:** the rules themselves, plus the CI job that gates them
- **Prevention / hardening:** branch protection and mandatory review so no rule reaches production untested;
  pin converter versions so backend upgrades are a reviewed change, not a surprise
- **D3FEND:** n/a — this is the engineering process around detections; individual rules carry their own mappings

## Lab it
1. Lab: a git repo of [SigmaHQ rules](https://sigmahq.io/), [sigma-cli](https://github.com/SigmaHQ/sigma-cli), and a few [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
2. Add a CI step that runs `sigma check` and `sigma convert` and fails on error
3. Add one positive test (rule fires on the malicious EVTX) and one negative test (silent on a benign export); break a rule on purpose and watch CI catch it

## Check yourself
1. Which test — positive or negative — guards against a false-positive fix silently breaking a detection?
2. Why pin the Sigma / pySigma / backend versions in CI?
3. How does a purple-team exercise supply test fixtures for this pipeline?

## Go deeper
- [SigmaHQ](https://sigmahq.io/) — the community rule library and the format your pipeline tests
- [Detection engineering with Sigma](../40-blue-team/detection-engineering-sigma.md) — writing the rules this pipeline ships
- [Coverage tracking with ATT&CK Navigator](attack-navigator-coverage.md) — generate the coverage layer from the tested rule set
