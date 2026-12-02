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
    # Lint + convert locally exactly as CI will (fails on a bad rule):
    python3 -m venv .venv && . .venv/bin/activate
    pip install -r requirements.txt          # pinned: sigma-cli, pySigma, backend, pipeline
    sigma check rules/                       # schema, structure, tag validity
    sigma convert -t splunk -p sysmon rules/ > /dev/null   # every rule must convert

    # Run the behaviour tests (tests/run.sh, in Blue view below):
    bash tests/run.sh

    # Pin versions from a known-good environment so upgrades become reviewed changes:
    pip freeze | grep -iE 'sigma' > requirements.txt
    ```

=== "Windows"

    ```powershell
    # The same pipeline on a Windows runner or workstation:
    py -m venv .venv; .\.venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    sigma check rules\
    sigma convert -t splunk -p sysmon rules\ | Out-Null

    # Chainsaw has a native Windows build, so the EVTX tests run the same way:
    .\chainsaw.exe hunt .\tests\schtasks_create\malicious.evtx -s .\rules\schtasks_create.yml `
        --mapping .\mappings\sigma-event-logs-all.yml --json -q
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

### Detection in practice
**The CI job.** Every pull request that touches `rules/` must lint, convert and pass its tests
before review even starts. A GitHub Actions sketch (pin the Chainsaw release like any dependency):

```yaml
name: detections
on:
  pull_request:
    paths: ["rules/**", "tests/**"]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install -r requirements.txt
      - run: sigma check rules/
      - run: sigma convert -t splunk -p sysmon rules/ > /dev/null
      - name: Install Chainsaw (pinned) and its field mappings
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          gh release download v2.18.1 -R WithSecureOpenSource/chainsaw -p 'chainsaw_x86_64-unknown-linux-gnu.tar.gz'
          mkdir -p tools/bin && tar -xzf chainsaw_x86_64-unknown-linux-gnu.tar.gz -C tools/bin
          git clone --depth 1 --branch v2.18.1 https://github.com/WithSecureOpenSource/chainsaw tools/chainsaw-src
      - run: bash tests/run.sh
```

**The test.** [Chainsaw](https://github.com/WithSecureOpenSource/chainsaw) runs Sigma rules directly
against EVTX files, which makes a real assertion possible. Each rule gets a fixture folder: a
`malicious.evtx` it **must** fire on (from a purple-team run or
[EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)) and a `benign.evtx`
it **must not** fire on (a normal workday export from the same host type):

```bash
#!/usr/bin/env bash
# tests/run.sh: rules/<name>.yml needs tests/<name>/malicious.evtx and tests/<name>/benign.evtx
set -euo pipefail
CHAINSAW=$(find tools/bin -type f -name 'chainsaw*' -perm -u+x | head -1)
MAP=tools/chainsaw-src/mappings/sigma-event-logs-all.yml
fail=0
for rule in rules/*.yml; do
  name=$(basename "$rule" .yml)
  for kind in malicious benign; do
    ev="tests/$name/$kind.evtx"
    if [ ! -f "$ev" ]; then echo "MISSING $ev"; fail=1; continue; fi
    hits=$("$CHAINSAW" hunt "$ev" -s "$rule" --mapping "$MAP" --json -q | jq length)
    if [ "$kind" = malicious ] && [ "$hits" -lt 1 ]; then echo "FAIL $name: silent on $ev"; fail=1; fi
    if [ "$kind" = benign ] && [ "$hits" -gt 0 ]; then echo "FAIL $name: $hits hit(s) on $ev"; fail=1; fi
  done
done
exit "$fail"
```

A missing fixture fails the build too: "no test" should block a merge just as "failed test" does.

## Lab it
1. **Lab:** a git repo with a `rules/` folder holding two or three of your Sigma rules, a pinned
   `requirements.txt`, [sigma-cli](https://github.com/SigmaHQ/sigma-cli),
   [Chainsaw](https://github.com/WithSecureOpenSource/chainsaw), and a few
   [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) files.
2. **Fixtures:** for each rule, copy a matching sample to `tests/<name>/malicious.evtx`, and export
   a quiet hour from your lab VM's log (`wevtutil epl`) as `benign.evtx`.
3. **Run locally:** `sigma check`, `sigma convert`, then `bash tests/run.sh`. All should pass.
4. **CI:** push the workflow above, open a pull request, and see the job go green.
5. **Break it on purpose:** in a second pull request, "tune" a rule by adding a filter that also
   excludes the malicious case. CI should catch the regression (illustrative output):

    ```text
    Run bash tests/run.sh
    FAIL schtasks_create: silent on tests/schtasks_create/malicious.evtx
    Error: Process completed with exit code 1.
    ```

## Check yourself
1. Which test — positive or negative — guards against a false-positive fix silently breaking a detection?
2. Why pin the Sigma / pySigma / backend versions in CI?
3. How does a purple-team exercise supply test fixtures for this pipeline?
4. Why should a missing test fixture fail the build, not just print a warning?
5. Your benign fixture is one quiet hour from one lab VM. What false-positive risks can it never catch, and where do you find those instead?

## Go deeper
- [SigmaHQ](https://sigmahq.io/) — the community rule library and the format your pipeline tests
- [Detection engineering with Sigma](../40-blue-team/detection-engineering-sigma.md) — writing the rules this pipeline ships
- [Coverage tracking with ATT&CK Navigator](attack-navigator-coverage.md) — generate the coverage layer from the tested rule set
