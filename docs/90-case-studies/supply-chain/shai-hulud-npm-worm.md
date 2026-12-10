# Shai-Hulud: a self-replicating worm in the npm registry (2025–2026)

| | |
|---|---|
| **Date** | first compromise 2025-09-14 (Socket); public analyses 2025-09-15/16; CISA alert 2025-09-23. A larger second wave ("Sha1-Hulud: The Second Coming") went public 2025-11-24, and copycat waves ran through 2026 |
| **CVE / CVSS** | n/a — this is a supply-chain worm, not a single product bug. One tracker assigned CVE-2026-45321 to the campaign (single source; see [verification notes](../verification-notes.md)) |
| **CISA KEV** | n/a. CISA published an alert on 2025-09-23 but no KEV entry (it is not a product CVE) |
| **Affected** | the public npm registry. Wave 1 removed **more than 500 packages** (GitHub); the seed was `@ctrl/tinycolor` 4.1.1/4.1.2 (~2M weekly downloads). Wave 2 trojanized several hundred packages and created **more than 25,000** GitHub repositories across ~350 user accounts |
| **Bug class** | supply-chain compromise of software dependencies: a stolen maintainer token is used to publish trojanized package versions whose install-time script steals more tokens and republishes further packages — a worm |
| **Impact** | theft of npm, GitHub and cloud credentials from developer machines and CI; propagation to every package a compromised maintainer owns; in the second wave, a destructive fallback that wipes the home directory when it can't get a token |

## Timeline
- **2025-08-26**: the **Nx / "s1ngularity"** compromise — a `pull_request_target` workflow injection
  steals an `NPM_TOKEN` and trojanizes Nx packages. A precursor that showed token theft through CI.
- **2025-09-14 17:58 UTC**: the first Shai-Hulud compromise; `@ctrl/tinycolor` is trojanized. GitHub
  is notified the same day.
- **2025-09-15/16**: StepSecurity, Socket, Wiz, Semgrep and Aikido publish analyses; the worm's
  self-propagation is confirmed.
- **2025-09-22**: GitHub reports removing **more than 500** affected packages and blocking uploads
  that carry the indicators.
- **2025-09-23**: CISA publishes an alert with defensive guidance.
- **2025-11-24**: the second wave, "Sha1-Hulud: The Second Coming", goes public — several hundred
  packages and **25,000+** exfiltration repositories.
- **2025-12-09**: npm permanently revokes legacy "classic" tokens, moves to short-lived session
  tokens, and caps granular write tokens at 90 days.
- **2026-04-29**: a smaller "Mini Shai-Hulud" wave begins, adding editor/agent persistence.
- **2026-05-11**: the TanStack wave abuses **build provenance / trusted publishing** (below); the
  worm's source leaks the next day, enabling copycats.
- **2026-07-08**: npm 12 ships with install scripts **disabled by default**.

## How it works
npm packages can declare **lifecycle scripts** — `preinstall`, `install`, `postinstall` — that run
automatically on the installing machine. The worm lives in that automation.

1. **A trojanized version publishes.** Using a stolen maintainer token, the attacker publishes a new
   version of a legitimate package whose `postinstall` (wave 1) or `preinstall` (wave 2) runs a bundled
   loader — `node bundle.js` (~3.6 MB), or a Bun-based `setup_bun.js` / `bun_environment.js`.
2. **It harvests secrets.** The loader dumps environment variables and `.npmrc`, runs **TruffleHog**
   over the filesystem, and queries cloud metadata endpoints and secret managers for AWS keys, GitHub
   tokens and more.
3. **It exfiltrates in the open.** Wave 1 posted to a `webhook.site` endpoint and created a **public
   GitHub repo named `Shai-Hulud`** with the stolen data and a `shai-hulud-workflow.yml` workflow; it
   also flipped victims' private repos to public, described "Shai-Hulud Migration". Wave 2 wrote the
   data to public repos described "Sha1-Hulud: The Second Coming." and registered a self-hosted runner
   named `SHA1HULUD`.
4. **It republishes to spread.** With a validated npm token it lists up to ~20 packages that
   maintainer owns, bumps each version, and force-publishes the trojanized build — so every downstream
   project that installs one of *those* becomes a new source. That is the worm loop.
5. **It fights removal.** The second wave added a destructive fallback: if it can't obtain GitHub or
   npm access, it wipes the user's home directory. The 2026 "Mini" wave added persistence through a
   dropped `.claude/settings.json` (an agent `SessionStart` hook) and `.vscode/tasks.json`, so
   **revoke the stolen token only after removing persistence**, or the dead-man switch fires.

```mermaid
flowchart LR
  A[stolen maintainer<br/>npm token] --> B[publish trojanized version<br/>pre/postinstall loader]
  B --> C[install-time script runs<br/>on dev machine / CI]
  C --> D[TruffleHog + env/.npmrc<br/>harvest npm/GitHub/cloud secrets]
  D --> E[exfil to public GitHub repo<br/>'Shai-Hulud' / webhook.site]
  D --> F[use stolen npm token:<br/>republish ~20 owned packages]
  F --> B
```

!!! warning "Provenance is not trust (the 2026 TanStack wave)"
    In the 2026 TanStack wave the malicious versions carried **valid build provenance**: the payload
    abused **GitHub Actions OIDC** and npm **trusted publishing** from inside a real pipeline, so the
    attestation was genuine. The lesson vendors drew: provenance proves *which pipeline* built a
    package, not that the pipeline was *trustworthy*. Attestation is necessary, not sufficient.

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Initial access | Trojanized dependency published to npm | [T1195.001 Compromise Software Dependencies and Development Tools](https://attack.mitre.org/techniques/T1195/001/) |
| Execution | Install-time lifecycle script runs a JS/Bun loader | [T1059.007 JavaScript](https://attack.mitre.org/techniques/T1059/007/) |
| Credential access | `.npmrc`, env vars and files scraped for secrets | [T1552.001 Credentials In Files](https://attack.mitre.org/techniques/T1552/001/) |
| Credential access | Cloud metadata / secret managers queried | [T1552.005 Cloud Instance Metadata API](https://attack.mitre.org/techniques/T1552/005/) |
| Credential access | npm and GitHub tokens stolen and validated | [T1528 Steal Application Access Token](https://attack.mitre.org/techniques/T1528/) |
| Exfiltration | Data pushed to attacker-created public GitHub repos | [T1567.001 Exfiltration to Code Repository](https://attack.mitre.org/techniques/T1567/001/) |
| Impact | Home-directory wipe when no token is obtained (wave 2) | [T1485 Data Destruction](https://attack.mitre.org/techniques/T1485/) |

Only T1195.001 is cited by a primary source (Unit 42, for the @antv wave); the rest is the cookbook's
mapping. The worm loop (republish → reinstall) makes T1195.001 both initial access and propagation.

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). Publishing malware to a public registry is a crime;
the authorised analogue is reviewing *your own* dependency supply chain and CI token hygiene.

- **What runs at install time?** Every `preinstall`/`postinstall` in your tree is code you execute on
  every `npm install`, in CI and on laptops ([web supply-chain failures](../../30-red-team/web-owasp-top10.md)).
- **Where do your publish tokens live, and how long?** A long-lived `NPM_TOKEN` in CI is the whole
  prize; short-lived OIDC and trusted publishing shrink the window ([CI/CD & container security](../../60-cloud-containers/docker-security.md)).
- **Can a fork's code reach your secrets?** `pull_request_target` running untrusted PR code with
  repository secrets was the entry for the precursor compromises.
- **Secrets in developer environments are reachable.** TruffleHog finds what a careless `.env` or
  `.npmrc` leaves lying around; the attacker runs the same tool.

## Use case: defender side
- **Signals:**
  - a dependency whose `preinstall`/`postinstall` runs `node bundle.js`, `node setup_bun.js` or
    `setup.mjs`, or an unexpected Bun download in CI;
  - loader files on disk (`bundle.js`, `bun_environment.js` — the wave-2 build was ≥ 9,437,184 bytes);
  - GitHub audit-log events creating public repos named or described **Shai-Hulud**, **Shai-Hulud
    Migration**, **Sha1-Hulud: The Second Coming.** or **A Mini Shai-Hulud has Appeared**; a
    `CreateEvent` quickly followed by a `PublicEvent`; a self-hosted runner named `SHA1HULUD`;
  - `trufflehog filesystem /` running in CI; `npm publish --force`; outbound to `webhook.site`;
  - dropped `.claude/settings.json` or `.vscode/tasks.json` you didn't author (2026 persistence).
- **Ready-made content:** IOC lists and detections from StepSecurity, Socket, Wiz, Semgrep (its
  `detect-shai-hulud-backdoor` rule) and Unit 42; CISA's alert recommends blocking `webhook.site` and
  pinning to versions published before 2025-09-16.
- **Mitigation:**
  - install with `--ignore-scripts` (or `ignore-scripts=true`) and commit lockfiles; adopt a release-age
    cooldown (pnpm `minimumReleaseAge`) so a malicious version isn't installed the minute it lands;
  - move publishing to **OIDC trusted publishing** with short token lifetimes; stop using long-lived
    classic tokens (npm revoked them on 2025-12-09);
  - never run fork code with secrets via `pull_request_target`; rotate any npm/GitHub/cloud credentials
    that touched an affected machine;
  - **remove persistence (`.claude/settings.json`, `.vscode/tasks.json`) before revoking tokens**, or
    the home-wipe fallback may fire.
- **In CI:** scope the publish token to one package, require review for workflow changes, and alert on
  new `.github/workflows/*.yml` files appearing in a push ([threat hunting](../../40-blue-team/threat-hunting.md)).

### Detection in practice
The fastest local check is to read every dependency's lifecycle scripts and look for the worm's loader
pattern and its dropped files. This scans an installed tree:

```python
"""shai_hulud_scan.py - scan an npm dependency tree for Shai-Hulud worm indicators (no malware here).
The worm (2025-2026 npm waves) trojanizes packages so an install-time lifecycle hook runs a bundled
loader that steals tokens and republishes the maintainer's other packages. This flags the public
indicators from StepSecurity/Socket/Wiz/Unit 42/CISA, per package.json:
  hook      a preinstall/postinstall/install script that runs a known loader
            (bundle.js, setup_bun.js, setup.mjs, setup_bun) - the worm's entry point;
  loader    a loader file present on disk, with a size note for bun_environment.js
            (>= 9,437,184 bytes is the reported wave-2 size);
  persist   a dropped .claude/settings.json or .vscode/tasks.json (2026 persistence).
Usage: python3 shai_hulud_scan.py <dir-with-node_modules> ...   Exit status 1 if anything is flagged."""
import json
import re
import sys
from pathlib import Path

HOOK_CMD = re.compile(r"\b(bundle\.js|setup_bun(?:\.js)?|setup\.mjs)\b")
LOADERS = {"bundle.js", "setup_bun.js", "setup.mjs", "bun_environment.js"}
HOOKS = ("preinstall", "install", "postinstall")
BUN_ENV_WAVE2 = 9_437_184

flagged = False

def flag(kind, detail):
    global flagged
    flagged = True
    print(f"[{kind:7}] {detail}")

for root in sys.argv[1:]:
    base = Path(root)
    for pj in base.rglob("package.json"):
        try:
            scripts = json.loads(pj.read_text(encoding="utf-8", errors="replace")).get("scripts", {})
        except (ValueError, OSError):
            continue
        for hook in HOOKS:
            cmd = scripts.get(hook, "")
            if isinstance(cmd, str) and HOOK_CMD.search(cmd):
                flag("hook", f"{pj}  {hook}: {cmd!r}")
    for f in base.rglob("*"):
        if f.is_file() and f.name in LOADERS:
            note = ""
            if f.name == "bun_environment.js" and f.stat().st_size >= BUN_ENV_WAVE2:
                note = f"  size={f.stat().st_size} (>= wave-2 {BUN_ENV_WAVE2})"
            flag("loader", f"{f}{note}")
    for rel in (".claude/settings.json", ".vscode/tasks.json"):
        p = base / rel
        if p.exists():
            flag("persist", str(p))

sys.exit(1 if flagged else 0)
```

A `hook` plus a `loader` in the same package is a strong signal; a lone `persist` hit on a developer
box means hunt that machine's shell history and token store ([malware analysis: static](../../40-blue-team/malware-analysis-static.md)).

## Lab it
Never fetch a real trojanized package. Build a harmless stand-in tree and test the scanner.

1. **Make a benign dependency.** Create `project/node_modules/left-pad/package.json` with a normal
   `test` script and nothing else.
2. **Make a trojanized one.** Create `project/node_modules/@ctrl/tinycolor/package.json` with
   `"postinstall": "node bundle.js"` and an empty `bundle.js` beside it.
3. **Add a wave-2 loader.** Create a second package with `"preinstall": "node setup_bun.js"` and a
   `bun_environment.js` padded past 9,437,184 bytes.
4. **Drop a persistence file.** Write `project/.claude/settings.json` with a fake `SessionStart` hook.
5. **Scan.** `python3 shai_hulud_scan.py project`. `left-pad` must not appear; the two trojanized
   packages, the oversized loader and the persistence file should.
6. **Expected output** (illustrative; file order may vary):

    ```text
    [hook   ] project/node_modules/@ctrl/tinycolor/package.json  postinstall: 'node bundle.js'
    [hook   ] project/node_modules/@evil/pkg/package.json  preinstall: 'node setup_bun.js'
    [loader ] project/node_modules/@ctrl/tinycolor/bundle.js
    [loader ] project/node_modules/@evil/pkg/bun_environment.js  size=9500000 (>= wave-2 9437184)
    [persist] project/.claude/settings.json
    ```

## Lessons
- Install-time scripts run arbitrary code on every machine that installs; default to `--ignore-scripts`
  and vet the exceptions ([software supply-chain failures](../../30-red-team/web-owasp-top10.md)).
- A long-lived publish token is a worm's fuel; short-lived OIDC trusted publishing and per-package
  scopes shrink the blast radius ([CI/CD & container security](../../60-cloud-containers/docker-security.md)).
- Build provenance proves *which* pipeline built a package, not that the pipeline was safe — attestation
  is necessary, not sufficient ([AI model supply chain](../../80-ai/model-supply-chain.md) draws the same line for models).
- Remediate in the right order: pull persistence, *then* rotate tokens, because the worm added a wipe
  that triggers on token loss ([incident response](../../40-blue-team/incident-response-lifecycle.md)).
- Compare [xz-utils](xz-utils.md) (a human social-engineering a backdoor over months) and
  [SolarWinds SUNBURST](solarwinds-sunburst.md) (a build-system compromise): three different routes
  into the same trusted-update trust ([threat intelligence](../../40-blue-team/threat-intelligence.md)).

## Sources
- [CISA alert: widespread supply chain compromise impacting npm ecosystem](https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem) (2025-09-23): worm behaviour, block `webhook.site`, pin pre-2025-09-16 versions
- [GitHub blog: our plan for a more secure npm supply chain](https://github.blog/security/supply-chain-security/our-plan-for-a-more-secure-npm-supply-chain/): >500 packages removed, token and 2FA changes, trusted publishing
- [StepSecurity: Shai-Hulud npm supply chain attack](https://www.stepsecurity.io/blog/ctrl-tinycolor-and-40-npm-packages-compromised): seed package, bundle.js behaviour, IOCs
- [Socket: Shai-Hulud worm analysis](https://socket.dev/blog/ongoing-supply-chain-attack-targets-crowdstrike-npm-packages): first-compromise timing, package counts, repo IOCs
- [Wiz: Shai-Hulud 2.0 supply-chain attack (second wave)](https://www.wiz.io/blog/shai-hulud-2-0-ongoing-supply-chain-attack): 25,000+ repos, setup_bun.js, exfil-repo mitigation
- [Semgrep: Sha1-Hulud: The Second Coming of the npm worm](https://semgrep.dev/blog/2025/digging-for-secrets-sha1-hulud-the-second-coming-of-the-npm-worm/): preinstall/Bun loader, SHA1HULUD runner, detection rule
- [Unit 42 (Palo Alto): npm supply-chain worm threat brief](https://unit42.paloaltonetworks.com/npm-supply-chain-attack/): ATT&CK T1195.001, home-wipe fallback, @antv wave, hunting queries
- [Aikido: Mini Shai-Hulud is back — TanStack and ~160 packages compromised](https://www.aikido.dev/blog/mini-shai-hulud-is-back-tanstack-compromised): trusted publishing, provenance and GitHub Actions OIDC abuse
- [Nx / s1ngularity advisory GHSA-cxm3-wv7p-598c](https://github.com/nrwl/nx/security/advisories/GHSA-cxm3-wv7p-598c): the precursor `pull_request_target` token theft
