# Cyber Cookbook — Agent Memory

The owner's red + blue team study cookbook (Linux & Windows, L0 beginner → L5 expert), with an AI
track and CVE/breach case studies. Free or self-hosted resources and labs only. Built with MkDocs
Material and published to GitHub Pages: https://premdon009.github.io/cyber-cookbook/

**The approved plan is [PLAN.md](PLAN.md). Read it before starting a phase.**

## Phase status (update this table when a phase lands)

| Phase | Scope | Status |
|---|---|---|
| P0 | Scaffold, catalog, roadmap, home lab, templates, CI | ✅ 2026-11-17 |
| P1 | `docs/00-foundations/` + `docs/10-linux/` (+ searching & locating note) | ✅ 2026-11-30 |
| P2 | `docs/20-windows/` (incl. Active Directory) | ✅ 2026-12-02 |
| P3 | `docs/30-red-team/` | ✅ 2026-12-02 |
| P4 | `docs/40-blue-team/` | ✅ 2026-12-02 |
| P5 | `docs/50-purple-team/`, `60-cloud-containers/`, `70-specialties/` | ✅ 2026-12-02 |
| P6 | `docs/80-ai/` + `docs/lab/ai-lab.md` | ✅ 2026-12-02 |
| P7a | `docs/90-case-studies/`: the 36 planned cases | ✅ 2026-12-04 |
| P8a | Enterprise SOC tooling: Sentinel/KQL + osquery recipes | ✅ 2026-12-10 |
| P8b | EDR/XDR internals, corporate egress & C2 stealth (concept + detection) | ✅ 2026-12-10 |
| P8c | PAM, data governance/DLP, email security gateways | ✅ 2026-12-10 |
| P8d | `docs/arsenal/` tool-card section, Bandit 0→34, resources audit | ✅ 2026-12-10 |
| P8e | Compliance & product security primer (NIST CSF, EU CRA, SSDLC) | ✅ 2026-12-10 |
| P8f | FDE track, 45-day sprint, global integration pass | ✅ 2026-12-10 |
| P7b | 2025–26 researched incidents (Citrix Bleed 2, Cisco ASA/ArcaneDoor, Shai-Hulud, Salesloft Drift) + cross-link pass | ✅ 2026-12-10 |
| W1 | Watchlist case: RDP password spray → RansomHub (DFIR Report 2025) | ✅ 2026-12-10 |
| W2 | Watchlist case: Bing SEO poisoning → Bumblebee → Akira (DFIR Report 2026) | ✅ 2026-12-10 |
| W3 | Watchlist case: FortiJump, FortiManager CVE-2024-47575 (Fortinet, Mandiant 2024) | ✅ 2026-12-10 |

One phase per session. Each section's `index.md` lists the planned notes; flip "planned" to a
link as each note is written. Keep `README.md`'s progress table in sync.

## Content rules (never break)

1. Every topic note uses `docs/note-templates/recipe.md`, and every case uses
   `docs/note-templates/case-study.md`. Red view and blue view always appear together.
2. Educational and lab-scoped: explain how a technique works, its ATT&CK ID, and how to detect and
   prevent it. **No weaponised exploit code, malware samples, or guides to evading real security
   products.** Red sections link to `docs/ethics-and-legal.md`.
3. Free resources only. A freemium resource is tagged `freemium` and listed only if its free tier
   is enough to learn from. Every external link goes through `resources.yml` (add the entry, then
   run `gen_catalog.py`), apart from one-off citations inside a note.
4. Case studies: confirm facts from 2+ primary sources (vendor advisory, NVD, CISA, the researcher's
   write-up). Don't invent CVE numbers, dates or CVSS scores; if one can't be confirmed, say so.

## Commands

```bash
unset VIRTUAL_ENV; export NO_MKDOCS_2_WARNING=1   # outer venvs confuse uv; silence MkDocs EOL banner
uv sync
uv run mkdocs serve                               # preview at http://127.0.0.1:8000
uv run python scripts/gen_catalog.py              # after editing resources.yml
uv run python scripts/check_links.py              # 0 FAIL required; WARN = check by hand, then add to KNOWN_BLOCKED
uv run python scripts/fetch_resources.py --dry-run
```

**Done means** all four of these pass: `uv run mkdocs build --strict`, `gen_catalog.py --check`,
`check_links.py` (0 fail), `uv lock --check`. Then commit (conventional commits, e.g.
`feat(linux): ...`) and push to `main`; the Pages workflow deploys. Check that the run is green
with `gh run list`.

## Gotchas

- MkDocs always excludes any `docs/templates/` folder, which is why the templates live in
  `docs/note-templates/`.
- `.gitignore` must use `/resources/` (anchored to the root). A bare `resources/` also ignores the
  generated `docs/resources/` catalog, and CI fails.
- `mkdocs.yml` sets `validation.omitted_files: warn`, so under `--strict` a page in `docs/` must be
  reachable from a `.nav.yml` (folders listed in `docs/.nav.yml` include their pages automatically).
  Keep planning files like `PLAN.md` at the repo root, not in `docs/`.
- **ATT&CK IDs get renumbered.** The current release split the old Defense Evasion tactic: TA0005 is now **Stealth**, and the new
  **TA0112 Defense Impairment** holds T1685/T1686 (Sigma tag `attack.defense-impairment`;
  `sigma check` rejects `attack.defense-evasion`). It moved several techniques (e.g.
  T1562.001 → T1685, T1562.004 → T1686, T1070.002 → T1685.006). The old URL still returns 200, but
  it's only a `meta refresh` redirect page, so `check_links.py` won't flag it. Before landing a phase,
  fetch each cited technique page and make sure it isn't a redirect. Cite the new ID and write
  "(formerly T…)" after it.
  More seen in P2: T1070.001 → T1685.005, T1562.002 → T1685.001, T1574.002 → merged into T1574.001.
  Helper: `~/cyber-cookbook-data/scratch/tools/attack_check.sh T1558.003 …` (or IDs on stdin)
  prints `OK` or `REDIRECT->newID` for each.
  P3 added no new renames: all 41 cited IDs checked OK.
  P4: the parent **T1562 "Impair Defenses" now redirects to T1685** — its sub-techniques were
  promoted to top-level IDs (T1562.001→T1685, T1562.002→T1685.001, T1562.004→T1686), so never cite
  a bare T1562 link; cite the specific promoted ID and write "(formerly T1562.00x)". All other 17
  P4 IDs checked OK. **D3FEND is a SPA** (any path returns 200, so `check_links.py` cannot catch a
  wrong ID): verify each cited `d3f:` technique against `https://d3fend.mitre.org/api/technique/d3f:<Name>.json`
  (empty/non-JSON = invalid). `ProcessMemoryTamperingDetection` does NOT exist; use
  `ProcessCodeSegmentVerification` for memory-injection detection.
- **P3 added a `red-tooling` catalog category** (scanners, web proxies, crackers, relay/poisoning,
  tunnelling, C2 + its detection, OSINT, reporting). The red-team guardrails in content rule 2 held:
  C2 and binary exploitation stay at concepts, architecture and detection only — no implant config,
  no product-evasion, no working exploits. Keep offensive notes framed defender-first (explain why
  each control works, keep hands-on steps lab-scoped), which is also how the recipe template reads.
- **OWASP Top 10:2025 is the current release** (list at https://top10.owasp.org/2025; `owasp.org/Top10/2025/`
  308-redirects to it). A03 is now *Software Supply Chain Failures*; use 2025 names in later phases.
- **P4 added blue-team tooling to `blue-tooling`/`datasets`/`reference`** (YARA, capa, oletools,
  Didier Stevens, CyberChef, Autopsy, Timesketch, RegRipper 4.0, Arkime, NetworkMiner, MISP, OpenCTI,
  DFIR-IRIS, TheHive, Loki, CAPEv2, sigma-cli, pySigma, plus freemium services VirusTotal 🟡,
  Hybrid Analysis 🟡, urlscan.io 🟡, PhishTool 🟡, NetworkMiner 🟡; sample sources MalwareBazaar/URLhaus
  under `datasets`). `blue-tooling`'s "(open source)" label is loose — freemium SaaS lives there too,
  as in P3's red-tooling. **Malware notes ship no samples and no acquisition/detonation steps**; every
  sample-source link (MalwareBazaar, URLhaus, CAPEv2) carries an isolated-lab `!!! danger` warning box.
  Forensics notes are cross-OS *method* and link `10-linux/forensics-live-response.md` +
  `20-windows/forensics-artifacts.md` for per-OS artifacts.
- **P5 added cloud/container/OSINT/mobile tooling** across `reference`/`courses`/`blue-tooling`/
  `red-tooling`/`re-exploit` (18 entries): Hacking the Cloud, OWASP MAS, OST2; Prowler, ScoutSuite,
  Trivy, kube-bench, VECTR (purple, self-hosted); Pacu, stratus-red-team, ROADtools, recon-ng,
  Sherlock, Maltego CE 🟡; MobSF, apktool, jadx, Frida. All 34 cited ATT&CK IDs checked OK (no P5
  renames); the Android note cites **Mobile** ATT&CK (T1444, T1409) — a separate matrix, URLs verified
  by hand. Exploitation notes (stack/ROP, heap) are concepts + CTF practice only (ROP Emporium,
  how2heap, Exploit Education) — no working exploits; cloud notes use free-tier + `!!! warning` cost
  boxes; Docker/K8s link `10-linux/containers-namespaces-cgroups.md`. New valid D3FEND IDs used:
  `Multi-factorAuthentication` (**note the hyphen** — `MultifactorAuthentication` is INVALID),
  `SystemCallFiltering`, `ProcessSegmentExecutionPrevention`, `StackFrameCanaryValidation`,
  `Hardware-basedProcessIsolation`, `ExecutableAllowlisting`, `CredentialRotation`, `AccountLocking`,
  `UserAccountPermissions`, `SystemConfigurationPermissions`, `NetworkTrafficFiltering`,
  `MessageEncryption`, `CertificatePinning`, `CredentialTransmissionScoping`,
  `ApplicationConfigurationHardening`. INVALID (do not use): `MandatoryAccessControl`, `StrongCryptography`.
- **check_links.py counts a connection-reset as FAIL, not WARN.** `https://frida.re/` resets the
  checker's connection (bot-block) though it's live in a browser, so it catalogs as
  `https://github.com/frida/frida` instead. If a site resets only the checker, prefer its GitHub repo URL.
- **Depth check before landing a phase** (2026-12-02 audit found P5 had slipped to ~98 lines/note,
  with no concrete rules and filler Windows tabs). Every topic note needs: a fenced rule or query under
  `### Detection in practice` in Blue view, a real Windows tab (no placeholder comments), a 4–6 step
  Lab it whose last step shows illustrative expected output, and 5 Check-yourself questions;
  ~150–200 lines. P4 now averages 189, P5 184. Test every rule before it lands: `uvx --from sigma-cli
  sigma check`, YARA compile via `uvx --from yara-python`, jq filters via `uvx --with jq python -I`
  (no jq binary here), Semgrep via `uvx semgrep --metrics=off`. Fragment helper:
  `~/cyber-cookbook-data/scratch/tools/augment.py NOTE FRAGDIR` (`.lab` replaces the whole Lab it
  body, including any `!!! warning` box, so re-include cost/lab boxes). T1562.008 → **T1685.002**,
  T1562.007 → T1686.001. The audit also added Semgrep CE, Gitleaks, TruffleHog, dnstwist,
  Canarytokens, testssl.sh, sslscan and checksec to the catalog. Running downloaded release binaries
  (e.g. Chainsaw) is blocked by the session's auto-mode classifier — verify CLIs from READMEs instead.
- **P6 (AI track) lessons.**
  - **ATLAS:** the site is a SPA, so cite `AML.T…` IDs as plain text. Verify each against the release
    YAML (`mitre-atlas/atlas-data` `dist/v6/`; the old `dist/ATLAS.yaml` is deprecated) with
    `uvx --with pyyaml python -I ~/cyber-cookbook-data/scratch/tools/atlas_check.py ATLAS.yaml FILES`.
    AML.T0056/T0057 are absent in 2026.11; the OWASP/ATLAS note cites them on purpose as stale examples.
  - **Offline ATT&CK renames:** `tools/build_attack_ids.py enterprise-attack.json` (from
    `mitre-attack/attack-stix-data`) prints ID, status and replacement via `revoked-by`.
  - **Tool facts that changed:**
    - garak 0.17 uses `--spec probes.<family>`; `--probes` is deprecated. There is no `--system_prompt`
      flag (set `run.system_prompt` in a config YAML). Reports go to `~/.local/share/garak/garak_runs/`.
      Install a CPU torch first.
    - promptfoo generates red-team tests remotely by default; set
      `PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION=true`. Its JSON schema doesn't check plugin IDs,
      and it needs Node 22.22+ or 24.15+ (Node isn't installed here).
    - LLM Guard has been archived since July 2026.
    - Llama Guard 3 on Ollama has categories S1–S13 and detects content harm, not injection.
    - MCP spec 2026-07-28 is stateless.
    - PyTorch 2.6 defaults to `weights_only=True`.
    - Open WebUI defaults to `0.0.0.0` and `FORWARDED_ALLOW_IPS=*`.
  - **Testing without a model:** stub Ollama's `/api/chat` with a small `http.server`
    (`scratch/2026-12-02-p6/n16/stub_ollama.py`). Test PS 5.1 by copying to `/mnt/c/Users/Public/<dir>`
    and running `powershell.exe -NoProfile -ExecutionPolicy Bypass`; Windows reaches WSL's
    `127.0.0.1:11434`. Docker is unavailable in this WSL.
  - **Other gotchas:**
    - DuckDB shows timestamps in local time (IST) unless you `SET TimeZone = 'UTC'`.
    - `genai.owasp.org` returns 403 to `check_links.py` (WARN) but is live in a browser.
- **P7a (case studies) lessons.**
  - **Helpers** in `~/cyber-cookbook-data/scratch/tools/`: `case_check.py NOTE` (depth gate: ≥110
    lines, card fields, 8 sections, ≥4 dated timeline bullets, mermaid, ≥4 ATT&CK links, ethics link,
    fenced block under `### Detection in practice`, **3–5** Lessons bullets each with a topic link),
    `ids_check.py`, `link_case.py INDEX 'row text' rel/path.md 'lab text'` (flips an index row to a link).
    Keep each tested script in scratch and check it's byte-identical to the note's fenced block.
  - **ATT&CK rename seen in P7a:** T1656 Impersonation → **T1684.001** Social Engineering: Impersonation.
  - **Unreadable to scripts:** SEC EDGAR and HHS pages return 403 to curl; the Aim Security blog 403s
    (use a web.archive.org copy). archive.org refuses or resets bursts of connections, which is why
    `check_links.py` now retries, then re-probes refused URLs one at a time after the burst;
    cite archive copies sparingly and prefer a live original (e.g. `justice.gov/archives/...`).
  - **Facts that needed care:** `EnableCertPaddingCheck` is a REG_DWORD `1` set under both `Wintrust\Config`
    and its `Wow6432Node` twin; Citrix Bleed's session-kill commands come from Citrix's blog (Mandiant's
    list differs slightly); OpenSSH 9.8 changed the "Timeout before authentication" log line, so a
    regreSSHion hunt must match both formats; CrowdStrike's own remediation hub inverts the RCA's
    20-vs-21 field counts (follow the RCA).
  - **Testing gotchas:** a semicolon inside a SQL comment breaks the split-on-`;` DuckDB runner;
    `reagentc /info` needs elevation and otherwise prints "Operation failed: 5", so readiness scripts
    must match Enabled/Disabled explicitly and fall back to `[CHECK]`.
  - Facts the cases couldn't confirm are listed on `docs/90-case-studies/verification-notes.md`;
    keep it in step when a case is revised.
- **Watchlist cases (W1+) lessons.** Number them W1, W2… in the phase table, README and PLAN.md.
  T1219 is now "Remote Access Tools", with RMM/remote-desktop software at **T1219.002**. When piping
  `uvx … sigma convert` output into a file, keep only the `SELECT` line, because uvx's "Installed N
  packages" goes to the same stream. A DFIR Report case has one primary source for the intrusion
  itself; corroborate the actor's playbook with a CISA #StopRansomware advisory and say so in
  verification-notes.
  The DFIR Report often runs a flash alert first and the full report months later under a `-2`/`-3`
  slug; cite both, and check the report's own numbers against each other (W2's GB totals and
  day numbering disagree between passages).
  W3 (FortiJump) showed vendor appliances need a custom Sigma logsource (`product: fortimanager`
  passes `sigma check`) and that a vendor advisory can name the same daemon two ways (`fgfmsd` in the
  title, `fgfmd` in the body): pick one, quote the title unchanged, and log it in verification-notes.
- **Link WARNs (2026-12-10 pass):** `check_links.py` has a reviewed `KNOWN_BLOCKED` prefix list
  (genai.owasp.org, sec.gov EDGAR, horizon3, Cisco CSA, GAO, Intel, Splunk, HHS, ISO) reported as
  KNOWN. Only add a prefix after confirming the page by hand (browser, the web-fetch agent, or a recent
  Wayback 200 via `archive.org/wayback/available`). Never spoof a browser User-Agent to get past a
  bot-block: the session's auto-mode classifier rejects it. Prefer a reachable equivalent where one
  exists (zeek.org → docs.zeek.org, volatilityfoundation.org → volatility3.readthedocs.io).
  cryptohack.org times out from this machine and from Wayback's lookup; it stays a WARN until checked.
- **Commits carry no AI trailer** (PLAN.md's working method), even if a session reminder asks for one.
- Material for MkDocs reaches end of life on 2027-05-05. Its successor, Zensical, reads `mkdocs.yml`;
  a migration is a future task, not urgent.
