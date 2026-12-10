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

Standing rules only. Per-phase lessons (tool-version facts, verified D3FEND IDs, sites that block
scripts, facts that needed care) are in [LESSONS.md](LESSONS.md): read the matching section before
similar work, and add new lessons there, not here.

- MkDocs always excludes any `docs/templates/` folder, which is why the templates live in
  `docs/note-templates/`.
- `.gitignore` must use `/resources/` (anchored to the root). A bare `resources/` also ignores the
  generated `docs/resources/` catalog, and CI fails.
- `mkdocs.yml` sets `validation.omitted_files: warn`, so under `--strict` a page in `docs/` must be
  reachable from a `.nav.yml`. Keep planning files like `PLAN.md` and `LESSONS.md` at the repo root.
- **ATT&CK IDs get renumbered.** TA0005 is now **Stealth**; **TA0112 Defense Impairment** holds
  T1685/T1686 (Sigma tag `attack.defense-impairment`; `sigma check` rejects `attack.defense-evasion`).
  An old URL returns 200 through a `meta refresh` page, so `check_links.py` won't flag it. Before landing,
  check every cited ID: `~/cyber-cookbook-data/scratch/tools/attack_check.sh ID…` (`OK` or
  `REDIRECT->newID`), `attack_redirects.py REPO` to sweep all of `docs/`, or offline
  `build_attack_ids.py enterprise-attack.json`. Cite the new ID and write "(formerly T…)". Never cite
  a bare T1562 (it redirects to T1685). Known renames: T1562.001→T1685, T1562.002→T1685.001,
  T1562.004→T1686, T1562.007→T1686.001, T1562.008→T1685.002, T1070.001→T1685.005,
  T1070.002→T1685.006, T1574.002→merged into T1574.001, T1656→T1684.001; RMM software is T1219.002.
- **D3FEND and ATLAS are SPAs** (any path returns 200). Verify each `d3f:` ID against
  `https://d3fend.mitre.org/api/technique/d3f:<Name>.json` (empty/non-JSON = invalid). Invalid:
  `ProcessMemoryTamperingDetection` (use `ProcessCodeSegmentVerification`), `MultifactorAuthentication`
  (it is `Multi-factorAuthentication`), `MandatoryAccessControl`, `StrongCryptography`. Cite `AML.T…`
  as plain text and verify with `atlas_check.py` against `mitre-atlas/atlas-data` `dist/v6/`.
- **OWASP Top 10:2025 is current** (https://top10.owasp.org/2025); A03 is *Software Supply Chain
  Failures*.
- **Guardrails in practice** (content rule 2): C2 and binary exploitation stay at concepts,
  architecture and detection, with CTF practice only. Malware notes ship no samples and no
  acquisition/detonation steps, and every sample-source link (MalwareBazaar, URLhaus, CAPEv2) carries an
  isolated-lab `!!! danger` box. Cloud notes use free tiers and a `!!! warning` cost box. Frame
  offensive notes defender-first.
- **Depth gate for topic notes:** a fenced rule or query under `### Detection in practice`, a real
  Windows tab, a 4–6 step Lab it ending in illustrative expected output, 5 Check-yourself questions,
  ~150–200 lines. Test every rule: `uvx --from sigma-cli sigma check`, YARA via
  `uvx --from yara-python`, jq via `uvx --with jq python -I`, Semgrep via `uvx semgrep --metrics=off`.
  `extract_rules.py OUTDIR NOTES…` pulls Sigma/YARA blocks out for testing; `augment.py NOTE FRAGDIR`
  merges fragments (`.lab` replaces the whole Lab body, boxes included).
- **Case studies:** gate with `case_check.py NOTE` (≥110 lines, 8 sections, ≥4 dated timeline bullets,
  mermaid, ≥4 ATT&CK links, 3–5 Lessons bullets each with a topic link); `ids_check.py`;
  `link_case.py` flips an index row to a link. Keep each tested script byte-identical to the note's
  block. List facts that couldn't be confirmed on `docs/90-case-studies/verification-notes.md`. A DFIR
  Report case has one primary source: corroborate it with a CISA advisory. Number watchlist cases W1,
  W2… in the phase table, README and PLAN.md.
- **Link checking:** a connection reset counts as FAIL; if a site resets only the checker, catalog its
  GitHub repo URL. Add a `KNOWN_BLOCKED` prefix only after confirming the page by hand. Never spoof a
  browser User-Agent; prefer a reachable equivalent URL.
- Running downloaded release binaries is blocked by the auto-mode classifier; verify CLIs from READMEs.
- **Commits carry no AI trailer** (PLAN.md's working method), even if a session reminder asks for one.
- Material for MkDocs reaches end of life on 2027-05-05; its successor Zensical reads `mkdocs.yml`.
  Migration is a future task.
