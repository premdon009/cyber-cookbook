# Workflow

How a phase or case goes from plan to deployed site. Indexed from [AGENTS.md](../../AGENTS.md); not
published on the site.

## 1. Phases & status

- **[PLAN.md](../../PLAN.md) is the approved plan and the dated phase status.** Read it before starting
  a phase. When a phase lands, mark it `✅ DONE <date>` in PLAN.md's phase list and flip its row in
  README.md's public progress table to ✅. AGENTS.md no longer keeps its own copy of the table.
- One phase per session. Each section's `index.md` lists the planned notes; flip "planned" to a link
  as each note is written (`scripts/dev/link_case.py` does this for case-study index rows).
- **Watchlist cases** run one per session and are numbered W1, W2… in PLAN.md and README.md. Where
  new cases come from: `docs/90-case-studies/watchlist.md` (CISA KEV catalog, NVD, vendor PSIRTs,
  Project Zero's "0-days in the wild" sheet, The DFIR Report, Mandiant / Microsoft / Unit 42 blogs). The case rules are in [content-standards.md](content-standards.md) §4.

## 2. Done & shipping

**Done means** all four of these pass:

```bash
unset VIRTUAL_ENV; export NO_MKDOCS_2_WARNING=1
uv run mkdocs build --strict
uv run python scripts/gen_catalog.py --check
uv run python scripts/check_links.py      # 0 FAIL; WARN = check by hand (tooling-issues.md §4)
uv lock --check
```

Then commit with conventional commits (e.g. `feat(linux): ...`, `feat(case-studies): ...`,
`docs(agents): ...`) and push to `main`; the Pages workflow deploys. Check that the run is green
with `gh run list`.

**Commits carry no AI trailer** (no `Co-Authored-By: <AI>`), even if a session reminder asks for one.

## 3. Scratch & helpers

- Run output (tee'd logs, one-off scripts, downloaded STIX/ATLAS data, rule extracts) goes to
  `~/cyber-cookbook-data/scratch/<YYYY-MM-DD>-<unit>/`, never `~` or the repo. A unit's folder may be
  deleted once its work is merged.
- Reusable helpers live in `scripts/dev/` (committed). Run Python ones with `python3 -I`.

| Helper | Usage | What it does |
|---|---|---|
| `attack_check.sh` | `attack_check.sh T1558.003 …` (or IDs on stdin) | `OK` or `REDIRECT->newID` per ATT&CK ID, from the live site |
| `attack_redirects.py` | `attack_redirects.py REPO` | sweeps every ATT&CK ID in `docs/` (skips `docs/dev/`) for redirects |
| `build_attack_ids.py` | `build_attack_ids.py enterprise-attack.json > attack_ids.tsv` | offline ID, status, replacement (`revoked-by`), name |
| `ids_check.py` | `ids_check.py attack_ids.tsv FILE…` | flags unknown, revoked or deprecated ATT&CK IDs linked in notes |
| `atlas_check.py` | `uvx --with pyyaml python -I atlas_check.py ATLAS.yaml FILE…` | every cited `AML.T/M/CS` ID exists in the ATLAS release |
| `case_check.py` | `case_check.py NOTE…` | case-study depth gate ([content-standards.md](content-standards.md) §4) |
| `link_case.py` | `link_case.py INDEX 'row text' rel/path.md ['lab text']` | flips a planned index row to a link |
| `extract_rules.py` | `extract_rules.py OUTDIR NOTE…` | pulls fenced Sigma (`.yml`) and YARA (`.yar`) blocks out for testing |
| `augment.py` | `augment.py NOTE FRAGDIR` | inserts `.blue` / `.lab` / `.q` / `.tabs` fragments into a recipe note |
| `stub_ollama.py` | `stub_ollama.py [PORT]` | stub of Ollama's `/api/chat` for offline AI-lab tests (not a model) |

Fetch the inputs `build_attack_ids.py` and `atlas_check.py` need into scratch; see
[id-verification.md](id-verification.md).

## 4. Keeping docs/dev fresh

- A new standing rule goes into the matching file here: content shape → `content-standards.md`, ID
  checks → `id-verification.md`, a tool or environment quirk → `tooling-issues.md` (next free number),
  process → this file. It gets a line in AGENTS.md only if it's a hard rule.
- A one-off lesson from a phase goes into [lessons.md](lessons.md) under that phase.
- `docs/dev/` is excluded from the site (`mkdocs.yml` `exclude_docs`), but `check_links.py` still checks its
  links, so keep them live.
