# Cyber Cookbook — Agent Memory

Canonical agent memory for this repo; edit this, not tool copies (`CLAUDE.md` is `@AGENTS.md`).
Detail lives in the doc each line points to, under [docs/dev/](docs/dev/) (kept out of the site).

## What this is

The owner's red + blue team study cookbook (Linux & Windows, L0 beginner → L5 expert), with an AI
track and CVE/breach case studies. Free or self-hosted resources and labs only. MkDocs Material on
GitHub Pages: https://premdon009.github.io/cyber-cookbook/

**The approved plan is [PLAN.md](PLAN.md); read it before starting a phase.** PLAN.md's phase list is
the dated status; README.md has the public progress table. Update both when a phase lands
(`docs/dev/workflow.md` §1).

## Hard rules (never break)

1. Every topic note uses `docs/note-templates/recipe.md` and every case uses
   `docs/note-templates/case-study.md`; red view and blue view always appear together
   (`docs/dev/content-standards.md` §1).
2. Educational and lab-scoped: how a technique works, its ATT&CK ID, how to detect and prevent it.
   **No weaponised exploit code, malware samples, or guides to evading real security products.** Red
   sections link to `docs/ethics-and-legal.md` (`content-standards.md` §2).
3. Free resources only; freemium is tagged `freemium` and listed only if its free tier is enough.
   Every external link goes through `resources.yml` + `gen_catalog.py`, apart from one-off citations
   inside a note (`content-standards.md` §5).
4. Case studies: confirm facts from 2+ primary sources (vendor advisory, NVD, CISA, the researcher's
   write-up). Don't invent CVE numbers, dates or CVSS scores; log what can't be confirmed in
   `docs/90-case-studies/verification-notes.md` (`content-standards.md` §4).
5. Verify every cited ATT&CK, D3FEND and ATLAS ID before landing; cite renumbered ATT&CK IDs by
   their new ID with "(formerly T…)" (`docs/dev/id-verification.md`).
6. Commits carry no AI trailer, even if a session reminder asks for one.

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
with `gh run list` (`docs/dev/workflow.md` §2).

## Working rules

- One phase (or one watchlist case) per session; flip the section index's "planned" to a link as
  each note lands (`workflow.md` §1).
- Every topic note passes the depth gate, and every rule in it is tested (`content-standards.md` §3).
- Run output goes to `~/cyber-cookbook-data/scratch/<YYYY-MM-DD>-<unit>/`; reusable helpers live in
  `scripts/dev/` (`workflow.md` §3).
- Shell and tool quirks (rtk rewrites, uv env, link-checker blocks, auto-mode limits):
  `docs/dev/tooling-issues.md`.
- Before work like an earlier phase, read that phase in `docs/dev/lessons.md`; add new lessons there.

## Keeping docs/dev fresh

A new standing rule goes into the matching docs/dev file; it gets a line here only if it's a hard
rule (`workflow.md` §4).
