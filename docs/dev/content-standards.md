# Content standards

What every note and case must contain, and the guardrails on offensive content. Indexed from
[AGENTS.md](../../AGENTS.md); not published on the site.

## 1. Templates & note shape

- Every topic note uses `docs/note-templates/recipe.md`; every case uses
  `docs/note-templates/case-study.md`. Red view and blue view always appear together.
- Templates live in `docs/note-templates/`, not `docs/templates/`, because MkDocs always excludes a
  `templates/` folder ([tooling-issues.md](tooling-issues.md) §1).
- Forensics notes are cross-OS *method*, and link `10-linux/forensics-live-response.md` and
  `20-windows/forensics-artifacts.md` for per-OS artifacts. Docker/K8s notes link
  `10-linux/containers-namespaces-cgroups.md`.

## 2. Guardrails in practice

Content rule: educational and lab-scoped. Explain how a technique works, its ATT&CK ID, and how to
detect and prevent it. **No weaponised exploit code, malware samples, or guides to evading real
security products.** Red sections link to `docs/ethics-and-legal.md`. In practice:

- C2 and binary exploitation stay at concepts, architecture and detection only: no implant config, no
  product evasion, no working exploits. Exploitation notes (stack/ROP, heap) are concepts plus CTF
  practice only (ROP Emporium, how2heap, Exploit Education).
- Frame offensive notes defender-first: explain why each control works, and keep hands-on steps
  lab-scoped (the recipe template reads this way).
- **Malware notes ship no samples and no acquisition/detonation steps.** Every sample-source link
  (MalwareBazaar, URLhaus, CAPEv2) carries an isolated-lab `!!! danger` warning box.
- Cloud notes use free tiers and a `!!! warning` cost box.

## 3. Depth gate & rule testing (topic notes)

Before landing a phase, every topic note needs (the 2026-12-02 audit found P5 had slipped to ~98
lines a note; see [lessons.md](lessons.md)):

- a fenced rule or query under `### Detection in practice` in Blue view;
- a real Windows tab (no placeholder comments);
- a 4–6 step Lab it whose last step shows illustrative expected output;
- 5 Check-yourself questions;
- ~150–200 lines.

Test every rule before it lands. Extract the blocks with `scripts/dev/extract_rules.py OUTDIR NOTE…`,
then:

| Rule type | Test |
|---|---|
| Sigma | `uvx --from sigma-cli sigma check` (Sigma tags: [id-verification.md](id-verification.md) §1) |
| YARA | compile via `uvx --from yara-python` |
| jq | `uvx --with jq python -I` (no jq binary here) |
| Semgrep | `uvx semgrep --metrics=off` |

Fragment helper: `scripts/dev/augment.py NOTE FRAGDIR`. `.lab` replaces the whole Lab it body,
including any `!!! warning` box, so re-include cost/lab boxes in the fragment.

## 4. Case studies

- **Facts:** confirm them from 2+ primary sources (vendor advisory, NVD, CISA, the researcher's
  write-up). Don't invent CVE numbers, dates or CVSS scores; if one can't be confirmed, say so and
  list it on `docs/90-case-studies/verification-notes.md`. Keep that page in step when a case is
  revised.
- **Depth gate:** `scripts/dev/case_check.py NOTE`: ≥110 lines, card fields, 8 sections, ≥4 dated
  timeline bullets, a mermaid diagram, ≥4 ATT&CK links, the ethics link, a fenced block under
  `### Detection in practice`, and **3–5** Lessons bullets, each with a topic link.
- **Tested scripts:** keep each tested script in scratch and check it's byte-identical to the note's
  fenced block.
- **Index:** `scripts/dev/link_case.py INDEX 'row text' rel/path.md 'lab text'` flips the row to a
  link.
- **DFIR Report cases** have one primary source for the intrusion itself: corroborate the actor's
  playbook with a CISA #StopRansomware advisory and say so in verification-notes. The DFIR Report
  often runs a flash alert first and the full report months later under a `-2`/`-3` slug; cite both,
  and check the report's numbers against each other.
- **Vendor appliances** need a custom Sigma logsource (e.g. `product: fortimanager` passes
  `sigma check`). When an advisory names one thing two ways, pick one, quote the title unchanged,
  and log it in verification-notes.

## 5. Resources & catalog

- Free resources only. A freemium resource is tagged `freemium` (🟡) and listed only if its free
  tier is enough to learn from.
- Every external link goes through `resources.yml` (add the entry, then run
  `uv run python scripts/gen_catalog.py`), apart from one-off citations inside a note.
- Catalog categories in `resources.yml`: `red-tooling` (scanners, web proxies, crackers,
  relay/poisoning, tunnelling, C2 + its detection, OSINT, reporting), `blue-tooling`, `ad-tooling`,
  `re-exploit`, `ai`, `datasets` (sample sources such as MalwareBazaar/URLhaus), `case-sources`,
  `reference`, `courses`, `online-labs`, `self-hosted-labs`, `awesome`. `blue-tooling`'s "(open
  source)" label is loose: freemium SaaS lives there too, as in `red-tooling`.
- If a site resets only the link checker's connection, catalog its GitHub repo URL instead (e.g.
  `https://github.com/frida/frida` for frida.re; see [tooling-issues.md](tooling-issues.md) §4).
