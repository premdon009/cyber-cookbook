# Known tool and environment issues

A numbered log of quirks in the tools and this machine. Indexed from [AGENTS.md](../../AGENTS.md);
not published on the site. Add a new issue at the next free number and never renumber.

## 1. MkDocs build

- MkDocs always excludes any `docs/templates/` folder, which is why the templates live in
  `docs/note-templates/`.
- `mkdocs.yml` sets `validation.omitted_files: warn`, so under `--strict` a page in `docs/` must be
  reachable from a `.nav.yml` (folders listed in `docs/.nav.yml` include their pages automatically).
  Keep planning files like `PLAN.md` at the repo root.
- `docs/dev/` is listed in `exclude_docs`, so these contributor docs never reach the site and never
  trip `omitted_files`.
- `.gitignore` must use `/resources/` (anchored to the root). A bare `resources/` also ignores the
  generated `docs/resources/` catalog, and CI fails.
- Material for MkDocs reaches end of life on 2027-05-05. Its successor, Zensical, reads `mkdocs.yml`;
  a migration is a future task, not urgent.

## 2. uv environment

Run `unset VIRTUAL_ENV; export NO_MKDOCS_2_WARNING=1` before `uv` commands: an outer venv confuses
uv, and the variable silences MkDocs' EOL banner.

## 3. The rtk hook breaks compound one-liners

The rtk Bash hook rewrites commands (`git status` → `rtk git status`). On 2026-12-10 it rewrote a
long one-liner with a `for … do [ -e "$p" ] && …; done` loop into a `bash: syntax error near
unexpected token '['`. Put multi-step checks in a script file under scratch and run it with
`bash FILE`.

## 4. Link checker

- **A connection reset counts as FAIL, not WARN.** `https://frida.re/` resets the checker's
  connection (a bot-block) though it's live in a browser, so it is cataloged as its GitHub repo. If
  a site resets only the checker, prefer its GitHub repo URL.
- **WARNs and `KNOWN_BLOCKED`:** `check_links.py` has a reviewed `KNOWN_BLOCKED` prefix list,
  reported as KNOWN. Only add a prefix after confirming the page by hand (browser, the web-fetch
  agent, or a recent Wayback 200 via `archive.org/wayback/available`). Prefer a reachable
  equivalent where one exists (zeek.org → docs.zeek.org, volatilityfoundation.org →
  volatility3.readthedocs.io).
- **Never spoof a browser User-Agent** to get past a bot-block; the auto-mode classifier rejects it
  (§5). The checker and `scripts/dev/attack_redirects.py` send the self-identifying
  `cyber-cookbook-linkcheck/1.0` UA.
- **archive.org** refuses or resets bursts of connections, so `check_links.py` retries and then
  re-probes refused URLs one at a time after the burst. Cite archive copies sparingly; prefer a
  live original (e.g. `justice.gov/archives/...`).
- **Unreadable to scripts:** SEC EDGAR and HHS pages return 403 to curl; the Aim Security blog 403s
  (use a web.archive.org copy); `genai.owasp.org` returns 403 (live in a browser); cryptohack.org
  times out from this machine and from Wayback's lookup and stays a WARN until checked.

## 5. Auto-mode classifier limits

- Running downloaded release binaries (e.g. Chainsaw) is blocked; verify CLIs from their READMEs.
- Spoofing a browser User-Agent is rejected (§4).

## 6. Testing without Docker, Node or jq

- Docker is unavailable in this WSL; Node isn't installed (promptfoo needs Node 22.22+ or 24.15+);
  there is no jq binary (use `uvx --with jq python -I`).
- **No model needed:** stub Ollama's `/api/chat` with `scripts/dev/stub_ollama.py [PORT]`.
- **PowerShell 5.1:** copy the script to `/mnt/c/Users/Public/<dir>` and run
  `powershell.exe -NoProfile -ExecutionPolicy Bypass`; Windows reaches WSL's `127.0.0.1:11434`.
- **DuckDB** shows timestamps in local time (IST) unless you `SET TimeZone = 'UTC'`. A semicolon
  inside a SQL comment breaks a split-on-`;` runner.
- **sigma convert:** when piping `uvx … sigma convert` output into a file, keep only the `SELECT`
  line, because uvx's "Installed N packages" goes to the same stream.
- **`reagentc /info`** needs elevation and otherwise prints "Operation failed: 5", so readiness
  scripts must match Enabled/Disabled explicitly and fall back to `[CHECK]`.
