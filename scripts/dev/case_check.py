"""case_check.py FILE... - depth check for case studies (docs/note-templates/case-study.md).
Prints one line per case: OK or the list of gaps."""
import re, sys, pathlib

SECTIONS = ["Timeline", "How it works", "Attack chain", "Use case: attacker side",
            "Use case: defender side", "Lab it", "Lessons", "Sources"]
CARD = ["Date", "CVE / CVSS", "CISA KEV", "Affected", "Bug class", "Impact"]

def sections(text):
    parts = re.split(r"^## (.+)$", text, flags=re.M)
    return {parts[i].strip(): parts[i + 1] for i in range(1, len(parts) - 1, 2)}

bad = 0
for f in sys.argv[1:]:
    t = pathlib.Path(f).read_text()
    s, gaps = sections(t), []
    n = t.count("\n")
    if n < 110: gaps.append(f"short ({n} lines)")
    for c in CARD:
        if f"| **{c}** |" not in t: gaps.append(f"card:{c}")
    for h in SECTIONS:
        if h not in s: gaps.append(f"section:{h}")
    tl = s.get("Timeline", "")
    if len(re.findall(r"^- \*\*\d{4}", tl, re.M)) < 4: gaps.append("timeline<4 dated bullets")
    if "```mermaid" not in s.get("How it works", ""): gaps.append("no diagram")
    ac = s.get("Attack chain", "")
    if len(re.findall(r"attack\.mitre\.org/techniques/T\d", ac)) < 4: gaps.append("chain<4 ATT&CK links")
    if "ethics-and-legal.md" not in s.get("Use case: attacker side", ""): gaps.append("no ethics link")
    d = s.get("Use case: defender side", "")
    if "### Detection in practice" not in d or "```" not in d.split("### Detection in practice")[-1]:
        gaps.append("no fenced detection")
    lab = s.get("Lab it", "")
    if len(re.findall(r"^\d+\. ", lab, re.M)) < 4: gaps.append("lab<4 steps")
    if "```text" not in lab: gaps.append("lab: no expected output")
    les = re.findall(r"^- .+?(?=^- |\Z)", s.get("Lessons", ""), re.M | re.S)
    if not 3 <= len(les) <= 5: gaps.append(f"lessons={len(les)}")
    if sum(".md" in l for l in les) < len(les): gaps.append("lesson without topic link")
    if len(re.findall(r"https?://", s.get("Sources", ""))) < 2: gaps.append("sources<2")
    print(f"{'OK ' if not gaps else 'GAP'} {n:4d}  {"/".join(pathlib.Path(f).parts[-2:])}  {'; '.join(gaps)}")
    bad += bool(gaps)
sys.exit(1 if bad else 0)
