"""link_case.py INDEX 'Row case text' rel/path.md [lab text] - turn a planned row's case cell into a link."""
import sys
idx, name, path = sys.argv[1:4]
lab = sys.argv[4] if len(sys.argv) > 4 else None
lines = open(idx).read().split("\n")
for i, l in enumerate(lines):
    cells = l.split(" | ")
    if len(cells) >= 4 and cells[1] == name:
        cells[1] = f"[{name}]({path})"
        if lab:
            cells[3] = lab + " |"
        lines[i] = " | ".join(cells); break
else:
    sys.exit(f"row not found: {name}")
open(idx, "w").write("\n".join(lines))
