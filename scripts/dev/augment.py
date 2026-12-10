"""Insert fragments into a recipe note.
usage: augment.py NOTE FRAGDIR
FRAGDIR/<stem>.blue  -> inserted at end of '## Blue view' (before '## Lab it')
FRAGDIR/<stem>.lab   -> replaces the whole body of '## Lab it' (keeps heading)
FRAGDIR/<stem>.q     -> appended to end of '## Check yourself' (before '## Go deeper')
FRAGDIR/<stem>.tabs  -> replaces the whole body of '## Linux / Windows'
{{UUID}} in any fragment becomes a fresh uuid4. Refuses to run twice (marker check)."""
import sys, pathlib, re, uuid
note = pathlib.Path(sys.argv[1]); fd = pathlib.Path(sys.argv[2]); stem = note.stem
t = note.read_text()
def frag(ext):
    p = fd / f"{stem}.{ext}"
    if not p.exists(): return None
    s = p.read_text().rstrip("\n")
    while "{{UUID}}" in s: s = s.replace("{{UUID}}", str(uuid.uuid4()), 1)
    return s
def section_span(head):
    m = re.search(rf"^## {re.escape(head)}.*\n", t, re.M); assert m, head
    n = re.search(r"^## ", t[m.end():], re.M)
    return m.end(), m.end() + (n.start() if n else len(t) - m.end())
b = frag("blue")
if b:
    assert b.splitlines()[0] not in t, "already applied"
    s, e = section_span("Blue view"); t = t[:e].rstrip("\n") + "\n\n" + b + "\n\n" + t[e:]
for ext, head in (("lab", "Lab it"), ("tabs", "Linux / Windows")):
    f = frag(ext)
    if f:
        s, e = section_span(head); t = t[:s] + f + "\n\n" + t[e:]
q = frag("q")
if q:
    s, e = section_span("Check yourself"); t = t[:e].rstrip("\n") + "\n" + q + "\n\n" + t[e:]
note.write_text(t); print("ok", note, len(t.splitlines()), "lines")
