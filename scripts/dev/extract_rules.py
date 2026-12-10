"""Extract fenced Sigma (yaml with detection:) and YARA (rule X {) blocks from notes into OUTDIR."""
import sys, re, pathlib, textwrap
out = pathlib.Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
for f in sys.argv[2:]:
    t = pathlib.Path(f).read_text()
    for i, m in enumerate(re.finditer(r"^([ \t]*)```(\w*)[^\n]*\n(.*?)^\1```", t, re.M | re.S)):
        body = textwrap.dedent(m.group(3))
        stem = pathlib.Path(f).stem
        if "detection:" in body and "condition:" in body and "logsource:" in body:
            (out / f"{stem}-{i}.yml").write_text(body)
        elif re.search(r"^\s*(import \"\w+\"\s*)?rule \w+", body, re.M) and "condition:" in body:
            (out / f"{stem}-{i}.yar").write_text(body)
print(*sorted(p.name for p in out.iterdir()), sep="\n")
