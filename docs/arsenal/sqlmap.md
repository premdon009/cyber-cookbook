# SQLmap

**What:** automate detection and exploitation of SQL injection · **Team:** red · **Platforms:** Linux / Windows (Python) · **Docs:** <https://github.com/sqlmapproject/sqlmap/wiki> · **Licence:** free, open source

!!! warning "Authorised testing only"
    Run it only against targets you own or are authorised to test — see [ethics & legal](../ethics-and-legal.md).

## When to reach for it (in a lab)
- You confirmed a parameter is injectable and want to enumerate safely in a lab (DVWA, juice-shop).

## Core commands
```bash
sqlmap -u "http://lab/item?id=1" --batch --dbs          # enumerate databases
sqlmap -r request.txt --level 3 --risk 2 --technique=B   # from a saved Burp request
sqlmap -u "..." -D app -T users --dump                   # dump a table (lab only)
```

## Output: how to read it
It reports the injection point, DBMS and technique (Boolean/time/UNION/error). Time-based blind is
slow — expect it. `--batch` takes default answers.

## Detection / footprint
Very loud: **bursts of near-identical requests** to one parameter with SQL meta-characters, tautologies
(`OR 1=1`), `SLEEP()`/`WAITFOR`, and UNION probes — WAF and DB logs light up. See [OWASP Top 10](../30-red-team/web-owasp-top10.md).

## Gotchas
- High `--level/--risk` can be destructive (stacked queries) — keep it lab-scoped.
- A WAF will throttle/ban you fast; that's the detection signal from the other side.

See the recipe: [Web: OWASP Top 10](../30-red-team/web-owasp-top10.md).
