# Netcat

**What:** read/write raw TCP and UDP — the network swiss-army knife · **Team:** both · **Platforms:** Linux / Windows · **Docs:** <https://nmap.org/ncat/guide/index.html> (Ncat) · **Licence:** free, open source

## When to reach for it
- You need to test whether a port is open and what banner it returns.
- You want a quick, scriptable listener or file transfer in the lab.

## Core commands
```bash
nc -nv target 443                 # connect + banner grab
nc -lvnp 4444                      # listen (lab callback / test target)
ncat --ssl -lvnp 8443             # TLS listener (Ncat)
echo -e "GET / HTTP/1.0\r\n" | nc target 80   # raw HTTP probe
```

## Output: how to read it
A banner or an immediate close tells you the service and whether it speaks. Silence usually means
filtered, not closed.

## Detection / footprint
A listener on an odd high port, and a long-lived outbound TCP session to a raw IP, are classic
[reverse-shell / C2](../30-red-team/c2-concepts.md) tells — Sysmon EID 3, Zeek `conn.log` long flows. Keep any shell use lab-scoped — see [ethics & legal](../ethics-and-legal.md).

## Gotchas
- "nc" is several different binaries (traditional, OpenBSD, Ncat) with different flags — check which you have.
- The `-e` exec flag is absent from most modern builds (by design); Ncat uses `--exec`.

See the recipe: [Pivoting & tunnelling](../30-red-team/pivoting-tunnelling.md).
