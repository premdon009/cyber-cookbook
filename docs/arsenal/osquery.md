# osquery

**What:** query the live endpoint as if its state were a SQL database · **Team:** blue · **Platforms:** Linux / Windows / macOS · **Docs:** <https://osquery.readthedocs.io/en/stable/> · **Licence:** free, open source (Apache/GPL)

## When to reach for it
- You want an ad-hoc or scheduled question answered across a fleet ("which hosts have this running?").
- You need lightweight endpoint visibility without a heavy agent.

## Core commands
```sql
-- unbacked process: running image deleted from disk (injection/packing tell)
SELECT pid, name, path, cmdline FROM processes WHERE on_disk = 0;
-- listening sockets with owning process
SELECT p.name, l.port, l.address FROM listening_ports l JOIN processes p USING (pid);
-- autoruns / persistence
SELECT name, path, source FROM startup_items;
```

## Output: how to read it
Rows are current OS state. `on_disk = 0` means the backing file is gone — a strong injection/anti-
forensics signal. Schedule queries in a pack; diff results are logged as added/removed rows.

## Detection / footprint
Defender tool. It reads state, it does not change it; its own `osqueryd` process is a telemetry source.

## Gotchas
- A table is only as current as the query; schedule packs for continuous visibility.
- Some tables are platform-specific — check the schema before writing a cross-OS pack.

See the recipe: [Endpoint visibility with osquery](../40-blue-team/endpoint-visibility-osquery.md).
