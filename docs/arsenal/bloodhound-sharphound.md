# BloodHound / SharpHound

**What:** graph Active Directory / Entra attack paths; SharpHound/AzureHound are the collectors · **Team:** both · **Platforms:** Windows / Entra · **Docs:** <https://bloodhound.specterops.io/> · **Licence:** free, open source (Community Edition)

## When to reach for it
- **Blue:** map and *cut* paths to Tier 0 — find who can reach Domain Admin and remove the edge.
- **Red (authorised):** identify the shortest path from a foothold to high privilege.

## Core commands
```text
# Collection (SharpHound) then import the .zip into BloodHound CE
SharpHound.exe -c All            # or AzureHound for Entra
# Example graph queries (Cypher) once imported:
MATCH (u:User)-[:MemberOf*1..]->(g:Group {name:"DOMAIN ADMINS@CORP"}) RETURN u
MATCH p=shortestPath((a)-[*1..]->(b:Group {highvalue:true})) RETURN p
```

## Output: how to read it
Nodes are principals/computers; edges are rights (`MemberOf`, `AdminTo`, `GenericWrite`,
`DCSync`). "Shortest path to high value" is the query that matters for both sides.

## Detection / footprint
SharpHound collection is a **burst of LDAP and SMB/session enumeration** from one host — Windows 4662,
heavy LDAP, and net-session queries. See [AD attacks](../20-windows/ad-attacks.md) and [AD attack paths](../30-red-team/ad-attack-paths.md).

## Gotchas
- CE uses a different data model/queries than legacy BloodHound — follow current docs.
- Collection is noisy by design; attackers throttle it, so detection watches enumeration volume.

See the recipe: [AD attacks](../20-windows/ad-attacks.md).
