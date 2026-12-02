# AD attack paths & graph thinking

**Level:** L3 · **Platforms:** Windows / Active Directory · **ATT&CK:** [T1087.002](https://attack.mitre.org/techniques/T1087/002/), [T1482](https://attack.mitre.org/techniques/T1482/), [T1069.002](https://attack.mitre.org/techniques/T1069/002/) · **Lab:** GOAD

## What & why
Active Directory is a graph: users, computers, groups and GPOs are nodes, and the rights between
them ("member of", "admin to", "can reset the password of", "has control over") are edges. An
attacker rarely needs an exploit; they need a **path** of edges from the account they already have
to a Domain Admin or to a target asset. Thinking in paths is what separates listing permissions
from seeing how they chain. This note is about the *method* — how to find and reason about paths,
and how defenders cut them. The individual techniques (Kerberoasting, DCSync, ADCS abuse, delegation)
live in [AD attacks](../20-windows/ad-attacks.md); this note shows how they connect. Builds on
[AD fundamentals](../20-windows/ad-fundamentals.md). L3 material.

## How it works

**The graph.** [BloodHound](https://bloodhound.specterops.io/) collects AD objects and their
relationships and lets you ask "shortest path from here to Domain Admins". Collectors
([SharpHound](https://github.com/SpecterOps/SharpHound), or
[BloodHound.py](https://github.com/dirkjanm/BloodHound.py) from Linux) read mostly ordinary,
readable directory data — which is why any authenticated user can map most of it, and why defenders
should map it first.

Common edges and what each one means:

| Edge | Meaning | Where it leads |
|---|---|---|
| `MemberOf` | Group membership (often nested and forgotten) | Inherited rights |
| `AdminTo` | Local admin on a computer | Harvest creds there → next hop ([lateral movement](../20-windows/lateral-movement.md)) |
| `HasSession` | A user's token/creds are on that machine right now | If you own the machine, you can reach that identity |
| `ForceChangePassword` | Can reset a user's password | Take over that account |
| `GenericAll` / `WriteDacl` / `Owns` | Full or DACL control over an object | Grant yourself more, or target its secrets |
| `AddMember` | Can add members to a group | Add yourself to a privileged group |
| `CanRDP` / `CanPSRemote` | Remote access to a host | A foothold to pivot from |
| `DCSync` rights | Can replicate directory secrets | Dump all hashes → full domain compromise |

```mermaid
flowchart LR
  U["You:<br/>low-priv user"] -->|MemberOf| HD[Helpdesk group]
  HD -->|ForceChangePassword| SA[Service account]
  SA -->|MemberOf| SRV[Server Admins]
  SRV -->|AdminTo| APP[(App server)]
  APP -->|HasSession| DA[Domain Admin logged on here]
  DA -->|effectively| DC[(Domain Controller)]
```

Each hop is small and often "intended"; the path is what's dangerous. The defender's job is to
find the one edge that, if removed, breaks the chain.

## Linux / Windows

=== "Windows"

    ```powershell
    # Defender-side: run the same collection against your own domain, then analyse in BloodHound.
    # SharpHound collects objects and relationships a normal user can read:
    .\SharpHound.exe -c All -d lab.local                 # produces JSON zips to import into BloodHound

    # Native spot-checks without any tool:
    Get-ADGroupMember 'Domain Admins' -Recursive | Select SamAccountName    # who is effectively DA?
    Get-ADUser -Filter {AdminCount -eq 1} -Properties AdminCount            # protected (privileged) objects
    (Get-ADUser targetsvc -Properties msDS-AllowedToDelegateTo).'msDS-AllowedToDelegateTo'  # delegation
    ```

=== "Linux"

    ```bash
    # Collect from a Linux attack box with domain creds (lab), then open the graph in BloodHound CE
    bloodhound-python -u analyst -p '<lab-pw>' -d lab.local -ns 10.10.20.10 -c All
    # PingCastle / PurpleKnight (Windows) give a defender a risk report of the same misconfigurations
    ```

## Red view
Only in a lab you own (GOAD); read [Ethics & legal](../ethics-and-legal.md) first.

- **Method, not magic.** Start from what you have, collect the graph, ask for the shortest path to
  your objective, and read the edges. Each edge tells you the *next* concrete technique to use —
  which is where [AD attacks](../20-windows/ad-attacks.md) takes over (Kerberoasting a service
  account, DCSync with replication rights, abusing a vulnerable certificate template, etc.).
- **Enumeration edges:** account and group discovery ([T1087.002](https://attack.mitre.org/techniques/T1087/002/)),
  domain-trust discovery ([T1482](https://attack.mitre.org/techniques/T1482/)) and permission-group
  discovery ([T1069.002](https://attack.mitre.org/techniques/T1069/002/)) are the quiet first steps.
- **Sessions are transient edges:** `HasSession` depends on who's logged on *now*, so paths change
  through the day. Attackers wait for an admin to log on where they have a foothold.
- **Trusts** extend the graph across domains and forests; a path may leave the domain you started in.

## Blue view
- **Artifacts:**
    - SharpHound collection is a burst of LDAP queries and SMB/RPC session enumeration from one
      host (**4624** sessions, `\pipe\srvsvc`, 4661 on directory objects where SACLs are set).
    - The *follow-on* techniques are what you alert on: 4769 RC4 (Kerberoast), 4662 with replication
      GUIDs (DCSync), ADCS enrolment events, 4728/4732/4756 (added to a privileged group).
- **Detection:** mass directory enumeration is hard to catch cleanly (it looks like normal LDAP),
  so focus on the edges being *used*. A sketch for a sudden privileged-group addition:

    ```yaml
    title: Member added to a high-value group (lab sketch)
    logsource: { product: windows, service: security }
    detection:
      sel:
        EventID: [4728, 4732, 4756]       # added to global/local/universal security group
      hv:
        TargetUserName|contains: ['Domain Admins', 'Enterprise Admins', 'Administrators', 'Account Operators']
      condition: sel and hv
    level: high
    ```

    Pair with alerting on the DCSync and Kerberoast signatures from [AD attacks](../20-windows/ad-attacks.md).
- **Prevention / hardening — cut the edges:**
    - **Run BloodHound yourself** and remove paths: nested privileged groups, stale `AdminTo`, and
      dangerous ACEs (`GenericAll`/`WriteDacl`) that nobody needs.
    - **Tiering:** admins of Tier 0 (DCs, ADCS, identity) never log on to lower tiers, so no
      `HasSession` edge from a workstation ever reaches them ([AD hardening](../20-windows/ad-hardening.md)).
    - **LAPS** removes shared local-admin `AdminTo` edges across machines.
    - **Protected Users** and no-delegation flags for sensitive accounts shrink the graph.
    - Run [PingCastle](https://www.pingcastle.com/) / PurpleKnight on a schedule and track the score down.
- **D3FEND:** Domain Account Monitoring, User Behavior Analysis, Privileged Account Management
  (see [D3FEND](https://d3fend.mitre.org/)).

## Lab it
1. **Lab:** [GOAD](https://orange-cyberdefense.github.io/GOAD/) with Sysmon and a
   [SIEM](../lab/siem-stack.md) collecting, plus BloodHound CE.
2. **Attack side:** from a low-privilege GOAD user, collect with SharpHound/BloodHound.py and find
   the shortest path to Domain Admins. Write the path out as a list of edges.
3. **Walk one hop at a time** using the matching technique from [AD attacks](../20-windows/ad-attacks.md),
   and note the log event each hop produced.
4. **Defender side:** pick the single edge whose removal breaks the path. Remove it (fix the group,
   ACL or session exposure), recollect, and confirm the path is gone.

## Check yourself
1. Why can almost any authenticated user map most of an AD graph?
2. What does an `AdminTo` edge let an attacker do next, and why does `HasSession` matter for it?
3. Why is a single path more dangerous than any one of its edges?
4. Why is mass LDAP enumeration hard to detect, and what do defenders watch instead?
5. How does tiering remove whole classes of path to Tier 0?

## Go deeper
- [BloodHound CE docs](https://bloodhound.specterops.io/): edges, Cypher queries, and remediation guidance.
- [AD attacks](../20-windows/ad-attacks.md): the technique behind each edge.
- [The Hacker Recipes](https://www.thehacker.recipes/) · [Orange Cyberdefense AD mindmaps](https://orange-cyberdefense.github.io/ocd-mindmaps/).
- [PingCastle](https://www.pingcastle.com/): defender-side AD risk reporting.
- Next: [pivoting & tunnelling](pivoting-tunnelling.md) · [AD hardening](../20-windows/ad-hardening.md)
