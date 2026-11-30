# Enumeration after foothold

**Level:** L2 · **Platforms:** Linux (Windows equivalents noted) · **ATT&CK:** [T1082](https://attack.mitre.org/techniques/T1082/), [T1033](https://attack.mitre.org/techniques/T1033/), [T1049](https://attack.mitre.org/techniques/T1049/), [T1083](https://attack.mitre.org/techniques/T1083/) · **Lab:** Metasploitable 3 (Ubuntu), Vulhub

## What & why
You have a shell on a Linux box: maybe as `www-data` through a web bug, maybe as a low-privilege
user with a reused password. **Enumeration** is the methodical inventory that comes next. Who am
I, what is this machine, what can I reach, what is running, and what is misconfigured? Attackers
enumerate to find a path to root or to the next host. Defenders care for two reasons: a burst of
discovery commands from an unusual parent process is one of the most reliable early signals of a
compromise, and running the same checklist on your own hosts finds the weak spots first. This is
an L2 skill and the bridge to [privilege escalation](privilege-escalation.md).

!!! tip "Basic search commands live elsewhere"
    The basic commands (`find`, `grep`, `ss`, `ps`, `systemctl` and friends) are covered in
    [Finding things: files, text, IPs, services, processes](../00-foundations/searching-and-locating.md).
    This note covers **what to look for and in which order**, not the syntax again.

## How it works
Enumeration is a set of questions, asked from cheapest and quietest to noisiest:

```mermaid
flowchart TD
  A[Foothold shell] --> B[Who am I?<br/>id, groups, sudo rights]
  B --> C[What is this host?<br/>OS, kernel, hostname, container?]
  C --> D[What is running?<br/>processes, services, timers, cron]
  D --> E[What can I reach?<br/>interfaces, routes, listening ports, neighbours]
  E --> F[What can I read or write?<br/>configs, keys, history, writable paths]
  F --> G{Path found?}
  G -- yes --> H[Privilege escalation / lateral movement]
  G -- no --> I[Automated checker, then manual review of its output]
  I --> G
```

| Question | Why it matters | ATT&CK |
|---|---|---|
| Identity and groups | `sudo`, `docker`, `lxd`, `disk`, `adm` group membership can each be a direct path up | [T1033](https://attack.mitre.org/techniques/T1033/), [T1069.001](https://attack.mitre.org/techniques/T1069/001/) |
| OS, kernel, distro | Decides which public kernel bugs and package versions apply | [T1082](https://attack.mitre.org/techniques/T1082/) |
| Local accounts | Who else logs in, which accounts have shells, service accounts | [T1087.001](https://attack.mitre.org/techniques/T1087/001/) |
| Processes and services | Root-owned processes that read files you can write; services bound to localhost only | [T1057](https://attack.mitre.org/techniques/T1057/) |
| Network config and connections | Dual-homed hosts, internal-only services, the next hop | [T1016](https://attack.mitre.org/techniques/T1016/), [T1049](https://attack.mitre.org/techniques/T1049/) |
| Installed software | Old versions, admin tools, compilers, interpreters | [T1518](https://attack.mitre.org/techniques/T1518/) |
| Files and directories | Backups, configs with passwords, SSH keys, shell history | [T1083](https://attack.mitre.org/techniques/T1083/), [T1552.001](https://attack.mitre.org/techniques/T1552/001/), [T1552.004](https://attack.mitre.org/techniques/T1552/004/) |

**Am I in a container?** Check this early, because it changes everything after it. Look for
`/.dockerenv`, container runtimes in `/proc/1/cgroup`, a tiny process list where PID 1 is the
application, and a hostname that looks like a hash. See
[containers from the host's view](containers-namespaces-cgroups.md).

## Linux / Windows

=== "Linux"

    ```bash
    # --- identity ---
    id; groups; sudo -l 2>/dev/null          # sudo -l may ask for a password: note what it says
    cat /etc/passwd | awk -F: '$7 !~ /(nologin|false)$/ {print $1, $6, $7}'   # accounts with shells
    last -n 20; who                          # who logs in, from where

    # --- host ---
    hostnamectl 2>/dev/null || cat /etc/os-release
    uname -a                                 # kernel version for later privesc research
    cat /proc/1/cgroup; ls -la /.dockerenv 2>/dev/null   # container hints
    systemd-detect-virt 2>/dev/null          # vm / container type

    # --- running things ---
    ps -eo user,pid,ppid,cmd --forest | head -50
    systemctl list-units --type=service --state=running
    systemctl list-timers --all
    ls -la /etc/cron* /var/spool/cron 2>/dev/null

    # --- network ---
    ip -br addr; ip route; cat /etc/resolv.conf
    ss -tulpn                                # localhost-only listeners are interesting
    ip neigh                                 # who else is on the segment

    # --- interesting files (read-only checks) ---
    ls -la ~ /home/* /opt /srv /var/backups 2>/dev/null
    find / -writable -type d -not -path '/proc/*' 2>/dev/null | head
    ls -la ~/.ssh ~/.*history 2>/dev/null
    ```

=== "Windows"

    ```powershell
    whoami /all; systeminfo; Get-NetTCPConnection -State Listen
    ```

    The full Windows enumeration list (tokens, services, AD context) is in the
    [Windows section](../20-windows/index.md).

## Red view
- **Precondition:** any code execution as any user. Enumeration needs no special privileges,
  which is why it always comes first. Only do it on systems you are authorised to test; see
  [ethics & legal](../ethics-and-legal.md).
- **Manual first, scripts second.** Automated checkers (LinPEAS, LinEnum, linux-smart-enumeration)
  are fast but loud: they touch thousands of files in seconds and write long output. In an
  assessment you learn more by asking the questions above yourself and then using a script to
  check for gaps. [HackTricks' Linux privilege escalation checklist](https://hacktricks.wiki/)
  is the usual reference.
- **What a good enumeration finds:** a `sudo` rule you can abuse, an unusual SUID binary,
  credentials in a config file or history, a root cron job running a writable script, a service
  that listens only on localhost (a database, an admin panel), or a second network interface
  that leads deeper.
- **ATT&CK:** Discovery tactic ([TA0007](https://attack.mitre.org/tactics/TA0007/)): T1082,
  T1033, T1087.001, T1069.001, T1057, T1016, T1049, T1518, T1083; Credential Access via
  T1552.001 / T1552.004.

## Blue view
- **Artifacts:**
    - Process creation: a web-server or database account (`www-data`, `nginx`, `postgres`)
      spawning `sh`, then `id`, `uname`, `cat /etc/passwd`, `ss`, `ps` within seconds. With
      auditd `execve` logging this shows up as a dense cluster of `EXECVE` records sharing one
      `ppid` and `auid`.
    - Shell history (`~/.bash_history`) if the attacker had an interactive shell, though it is
      easy to disable, so treat a missing history as a clue too.
    - Script drops in `/tmp`, `/dev/shm`, `/var/tmp` (enumeration scripts are usually downloaded).
    - Mass file reads under `/etc`, `/home` and `/opt` if you audit those paths.
- **Detection:** alert on discovery binaries whose parent is a service process that should never
  run a shell. A Sigma sketch:

    ```yaml
    title: Discovery commands spawned by a web server account
    logsource: { product: linux, category: process_creation }
    detection:
      parent:
        ParentImage|endswith: ['/nginx', '/apache2', '/httpd', '/php-fpm', '/java', '/node']
      discovery:
        Image|endswith: ['/id', '/whoami', '/uname', '/hostname', '/ss', '/netstat', '/ip', '/ps']
      condition: parent and discovery
    level: high
    ```

    SigmaHQ has related production rules under
    [rules/linux](https://github.com/SigmaHQ/sigma/tree/master/rules/linux). A count-based rule
    (more than N distinct discovery binaries from one session in 60 s) catches the scripts.
- **Prevention / hardening:** you can't stop `id` from running, so make enumeration *find
  nothing*. Least-privilege service accounts, no secrets in world-readable files, `hidepid=2`
  on `/proc` so users only see their own processes, tight `sudo` rules, and the checks in
  [hardening with CIS & Lynis](hardening-cis-lynis.md). Run the enumeration checklist on your
  own servers as a regular audit.
- **D3FEND:** Process Analysis and User Behavior Analysis countermeasures (browse
  [d3fend.mitre.org](https://d3fend.mitre.org/)).

## Lab it
1. **Lab:** [Metasploitable 3](https://github.com/rapid7/metasploitable3) Ubuntu build, or any
   [Vulhub](https://vulhub.org/) web CVE environment, on the isolated network from
   [Web & CVE targets](../lab/web-and-cve-targets.md). Install the Wazuh agent and enable auditd
   `execve` logging first (see [logging: journald, rsyslog, auditd](logging-journald-auditd.md)).
2. **Attack side:** get a low-privilege shell through the lab's intended vulnerability. Work
   through the question list by hand and write down every finding in a table: *finding → why it
   matters → next step*. Then run one automated checker and compare it with your manual list.
3. **Detection side:** in Wazuh/auditd, find the cluster of discovery commands. Note the parent
   process, the user, and the time between the first and last command. Write the Sigma sketch
   above as a Wazuh rule or query and show that it fires on a replay of your session.

## Check yourself
1. Why is "am I in a container?" one of the first questions to answer?
2. Name three group memberships that are effectively a path to root on a default Linux host.
3. Why is a service listening only on `127.0.0.1` interesting to an attacker who already has a shell?
4. What parent/child process pattern would you alert on, and why does it have few false positives?
5. What does mounting `/proc` with `hidepid=2` change for an attacker's enumeration?

## Go deeper
- [HackTricks](https://hacktricks.wiki/): the Linux privilege escalation checklist doubles as an enumeration checklist.
- [PayloadsAllTheThings](https://swisskyrepo.github.io/PayloadsAllTheThings/): the Linux privesc page lists enumeration commands by category.
- [MITRE ATT&CK Discovery tactic](https://attack.mitre.org/tactics/TA0007/): every discovery technique, with detection notes.
- [SigmaHQ rules](https://sigmahq.io/): ready-made Linux process-creation detections.
- Next: [privilege escalation](privilege-escalation.md) · [persistence](persistence.md).
