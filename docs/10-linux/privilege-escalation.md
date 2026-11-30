# Privilege escalation: SUID, sudo, capabilities, cron, kernel

**Level:** L2 · **Platforms:** Linux (Windows equivalents noted) · **ATT&CK:** [T1548.001](https://attack.mitre.org/techniques/T1548/001/), [T1548.003](https://attack.mitre.org/techniques/T1548/003/), [T1068](https://attack.mitre.org/techniques/T1068/) · **Lab:** pwn.college, VulnHub easy boxes, GTFOBins

## What & why
Privilege escalation (privesc) is going from the user you landed as to a user who can do more,
usually `root`. Almost every real Linux compromise needs it: a web bug gives you `www-data`, but
the data, the credentials and the persistence options belong to root. Defenders care because
nearly every privesc path is a **misconfiguration you can find and fix in advance**, and the
moment of escalation (an unexpected effective UID 0) is a small, high-value thing to detect.
This is L2 material and builds on [users, groups, sudo & permissions](users-permissions-acls.md)
and [enumeration after foothold](enumeration-after-foothold.md).

## How it works
Linux decides what a process may do from its **credentials**: real/effective/saved UID and GID,
supplementary groups, and **capabilities** (root's powers split into about 40 pieces such as
`CAP_SETUID` or `CAP_DAC_READ_SEARCH`). Every privesc gets a higher-privileged component to act on
the attacker's behalf. The main classes:

| Class | Mechanism | ATT&CK |
|---|---|---|
| **SUID/SGID binaries** | A file with the setuid bit runs with its *owner's* EUID. If the binary can run commands, read files or write files for you, you inherit that power. | [T1548.001](https://attack.mitre.org/techniques/T1548/001/) |
| **sudo rules** | `sudoers` lets a user run named commands as root. A rule for an editor, pager, interpreter, archive tool or anything with a "shell out" feature is equivalent to full root. So are `env_keep` of `LD_PRELOAD` and wildcards in arguments. | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) |
| **File capabilities** | `setcap cap_setuid+ep` on an interpreter, or `cap_dac_read_search` on a copy tool, gives part of root without the SUID bit and hides from SUID-only searches. | [T1548](https://attack.mitre.org/techniques/T1548/) |
| **Cron / timers / services** | A root job runs a script, or searches a `PATH`, that a low user can write. Wildcards in root's `tar`/`rsync` jobs can be turned into options. | [T1053.003](https://attack.mitre.org/techniques/T1053/003/), [T1574.007](https://attack.mitre.org/techniques/T1574/007/) |
| **Writable sensitive files** | World-writable `/etc/passwd`, `/etc/shadow` readable, writable systemd unit files, writable root-owned scripts | no single ID (a misconfiguration that enables the others) |
| **Dangerous groups** | `docker`, `lxd`, `disk`, sometimes `adm` (log reading) amount to root or to reading root's data | [T1078.003](https://attack.mitre.org/techniques/T1078/003/) |
| **Credentials** | Passwords in configs, history and backups; reused root password; readable SSH private keys | [T1552.001](https://attack.mitre.org/techniques/T1552/001/), [T1552.004](https://attack.mitre.org/techniques/T1552/004/) |
| **Kernel / SUID-program bugs** | A memory-safety or logic bug in the kernel or a root program (polkit, sudo) | [T1068](https://attack.mitre.org/techniques/T1068/) |

A sensible order to check them, cheapest and most reliable first:

```mermaid
flowchart TD
  S[Low-priv shell] --> A{sudo -l allows anything?}
  A -- yes --> A1[Look the binary up on GTFOBins<br/>check env_keep, wildcards]
  A -- no --> B{Credentials lying around?}
  B -- yes --> B1[Try them: su, sudo, ssh to other users]
  B -- no --> C{Unusual SUID/SGID or capabilities?}
  C -- yes --> C1[GTFOBins / read the binary's man page]
  C -- no --> D{Root cron/timer/service touching writable files?}
  D -- yes --> D1[Writable script, PATH, wildcard]
  D -- no --> E{Privileged group? docker, lxd, disk}
  E -- yes --> E1[Group equals root: see containers note]
  E -- no --> F{Old kernel / polkit / sudo version?}
  F -- yes --> F1[Match the exact version to a public advisory<br/>last resort: can crash the host]
  F -- no --> G[Pivot: other users, other hosts, localhost services]
```

Kernel exploits are **last** on purpose: they depend on exact versions, can panic the box, and
are the loudest option. Famous examples, to be covered as [case studies](../90-case-studies/index.md):
**Dirty COW** (CVE-2016-5195, copy-on-write race), **PwnKit** (CVE-2021-4034, `pkexec` argument
handling in polkit) and **Dirty Pipe** (CVE-2022-0847, pipe page-cache overwrite).

## Linux / Windows

=== "Linux"

    ```bash
    # What can I run as root?
    sudo -l

    # SUID / SGID files (compare with a clean baseline of the same distro)
    find / -xdev -perm -4000 -type f 2>/dev/null
    find / -xdev -perm -2000 -type f 2>/dev/null

    # File capabilities (often missed)
    getcap -r / 2>/dev/null

    # Root-run jobs and what they execute
    cat /etc/crontab; ls -la /etc/cron.* /etc/cron.d
    systemctl list-timers --all
    systemctl cat <unit>                     # what a service or timer actually runs

    # Writable things root will use
    ls -l /etc/passwd /etc/shadow /etc/sudoers
    find /etc/systemd /lib/systemd /usr/local/bin -writable 2>/dev/null

    # Version facts for advisory lookup
    uname -r; sudo --version | head -1; pkexec --version 2>/dev/null
    ```

    Tools such as **LinPEAS** or **linux-exploit-suggester** automate these checks. Read what
    they flag; don't fire whatever they suggest.

=== "Windows"

    ```powershell
    whoami /priv          # token privileges are Windows' "capabilities"
    Get-CimInstance Win32_Service | Select-Object Name, PathName, StartName
    ```

    Service misconfigurations, token privileges and UAC are covered in the
    [Windows section](../20-windows/index.md).

## Red view
- **Precondition:** a shell as some user on the target. Only do this in your lab or under a
  written scope; see [ethics & legal](../ethics-and-legal.md).
- **The research step is the skill.** When you find `sudo /usr/bin/<something>` or a SUID
  binary that isn't on a stock install, look it up on [GTFOBins](https://gtfobins.org/). It lists,
  per binary, which features (shell escape, file read, file write, library load) work under sudo,
  SUID or capabilities. [HackTricks](https://hacktricks.wiki/) and
  [PayloadsAllTheThings](https://swisskyrepo.github.io/PayloadsAllTheThings/) cover the
  wildcard, `PATH`, `LD_PRELOAD` and NFS `no_root_squash` variants in detail.
- **Prefer config abuse over exploits.** A sudo rule or writable cron script is stable and
  repeatable. A kernel exploit needs the exact version, can crash production, and in a real
  engagement often needs the client's sign-off.
- **ATT&CK:** T1548.001 Setuid and Setgid, T1548.003 Sudo and Sudo Caching, T1068 Exploitation for
  Privilege Escalation, T1053.003 Cron, T1574.006 Dynamic Linker Hijacking (`LD_PRELOAD`),
  T1574.007 PATH interception.

## Blue view
- **Artifacts:**
    - `sudo` logs every use, with the command, to `/var/log/auth.log` (Debian/Ubuntu) or
      `/var/log/secure` (RHEL), and to the journal (`journalctl _COMM=sudo`). Failed `sudo -l` and
      "user NOT in sudoers" lines are enumeration.
    - auditd: an `execve` where the effective UID is 0 but the real UID is a normal user (the
      fingerprint of SUID use), and writes to `/etc/passwd`, `/etc/sudoers*`, unit files and cron
      paths.
    - A root shell (`sh`, `bash`) whose parent is an unexpected binary (`find`, `vim`, `less`,
      `python3`, `tar`, `pkexec`).
    - Kernel exploits often leave oops/segfault lines in `dmesg` / `journalctl -k`, new files in
      `/tmp` or `/dev/shm`, and a compiler or freshly downloaded binary run by a service account.
- **Detection:** auditd rules (put them in `/etc/audit/rules.d/privesc.rules`):

    ```bash
    # SUID/SGID use: effective root, real user not root
    -a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -k setuid_exec
    # Changes to identity and sudo config
    -w /etc/passwd  -p wa -k identity
    -w /etc/shadow  -p wa -k identity
    -w /etc/sudoers -p wa -k sudoers
    -w /etc/sudoers.d/ -p wa -k sudoers
    # Capability changes
    -w /usr/sbin/setcap -p x -k setcap
    ```

    Then `ausearch -k setuid_exec -i`. In a SIEM, alert on *new* SUID/capability binaries
    compared with a baseline, and on a shell spawned by a GTFOBins-listed binary under sudo.
    SigmaHQ has Linux rules for this, including one for the PwnKit pattern; search
    [rules/linux](https://github.com/SigmaHQ/sigma/tree/master/rules/linux) for `pkexec`, `sudo`
    and `setuid`.
- **Prevention / hardening:**
    - `sudoers`: name exact commands with full paths, no wildcards, no editors, pagers or
      interpreters; never `env_keep+=LD_PRELOAD`; use `sudoedit` for file editing;
      `Defaults use_pty, log_output`.
    - Keep a SUID/capability baseline and remove the bit from anything you don't need. Mount
      `/tmp`, `/home`, `/var/tmp`, `/dev/shm` with `nosuid,nodev` (and `noexec` where practical).
    - Root cron/timers run only root-owned, non-writable scripts with absolute paths, and set
      `PATH` explicitly.
    - Patch the kernel, polkit and sudo, and reboot after kernel updates. Sysctls that shrink the
      kernel attack surface: `kernel.unprivileged_bpf_disabled=1`, `kernel.kptr_restrict=2`,
      `kernel.dmesg_restrict=1`.
    - Treat membership of `docker`, `lxd` and `disk` as root, and audit it.
    - Lynis and CIS checks flag much of this: see [hardening with CIS & Lynis](hardening-cis-lynis.md).
- **D3FEND:** Executable Allowlisting, Local Account Monitoring and System Call Analysis
  ([d3fend.mitre.org](https://d3fend.mitre.org/)).

## Lab it
1. **Lab:** the privilege escalation modules on [pwn.college](https://pwn.college/) (in-browser,
   nothing to install), then one or two easy boxes from [VulnHub](https://www.vulnhub.com/) on the
   isolated lab network ([hypervisor & network](../lab/hypervisor-and-network.md)). On your own
   Linux VM, *create* the misconfigurations yourself: a `NOPASSWD` sudo rule for `less`, a SUID
   copy of `find`, `cap_dac_read_search` on `tar`, and a world-writable script in root's crontab.
2. **Attack side:** as a normal user, find each one with the checks above, look it up on
   GTFOBins, and reach root by the documented method. Note which ones a SUID-only `find` would
   have missed.
3. **Detection side:** load the auditd rules above and replay each escalation. For each one,
   capture the log line that proves it (`ausearch -k ... -i` or the Wazuh alert). Then fix each
   misconfiguration and confirm that the path is closed.

## Check yourself
1. What is the difference between the real and effective UID, and which one does a SUID binary change?
2. Why does a capability like `cap_setuid` on an interpreter not show up in `find / -perm -4000`?
3. Why is a sudo rule for `vim` or `less` effectively full root?
4. What does the auditd filter `-C uid!=euid -F euid=0` catch?
5. Why should kernel exploits be the last thing you try, and what traces do they often leave?

## Go deeper
- [GTFOBins](https://gtfobins.org/): per-binary abuse under sudo, SUID and capabilities. Read it from the defender's side too.
- [HackTricks](https://hacktricks.wiki/): the Linux privilege escalation section and checklist.
- [PayloadsAllTheThings](https://swisskyrepo.github.io/PayloadsAllTheThings/): Linux privesc cheat sheet.
- [pwn.college](https://pwn.college/): hands-on dojos that teach the mechanics.
- `man 7 capabilities` and `man 5 sudoers`: the source of truth for both mechanisms.
- Related: [persistence](persistence.md) (what attackers do once they're root) · [case studies](../90-case-studies/index.md).
