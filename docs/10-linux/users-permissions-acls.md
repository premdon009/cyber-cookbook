# Users, groups, sudo, file permissions & ACLs

**Level:** L1 · **Platforms:** Linux (Windows equivalents noted) · **ATT&CK:** [T1078.003](https://attack.mitre.org/techniques/T1078/003/), [T1548.003](https://attack.mitre.org/techniques/T1548/003/), [T1548.001](https://attack.mitre.org/techniques/T1548/001/) · **Lab:** OverTheWire Bandit + home-lab Linux VM

## What & why
Every access decision on Linux comes down to three questions: *who are you* (UID and groups),
*what is this* (file owner, group and mode bits, plus any ACL), and *are you allowed to become
someone else* (sudo, setuid). An attacker who lands as `www-data` wants to become root, and almost
every Linux privilege escalation is a misconfiguration in exactly this layer: a writable file, a
loose sudo rule, or a stray SUID binary. A defender who can read `ls -l`, `getfacl` and
`sudo -l` output fluently spots those mistakes before an attacker does. This is L1 admin knowledge
and a hard prerequisite for [privilege escalation](privilege-escalation.md) at L2.

## How it works

**Identities.** Users live in `/etc/passwd` (name, UID, primary GID, home directory, shell), their
password hashes in `/etc/shadow` (readable by root only), and groups in `/etc/group`. UID `0` is
root, whatever the account is called. UIDs below 1000 (on most distros) are system accounts that
usually have `/usr/sbin/nologin` as their shell.

**Mode bits.** Each file has an owner, a group and three permission triplets:

| Bits | On a file | On a directory |
|---|---|---|
| `r` (4) | read contents | list names |
| `w` (2) | modify contents | create, delete, rename entries |
| `x` (1) | execute | enter (`cd`) and reach files inside |

The kernel checks **owner first, then group, then other**, and stops at the first class that
matches. So `-rw----r--` denies the group even though "other" can read.

**Special bits.**

- **setuid (4000, `s` in the owner x slot):** the program runs with the *file owner's* UID. This is
  how `passwd` writes to `/etc/shadow`.
- **setgid (2000):** on a file, the program runs with the file's group. On a directory, new files
  inherit the directory's group.
- **sticky (1000, `t`):** in a shared directory such as `/tmp`, only a file's owner can delete it.

**umask** removes bits from new files: with umask `022`, files are created `644` and directories `755`.

**POSIX ACLs** add extra named users and groups on top of the triplets. A `+` at the end of
`ls -l` output means an ACL is present. The ACL **mask** caps what every named entry and the group
can actually get.

**sudo** reads `/etc/sudoers` and `/etc/sudoers.d/*`. A rule reads as *who* `host=(as-whom)` *what*:

```text
alice   ALL=(ALL:ALL) ALL                 # alice may run anything as anyone
%backup ALL=(root) NOPASSWD: /usr/bin/rsync   # group backup may run rsync as root, no password
```

```mermaid
flowchart TD
  A[Process wants to open file] --> B{Process UID == 0?}
  B -- yes --> OK[Allowed, mostly: root bypasses DAC]
  B -- no --> C{UID == file owner?}
  C -- yes --> O[Use owner bits]
  C -- no --> D{Named ACL user / group or file group matches?}
  D -- yes --> G[Use ACL entry or group bits, capped by mask]
  D -- no --> E[Use other bits]
```

!!! note "Root isn't magic everywhere"
    Root bypasses discretionary access control (DAC), but SELinux/AppArmor (MAC), immutable
    attributes (`chattr +i`), read-only mounts and capabilities can still stop it. Capabilities are
    covered in [privilege escalation](privilege-escalation.md).

## Linux / Windows

=== "Linux"

    ```bash
    # Who am I and what can I become?
    id                                  # uid, gid, groups
    sudo -l                             # sudo rules that apply to me
    getent passwd | awk -F: '$3==0'     # every UID 0 account (should be only root)
    getent group sudo wheel adm docker  # members of powerful groups

    # Manage accounts
    sudo useradd -m -s /bin/bash bob && sudo passwd bob
    sudo usermod -aG adm bob            # -a = append; without it you replace all groups
    sudo chage -l bob                   # password ageing
    sudo visudo -f /etc/sudoers.d/bob   # always edit sudoers with visudo (syntax check)

    # Permissions
    ls -la /etc/shadow
    stat -c '%A %a %U:%G %n' /etc/passwd /etc/shadow
    chmod 640 report.txt; chown alice:finance report.txt
    umask                               # current mask

    # Special bits: find them all
    find / -xdev -perm -4000 -type f 2>/dev/null      # SUID
    find / -xdev -perm -2000 -type f 2>/dev/null      # SGID
    find / -xdev -perm -0002 -type d ! -perm -1000 2>/dev/null  # world-writable, no sticky

    # ACLs
    setfacl -m u:bob:rx /srv/share
    getfacl /srv/share
    setfacl -b /srv/share               # remove all ACL entries
    lsattr /etc/passwd                  # immutable / append-only attributes
    ```

=== "Windows"

    ```powershell
    whoami /all                               # SID, groups, privileges (≈ id + capabilities)
    Get-LocalGroupMember Administrators       # ≈ members of sudo/wheel
    icacls C:\Data                            # NTFS ACLs (≈ getfacl)
    ```

    Windows uses ACLs on everything and has no setuid; elevation goes through UAC and tokens. See
    [Windows](../20-windows/index.md) (phase P2).

## Red view
Read [ethics & legal](../ethics-and-legal.md) first. Only do this in your lab.

- **Valid local accounts ([T1078.003](https://attack.mitre.org/techniques/T1078/003/)):** weak or
  reused passwords on local users, or a second UID-0 account added to `/etc/passwd`.
- **Sudo misconfiguration ([T1548.003](https://attack.mitre.org/techniques/T1548/003/)):** a
  `NOPASSWD` rule for an editor, pager, interpreter or archive tool lets the user break out to a
  root shell. Wildcards in rules (`/usr/bin/vim /var/log/*`) are almost always escapable.
  [GTFOBins](https://gtfobins.org/) lists which binaries can be abused in this way.
- **SUID/SGID binaries ([T1548.001](https://attack.mitre.org/techniques/T1548/001/)):** a custom or
  unusual SUID binary that runs a shell command, reads arbitrary files or loads libraries from a
  writable path.
- **Weak file permissions:** a world-writable `/etc/passwd` or script run by root, a readable
  `/etc/shadow` or backup copy (`shadow.bak`), or private keys with mode `644`.
- **Dangerous groups:** membership of `docker`, `lxd`, `disk` or `adm` can amount to root, or to
  reading every log. Treat these groups like sudo.
- **What the attacker needs first:** a shell as some user. All of this is post-foothold, covered in
  [enumeration after foothold](enumeration-after-foothold.md).

## Blue view
- **Artifacts:**
    - `/var/log/auth.log` (Debian/Ubuntu) or `/var/log/secure` (RHEL) and `journalctl _COMM=sudo`
      record every sudo use, including denials: `user NOT in sudoers`, `command not allowed`.
    - `useradd`, `usermod` and `passwd` log to the same files, and auditd can watch the identity files.
    - Changes to file mode and ownership show up as `chmod`/`chown`/`setxattr` syscalls in auditd.
- **Detection (auditd rules, see [logging](logging-journald-auditd.md)):**

    ```bash
    -w /etc/passwd  -p wa -k identity
    -w /etc/shadow  -p wa -k identity
    -w /etc/group   -p wa -k identity
    -w /etc/sudoers -p wa -k sudoers
    -w /etc/sudoers.d/ -p wa -k sudoers
    -a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=-1 -k perm_mod
    ```

    A Sigma sketch for a new UID-0 account or new sudoers entry (SigmaHQ has related rules under
    [rules/linux](https://github.com/SigmaHQ/sigma/tree/master/rules/linux)):

    ```yaml
    title: Write to sudoers or identity files
    logsource: { product: linux, service: auditd }
    detection:
      selection:
        type: PATH
        name|startswith: ['/etc/sudoers', '/etc/passwd', '/etc/shadow']
      condition: selection
    level: high
    ```

- **Prevention / hardening:**
    - Least privilege in sudo: list exact commands with full paths, no wildcards, no shells or
      editors, avoid `NOPASSWD`, and use `sudoedit` for file editing.
    - Keep a baseline of SUID binaries (`find … -perm -4000 > baseline.txt`) and diff it on a
      schedule. Remove setuid from anything that doesn't need it.
    - `chmod 600` private keys, `640 root:shadow` for `/etc/shadow`, and mount `/tmp`, `/home` and
      `/var/tmp` with `nosuid,nodev` where possible.
    - Lock unused accounts (`usermod -L`, shell `nologin`) and remove people from `docker`/`lxd`
      unless they really need it.
- **D3FEND:** Local File Permissions (D3-LFP), User Account Permissions (D3-UAP), Local Account
  Monitoring (D3-LAM). See [D3FEND](https://d3fend.mitre.org/).

## Lab it
1. **Lab:** OverTheWire Bandit levels 0–20 ([catalog](../resources/online-labs.md)) for reading
   permissions and finding files by owner/group, then your home-lab Linux VM
   ([hypervisor & network](../lab/hypervisor-and-network.md)).
2. **Attack side:** on the lab VM, as root create a test user `lowpriv`, then add a deliberately bad
   rule `lowpriv ALL=(root) NOPASSWD: /usr/bin/less`. Log in as `lowpriv`, run `sudo -l`, and use
   GTFOBins to work out *why* this rule is equivalent to full root. Then make a copy of an
   unneeded binary SUID and find it with `find / -perm -4000`.
3. **Detection side:** load the auditd rules above, repeat the steps, and find your actions with
   `ausearch -k sudoers` and `grep sudo /var/log/auth.log`. Write down the exact log line that shows
   the `less` invocation as root. Finally fix both misconfigurations and confirm that `sudo -l` and
   the SUID baseline are clean.

## Check yourself
1. A file is `-rw----r-- alice:staff`. Can `bob`, a member of `staff`, read it? Why or why not?
2. What does the `x` bit mean on a directory, and what happens if a directory has `r` but not `x`?
3. Why is `usermod -G docker bob` (without `-a`) dangerous, and why is being in `docker` close to root?
4. What does the ACL mask do, and how can it make a `setfacl -m u:bob:rwx` entry less powerful than it looks?
5. Name two log sources that would show someone using a `NOPASSWD` sudo rule.

## Go deeper
- [The Linux Command Line (free book)](https://linuxcommand.org/tlcl.php): the chapter on permissions is the clearest introduction.
- [GTFOBins](https://gtfobins.org/): which binaries break sudo and SUID restrictions. Read it as a defender, too.
- [Arch Wiki - Security](https://wiki.archlinux.org/title/Security): practical account and permission hardening.
- [HackTricks](https://hacktricks.wiki/): the Linux privilege escalation section for the attacker's checklist.
- [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks): sections 5–6 cover accounts, sudo and file permissions.
- Man pages: [sudoers(5)](https://www.sudo.ws/docs/man/sudoers.man/), [acl(5)](https://man7.org/linux/man-pages/man5/acl.5.html).
