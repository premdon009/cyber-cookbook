# Processes, systemd, cron & services

**Level:** L1 · **Platforms:** Linux (Windows equivalents noted) · **ATT&CK:** [T1543.002](https://attack.mitre.org/techniques/T1543/002/), [T1053.003](https://attack.mitre.org/techniques/T1053/003/), [T1053.006](https://attack.mitre.org/techniques/T1053/006/) · **Lab:** home-lab Linux VM

## What & why
Whatever runs on a Linux box is a process, and whatever *keeps* running, or runs again after a
reboot, is almost always started by systemd (services and timers) or cron. That makes these the
first places an attacker plants persistence and the first places a defender looks during triage.
You need to read a process tree, know where unit files and crontabs live, and tell a normal
service from an odd one. This is L1 admin knowledge that the [persistence](persistence.md) and
[forensics](forensics-live-response.md) notes build on.

## How it works

**Processes.** Every process has a PID, a parent (PPID), an owner (UID), a command line, a working
directory, open files and an environment. The kernel exposes all of it under `/proc/<PID>/`:
`cmdline`, `exe` (a symlink to the binary), `cwd`, `environ`, `fd/`, `maps`, `status`. A new
program starts with `fork()` + `execve()`, so each process inherits its parent's identity unless
it changes it.

**systemd** is PID 1 on almost every modern distro. It starts **units** described by files:

| Unit type | Purpose | Example |
|---|---|---|
| `.service` | a daemon or one-shot job | `sshd.service` |
| `.timer` | runs a service on a schedule (cron replacement) | `apt-daily.timer` |
| `.socket` | starts a service when a connection arrives | `cups.socket` |
| `.target` | a group of units / boot stage | `multi-user.target` |
| `.path` | starts a unit when a file changes | `systemd-ask-password-wall.path` |

Unit search paths, highest priority first: `/etc/systemd/system/` (admin), `/run/systemd/system/`
(runtime), `/usr/lib/systemd/system/` or `/lib/systemd/system/` (packages). Users can also have
**user units** in `~/.config/systemd/user/`, which run as that user without root.

A minimal service:

```ini
[Unit]
Description=Example web app
After=network.target

[Service]
ExecStart=/opt/app/bin/server --port 8080
User=app
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

`systemctl enable` creates a symlink in `…/multi-user.target.wants/`, and that symlink is what makes
the unit start at boot.

**cron.** `crond` reads system-wide `/etc/crontab`, drop-ins in `/etc/cron.d/`, the
`/etc/cron.{hourly,daily,weekly,monthly}/` folders (run by `run-parts` or anacron), and per-user
crontabs in `/var/spool/cron/crontabs/<user>` (Debian) or `/var/spool/cron/<user>` (RHEL), which
users edit with `crontab -e`. The format is `minute hour day-of-month month day-of-week command`
(system files add a *user* field before the command). `at` runs one-off jobs.

```mermaid
flowchart TD
  K[Kernel] --> P1[PID 1: systemd]
  P1 --> T[targets: basic → multi-user → graphical]
  T --> S[.service units]
  P1 --> TM[.timer units] --> S2[service run on schedule]
  P1 --> C[cron.service] --> J[crontab jobs]
  S --> CH[child processes]
```

## Linux / Windows

=== "Linux"

    ```bash
    # Processes
    ps -eo pid,ppid,user,etime,cmd --forest | less   # full tree with parents
    pstree -alp                                      # tree with args + PIDs
    top / htop                                       # live view
    ls -l /proc/1234/exe /proc/1234/cwd              # real binary + working dir
    tr '\0' ' ' < /proc/1234/cmdline; echo           # exact command line
    ls -l /proc/*/exe 2>/dev/null | grep deleted     # binary deleted from disk while running (suspicious)
    kill -TERM 1234 / kill -KILL 1234

    # systemd
    systemctl list-units --type=service --state=running
    systemctl list-unit-files --state=enabled
    systemctl list-timers --all
    systemctl status sshd; systemctl cat sshd        # status + effective unit file (incl. drop-ins)
    systemctl show -p FragmentPath,ExecStart,User sshd
    journalctl -u sshd --since today
    systemctl --user list-units                      # current user's units
    systemd-analyze security sshd                    # sandboxing exposure score

    # cron & at
    crontab -l; sudo crontab -l -u alice
    cat /etc/crontab; ls -la /etc/cron.* /var/spool/cron/ 2>/dev/null
    atq
    ```

=== "Windows"

    ```powershell
    Get-CimInstance Win32_Process | Select ProcessId,ParentProcessId,Name,CommandLine  # ≈ ps -ef
    Get-CimInstance Win32_Service | Select Name,State,StartMode,PathName,StartName     # ≈ systemctl
    Get-ScheduledTask | Where State -ne Disabled                                       # ≈ cron/timers
    ```

    Services, the SCM and Scheduled Tasks are covered in [Windows](../20-windows/index.md) (phase P2).

## Red view
Read [ethics & legal](../ethics-and-legal.md) first. Only do this in your lab.

- **Systemd service persistence ([T1543.002](https://attack.mitre.org/techniques/T1543/002/)):** with
  root, an attacker drops a new unit (or a drop-in override in `*.service.d/`) that starts their
  program at boot. Without root, a **user unit** under `~/.config/systemd/user/` does the same for
  that user. Names are chosen to blend in (`dbus-helper.service`).
- **Systemd timers ([T1053.006](https://attack.mitre.org/techniques/T1053/006/)) and cron
  ([T1053.003](https://attack.mitre.org/techniques/T1053/003/)):** scheduled re-execution, often a
  "beacon every 5 minutes" so that access comes back after it's cleaned up.
- **Privilege escalation through scheduled jobs:** a root cron job or service that runs a script or
  binary the attacker can *write to*, or that uses a relative path / `PATH` the attacker controls
  (see [privilege escalation](privilege-escalation.md)).
- **Process discovery ([T1057](https://attack.mitre.org/techniques/T1057/)):** `ps aux` right after
  a foothold shows security agents, databases and other users' commands, which sometimes contain
  credentials in their arguments.
- **Hiding in plain sight:** renaming a process (`argv[0]`), running from `/dev/shm` or `/tmp`, or
  deleting the binary after start. All of these are detectable, as the Blue view shows.

## Blue view
- **Artifacts:**
    - New or changed files in `/etc/systemd/system/`, `/usr/lib/systemd/system/`,
      `~/.config/systemd/user/`, `/etc/cron*`, `/var/spool/cron/`.
    - `journalctl` shows `Started …` / `Reloading` lines for new units, and cron logs each run
      (`CRON[pid]: (root) CMD (…)`) to syslog or the journal.
    - Under `/proc/<pid>/`: `exe → (deleted)`, a `cwd` in `/tmp` or `/dev/shm`, a parent that makes
      no sense (a web server spawning `sh`).
- **Detection:**

    ```bash
    # auditd: watch persistence locations
    -w /etc/systemd/system/ -p wa -k systemd_persist
    -w /usr/lib/systemd/system/ -p wa -k systemd_persist
    -w /etc/crontab -p wa -k cron_persist
    -w /etc/cron.d/ -p wa -k cron_persist
    -w /var/spool/cron/ -p wa -k cron_persist
    ```

    ```bash
    # quick triage: units/crontabs changed in the last 7 days
    find /etc/systemd /usr/lib/systemd /lib/systemd ~/.config/systemd /etc/cron* /var/spool/cron \
         -type f -mtime -7 -ls 2>/dev/null
    # running services whose binary isn't owned by any package (Debian/Ubuntu; use rpm -qf on RHEL)
    systemctl list-units --type=service --state=running --no-legend --plain | awk '{print $1}' |
    while read -r u; do
      bin=$(systemctl show -p ExecStart --value "$u" | grep -o 'path=[^ ;]*' | head -1 | cut -d= -f2)
      [ -n "$bin" ] && ! dpkg -S "$bin" >/dev/null 2>&1 && echo "$u -> $bin (not from a package)"
    done
    # merged-/usr systems may report /usr/sbin vs /sbin false positives; check those by hand
    ```

    SigmaHQ has rules for this under [rules/linux](https://github.com/SigmaHQ/sigma/tree/master/rules/linux),
    for example file events creating systemd services and crontab edits.
    [Wazuh](https://wazuh.com/) FIM (syscheck) can watch the same paths with no extra rules.
- **Prevention / hardening:**
    - Restrict cron with `/etc/cron.allow` (an allow-list of users); `/etc/cron.deny` is weaker.
    - Root-owned, non-writable scripts for every root job; absolute paths inside crontabs and units.
    - Sandbox services: `User=`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`,
      `PrivateTmp=yes`. Check the result with `systemd-analyze security`.
    - Mount `/tmp` and `/dev/shm` with `noexec` where your workloads allow it.
- **D3FEND:** Process Spawn Analysis (D3-PSA), System Call Analysis (D3-SCA). See [D3FEND](https://d3fend.mitre.org/).

## Lab it
1. **Lab:** your home-lab Linux VM ([hypervisor & network](../lab/hypervisor-and-network.md)), and
   optionally the [Wazuh agent](../lab/siem-stack.md).
2. **Attack side:** as root, create a harmless `lab-beacon.service` + `lab-beacon.timer` that run
   `/usr/bin/logger "lab beacon"` every minute, and a user crontab entry for `lowpriv` that writes
   the date to `/tmp/cron-test`. Enable both. This mimics the *shape* of persistence with no payload.
3. **Detection side:** find both without remembering their names: `systemctl list-timers`, the
   `find -mtime` triage above, `ls /var/spool/cron/crontabs`, `ausearch -k systemd_persist`, and
   the Wazuh FIM alert if you have it. Record which method found each one fastest, then remove them.

## Check yourself
1. Which directory wins if the same unit name exists in `/etc/systemd/system/` and `/usr/lib/systemd/system/`?
2. What does `systemctl enable` actually change on disk?
3. Give three places a cron job can be defined, and say which one a non-root user can write to.
4. What does it mean if `/proc/<pid>/exe` points to a path ending in `(deleted)`?
5. Name three systemd sandboxing directives and what each one prevents.

## Go deeper
- [systemd.service(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html) and [systemd.exec(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html): every directive, including the sandboxing ones.
- [crontab(5)](https://man7.org/linux/man-pages/man5/crontab.5.html): the file format.
- [The Linux Command Line (free book)](https://linuxcommand.org/tlcl.php): the processes chapter.
- [HackTricks](https://hacktricks.wiki/): the Linux privilege escalation pages on cron and services.
- [SigmaHQ rules](https://sigmahq.io/): the Linux persistence rules to deploy and test.
