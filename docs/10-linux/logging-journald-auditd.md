# Logging: journald, rsyslog & auditd

**Level:** L1 · **Platforms:** Linux (Windows equivalents noted) · **ATT&CK:** [T1685.006](https://attack.mitre.org/techniques/T1685/006/), [T1685.004](https://attack.mitre.org/techniques/T1685/004/), [T1070.003](https://attack.mitre.org/techniques/T1070/003/) · **Lab:** home-lab Linux VM + Wazuh agent

## What & why
Logs are the defender's memory. On Linux they come from three systems that overlap: **journald**
(systemd's structured binary journal), **rsyslog** (classic text files in `/var/log` and remote
forwarding), and **auditd** (the kernel audit subsystem, which can record syscalls such as every
`execve` or every write to `/etc/shadow`). Attackers know this, so clearing or muting logs is one
of the first things they do after getting root. This note shows where each log lives, how to
query it, how to write useful audit rules, and how to get logs **off the box** before someone can
erase them. Every Blue view in the Linux section relies on it.

## How it works

```mermaid
flowchart LR
  app[Apps / daemons] -- syslog() / stdout --> jd[systemd-journald]
  kern[Kernel printk] --> jd
  jd -- forwards --> rs[rsyslog]
  rs --> files[/var/log/*.log/]
  rs -- TCP/TLS --> remote[(Central log server / SIEM)]
  ka[Kernel audit subsystem] --> ad[auditd] --> al[/var/log/audit/audit.log/]
  ad -. audisp / Wazuh / Filebeat .-> remote
```

**journald** collects stdout/stderr of services, syslog messages and kernel messages, and stores
them with metadata fields (`_PID`, `_UID`, `_COMM`, `_SYSTEMD_UNIT`, `_BOOT_ID`). It is persistent
only if `/var/log/journal/` exists or `Storage=persistent` is set in `/etc/systemd/journald.conf`.
Otherwise the journal lives in `/run` and is lost at reboot.

**rsyslog** writes the familiar text files. Which file depends on the distro:

| What | Debian / Ubuntu | RHEL / Fedora |
|---|---|---|
| Authentication, sudo, SSH | `/var/log/auth.log` | `/var/log/secure` |
| General system | `/var/log/syslog` | `/var/log/messages` |
| Kernel | `/var/log/kern.log` | in `messages` |
| Package installs | `/var/log/dpkg.log`, `/var/log/apt/` | `/var/log/dnf.log` |
| Logins (binary) | `/var/log/wtmp`, `btmp`, `lastlog` | same |
| Audit | `/var/log/audit/audit.log` | same |

`wtmp` (successful logins), `btmp` (failed logins) and `lastlog` are binary files that you read with
`last`, `lastb` and `lastlog`.

**auditd** loads rules into the kernel. There are two kinds:

- **Watch rules** `-w path -p rwxa -k key` record access to a file or directory.
- **Syscall rules** `-a always,exit -F arch=b64 -S <syscall> -F <filters> -k key` record syscalls.
  `auid` (the *audit* UID) is the login user, and it survives `sudo` and `su`. Filtering on
  `auid>=1000 -F auid!=-1` (`-1`, also written `4294967295`, means "unset") keeps human activity
  and drops most daemon noise.

One event produces several records (`SYSCALL`, `EXECVE`, `CWD`, `PATH`, `PROCTITLE`) that share an
event ID, such as `msg=audit(1700000000.123:456)`. `ausearch` groups them for you.

## Linux / Windows

=== "Linux"

    ```bash
    # journald
    journalctl -b                         # this boot
    journalctl -u ssh --since "1 hour ago"
    journalctl _COMM=sudo -o short-iso    # every sudo invocation
    journalctl -p warning..alert          # priority filter
    journalctl -g 'Failed password'       # grep inside the journal (needs PCRE2 build)
    journalctl -f                         # follow
    journalctl --list-boots; journalctl --disk-usage
    journalctl -o json-pretty -n 1        # see all metadata fields of an entry

    # text logs + login records
    sudo tail -f /var/log/auth.log
    sudo zgrep -h 'Accepted' /var/log/auth.log*   # include rotated + gzipped
    last -Faiw | head; sudo lastb | head; lastlog | grep -v Never

    # auditd
    sudo auditctl -s                      # status (enabled, lost events, backlog)
    sudo auditctl -l                      # loaded rules
    sudo ausearch -k identity -i          # events for a key, interpreted
    sudo ausearch -m EXECVE -ts recent -i
    sudo aureport --summary; sudo aureport -au   # auth report
    sudo augenrules --load                # load rules from /etc/audit/rules.d/*.rules
    ```

=== "Windows"

    ```powershell
    Get-WinEvent -LogName Security -MaxEvents 20                     # ≈ auth.log
    Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625}     # failed logons ≈ lastb
    auditpol /get /category:*                                        # ≈ auditctl -l
    ```

    Event logs, audit policy and Sysmon are covered in [Windows](../20-windows/index.md) (phase P2).

### A starter auditd ruleset
Save as `/etc/audit/rules.d/50-cookbook.rules` and load it with `augenrules --load`. For
production, start from a maintained set such as [Neo23x0/auditd](https://github.com/Neo23x0/auditd)
and tune it.

```bash
## buffer + failure mode
-b 8192
-f 1

## identity & privilege
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers

## persistence locations
-w /etc/systemd/system/ -p wa -k systemd_persist
-w /etc/cron.d/ -p wa -k cron_persist
-w /var/spool/cron/ -p wa -k cron_persist
-w /etc/ssh/sshd_config -p wa -k sshd_config
-w /root/.ssh/ -p wa -k ssh_keys

## logging tampering
-w /var/log/audit/ -p wa -k audit_log_tamper
-w /etc/audit/ -p wa -k audit_config
-w /usr/sbin/auditctl -p x -k audit_tools

## every command run by a logged-in human (noisy but gold for IR)
-a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=-1 -k exec
-a always,exit -F arch=b32 -S execve -F auid>=1000 -F auid!=-1 -k exec

## kernel module loading
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k modules

## make the rules immutable until reboot (put this last)
-e 2
```

## Red view
Read [ethics & legal](../ethics-and-legal.md) first. Only do this in your lab.

- **Clearing Linux logs ([T1685.006](https://attack.mitre.org/techniques/T1685/006/), formerly T1070.002):** truncating
  or deleting files in `/var/log`, vacuuming the journal, or editing `wtmp`/`lastlog` to remove a
  login. It needs root (or the `adm` group for reading).
- **Impairing the audit system ([T1685.004](https://attack.mitre.org/techniques/T1685/004/), formerly T1562.012):**
  stopping auditd, deleting rules with `auditctl -D`, or changing `/etc/audit/` so that rules don't
  load at the next boot.
- **Clearing shell history ([T1070.003](https://attack.mitre.org/techniques/T1070/003/)):**
  unsetting `HISTFILE`, `history -c`, or symlinking `~/.bash_history` to `/dev/null`.
- **The attacker's problem:** each of these actions *is itself* an event. A truncated file leaves a
  gap, `auditctl -D` is logged before it takes effect, and logs already forwarded to a remote
  server can't be recalled. That's why central logging matters so much.

## Blue view
- **Artifacts:**
    - Gaps in timestamps, files suddenly smaller than their rotated siblings, `wtmp` entries that
      don't match `auth.log`.
    - The audit records `CONFIG_CHANGE` (rules changed) and `DAEMON_END` / `SERVICE_STOP` for
      `auditd`, and journal entries `Stopped Security Auditing Service`.
    - History files of length 0 or symlinked to `/dev/null`.
- **Detection:**
    - `ausearch -m CONFIG_CHANGE,DAEMON_END -i` and `ausearch -k audit_log_tamper -i`.
    - Alert in the SIEM when a host *stops sending logs*. A silent host is a signal in its own right.
    - SigmaHQ has auditd and process-creation rules for log clearing, history tampering and audit
      service changes under [rules/linux](https://github.com/SigmaHQ/sigma/tree/master/rules/linux).

    ```yaml
    title: Linux audit rules deleted or audit daemon stopped
    logsource: { product: linux, service: auditd }
    detection:
      rule_change:
        type: CONFIG_CHANGE
        op: remove_rule
      daemon_end:
        type: DAEMON_END
      condition: rule_change or daemon_end
    level: high
    ```

- **Prevention / hardening:**
    - **Forward logs off the host** in near real time: rsyslog over TCP/TLS, the Wazuh agent, or
      audisp plugins. Logs that leave the host can't be cleared from it.
    - `-e 2` makes audit rules immutable until reboot, so changing them needs a reboot, which is
      itself visible.
    - Persistent journal (`Storage=persistent`), and enough retention (`SystemMaxUse=`).
    - Restrict who can read logs: membership of `adm` / `systemd-journal` is sensitive.
    - Set `-f 1` (printk on failure). `-f 2` (panic) only if you can afford downtime.
    - Time sync (chrony/NTP) on every host, otherwise you can't build a cross-host timeline.
- **D3FEND:** System Call Analysis (D3-SCA). See [D3FEND](https://d3fend.mitre.org/).

## Lab it
1. **Lab:** home-lab Linux VM with the Wazuh agent ([SIEM stack](../lab/siem-stack.md)).
2. **Attack side:** load the starter ruleset *without* the final `-e 2`. As root, simulate
   tampering in a lab-only way: `auditctl -D`, then `systemctl stop auditd`, then truncate a test
   file you created in `/var/log/lab-test.log`. Also run `unset HISTFILE` in one shell.
3. **Detection side:** restart auditd, reload the rules, and find the evidence: `ausearch -m
   CONFIG_CHANGE -i`, `journalctl -u auditd`, and the Wazuh alerts for the stopped service and for
   the file integrity change. Write down which actions left *no* trace locally (the unset HISTFILE),
   and which data only the SIEM still has. Then add `-e 2` and confirm that `auditctl -D` now fails.

## Check yourself
1. Why can `journalctl` show nothing from before the last reboot on some systems, and how do you fix it?
2. What is `auid`, and why filter `execve` rules on `auid>=1000`?
3. On Ubuntu, where do you look for SSH logins, and on RHEL?
4. What does `-e 2` do, and what does an attacker have to do to get around it?
5. Why is "this host stopped sending logs" a detection in its own right?

## Go deeper
- [auditctl(8)](https://man7.org/linux/man-pages/man8/auditctl.8.html) and [audit.rules(7)](https://man7.org/linux/man-pages/man7/audit.rules.7.html): rule syntax.
- [journalctl(1)](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html): every filter and output mode.
- [Neo23x0/auditd](https://github.com/Neo23x0/auditd): a well-commented best-practice ruleset with ATT&CK tags.
- [Wazuh](https://wazuh.com/): the auditd and FIM integration you'll use in the [SIEM stack](../lab/siem-stack.md).
- [SANS posters & cheat sheets](https://www.sans.org/posters/): Linux log and IR cheat sheets.
- [SigmaHQ rules](https://sigmahq.io/): auditd-based Linux rules.
