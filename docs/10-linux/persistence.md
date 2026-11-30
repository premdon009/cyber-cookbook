# Persistence techniques & how to find them

**Level:** L3 · **Platforms:** Linux (Windows equivalents noted) · **ATT&CK:** [T1543.002](https://attack.mitre.org/techniques/T1543/002/), [T1053.003](https://attack.mitre.org/techniques/T1053/003/), [T1098.004](https://attack.mitre.org/techniques/T1098/004/), [T1546.004](https://attack.mitre.org/techniques/T1546/004/), [T1547.006](https://attack.mitre.org/techniques/T1547/006/) · **Lab:** home lab Linux VM + Wazuh/auditd

## What & why
Persistence is how an intruder keeps access after a reboot, a password change or a killed
process. On Linux, almost every persistence technique is just a **normal admin feature used for
the wrong purpose**: a systemd unit, a cron line, an SSH key, a line in `.bashrc`. That is why
attackers like it, and also why defenders can find it. Each mechanism lives in a known, small set
of places that you can baseline, monitor and sweep. This is L3 material. It builds on
[processes, systemd & cron](processes-systemd-cron.md), [SSH](ssh-hardening.md) and
[privilege escalation](privilege-escalation.md), and it feeds
[forensics & live response](forensics-live-response.md).

## How it works
Every persistence mechanism answers one question: *what will run my code again, and when?*

```mermaid
flowchart LR
  subgraph boot[At boot]
    U[systemd units / generators]
    K[kernel modules]
    R[rc.local / init scripts]
    D[udev rules]
  end
  subgraph time[On a schedule]
    C[cron / anacron]
    T[systemd timers]
    AT[at jobs]
  end
  subgraph login[On login / shell start]
    SSH[SSH authorized_keys]
    RC[.bashrc, .profile, /etc/profile.d]
    PAM[PAM modules]
    XDG[XDG autostart - desktops]
  end
  subgraph use[On every program start]
    PRE["/etc/ld.so.preload, LD_PRELOAD"]
    BIN[trojaned binaries]
  end
  subgraph account[Access, not code]
    ACC[new or UID-0 accounts]
    WS[web shells]
  end
```

| Mechanism | Where it lives | Needs root? | ATT&CK |
|---|---|---|---|
| systemd service | `/etc/systemd/system/`, `~/.config/systemd/user/` | system: yes · user: no | [T1543.002](https://attack.mitre.org/techniques/T1543/002/) |
| systemd timer | `*.timer` next to the units above | as above | [T1053.006](https://attack.mitre.org/techniques/T1053/006/) |
| cron | `/etc/crontab`, `/etc/cron.d/`, `/etc/cron.{hourly,daily,...}`, `/var/spool/cron/` | per-user crontab: no | [T1053.003](https://attack.mitre.org/techniques/T1053/003/) |
| at | `/var/spool/cron/atjobs` (path varies by distro) | no | [T1053.002](https://attack.mitre.org/techniques/T1053/002/) |
| SSH authorized keys | `~/.ssh/authorized_keys`, plus `AuthorizedKeysFile` in `sshd_config` | no (own account) | [T1098.004](https://attack.mitre.org/techniques/T1098/004/) |
| Shell config | `~/.bashrc`, `~/.profile`, `/etc/profile.d/`, `/etc/bash.bashrc` | user files: no | [T1546.004](https://attack.mitre.org/techniques/T1546/004/) |
| RC / init scripts | `/etc/rc.local`, `/etc/init.d/` | yes | [T1037.004](https://attack.mitre.org/techniques/T1037/004/) |
| Kernel module (LKM rootkit) | `/lib/modules/`, `/etc/modules-load.d/` | yes | [T1547.006](https://attack.mitre.org/techniques/T1547/006/) |
| Dynamic linker preload | `/etc/ld.so.preload` | yes | [T1574.006](https://attack.mitre.org/techniques/T1574/006/) |
| PAM module | `/etc/pam.d/`, `/lib/*/security/` | yes | [T1556.003](https://attack.mitre.org/techniques/T1556/003/) |
| New account / UID 0 | `/etc/passwd`, `/etc/shadow`, `/etc/sudoers.d/` | yes | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) |
| XDG autostart | `~/.config/autostart/`, `/etc/xdg/autostart/` | no | [T1547.013](https://attack.mitre.org/techniques/T1547/013/) |
| Web shell | web root (`/var/www/...`) | web user | [T1505.003](https://attack.mitre.org/techniques/T1505/003/) |
| Trojaned binary | `/usr/bin/`, `/usr/sbin/` | yes | [T1554](https://attack.mitre.org/techniques/T1554/) |

Two rules of thumb. **User-level** mechanisms (user crontab, `~/.ssh`, `.bashrc`, user systemd
units) need no root, so they show up early in an intrusion. **Root-level** mechanisms in the
kernel, the linker or PAM are rootkit territory: they can hide themselves from the tools you would
use to look, so answer them from trusted media or a memory image.

## Linux / Windows

=== "Linux"

    ```bash
    # --- a persistence sweep (run as root, read-only) ---
    # systemd: enabled units, and unit files not owned by any package
    systemctl list-unit-files --state=enabled
    systemctl list-timers --all
    find /etc/systemd /usr/lib/systemd /lib/systemd ~/.config/systemd /home/*/.config/systemd \
         -name '*.service' -o -name '*.timer' 2>/dev/null | xargs ls -la --time-style=long-iso

    # cron and at
    cat /etc/crontab; ls -la /etc/cron.d /etc/cron.* /var/spool/cron/crontabs 2>/dev/null
    for u in $(cut -d: -f1 /etc/passwd); do crontab -l -u "$u" 2>/dev/null | sed "s/^/$u: /"; done
    atq

    # SSH keys for every account
    for d in /root /home/*; do ls -la "$d/.ssh/authorized_keys"* 2>/dev/null; done
    grep -Ei '^(AuthorizedKeysFile|PermitRootLogin)' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* 2>/dev/null

    # shell start-up files changed recently
    find /etc/profile.d /etc/bash.bashrc /root /home -maxdepth 2 \
         \( -name '.*rc' -o -name '.profile' -o -name '*.sh' \) -newermt '7 days ago' 2>/dev/null

    # accounts: extra UID 0, new users, sudoers drop-ins
    awk -F: '$3 == 0 {print}' /etc/passwd
    ls -la /etc/sudoers.d/

    # linker preload, PAM, kernel modules
    cat /etc/ld.so.preload 2>/dev/null          # normally absent or empty
    ls -la --time-style=long-iso /etc/pam.d/ /lib/x86_64-linux-gnu/security/ 2>/dev/null
    lsmod; cat /etc/modules-load.d/*.conf 2>/dev/null

    # package integrity: files that differ from what the package shipped
    debsums -c 2>/dev/null   # Debian/Ubuntu (apt install debsums)
    rpm -Va 2>/dev/null      # RHEL/Fedora
    ```

=== "Windows"

    ```powershell
    Get-ScheduledTask | Where-Object State -ne Disabled
    Get-CimInstance Win32_StartupCommand
    ```

    Run keys, services, WMI subscriptions and Autoruns are covered in the
    [Windows section](../20-windows/index.md).

## Red view
- **Precondition:** code execution on the host. User-level persistence needs only the compromised
  account; system-level persistence needs root (usually after
  [privilege escalation](privilege-escalation.md)). Lab or authorised scope only; see
  [ethics & legal](../ethics-and-legal.md).
- **How attackers choose:** they pick mechanisms that blend in (a unit named like a real
  service, a timer instead of an obvious crontab line), usually set up more than one (key + cron +
  service), and favour features that survive password resets (SSH keys, PAM).
- **Rootkits** (kernel modules, `ld.so.preload` libraries) also hide files, processes and
  connections. They are the reason "the box looks clean" is never proof if you only asked the box.
- **Real-world references:** ATT&CK's per-technique "Procedure Examples" list which threat groups
  and malware families used each mechanism. Read them for context, not code.
- **ATT&CK:** Persistence tactic ([TA0003](https://attack.mitre.org/tactics/TA0003/)): T1543.002,
  T1053.003 / .006 / .002, T1098.004, T1546.004, T1037.004, T1547.006, T1574.006, T1556.003,
  T1136.001, T1547.013, T1505.003, T1554.

## Blue view
- **Artifacts:**
    - New or modified files in the locations in the table above, owned by no package
      (`dpkg -S <file>` / `rpm -qf <file>` returns "not found").
    - `systemctl daemon-reload` and new unit start messages in the journal; `CRON[...]: (user) CMD`
      lines in `/var/log/syslog` or `/var/log/cron`.
    - `sshd` "Accepted publickey for X ... SHA256:<fingerprint>" lines where the fingerprint is new.
    - Kernel: "module verification failed" / "loading out-of-tree module taints kernel" in
      `dmesg`, and a kernel taint flag (`cat /proc/sys/kernel/tainted` is non-zero).
- **Detection:** file-integrity and audit watches on the persistence paths:

    ```bash
    # /etc/audit/rules.d/persistence.rules
    -w /etc/systemd/system/ -p wa -k persist_systemd
    -w /etc/cron.d/ -p wa -k persist_cron
    -w /etc/crontab -p wa -k persist_cron
    -w /var/spool/cron/ -p wa -k persist_cron
    -w /etc/ld.so.preload -p wa -k persist_preload
    -w /etc/pam.d/ -p wa -k persist_pam
    -w /etc/profile.d/ -p wa -k persist_shell
    -w /root/.ssh/ -p wa -k persist_ssh
    -a always,exit -F arch=b64 -S init_module,finit_module -k persist_kmod
    ```

    Wazuh's FIM (`syscheck`) can watch the same directories with `realtime="yes"`, and
    `/home/*/.ssh` can be covered with wildcard paths. SigmaHQ's
    [rules/linux](https://github.com/SigmaHQ/sigma/tree/master/rules/linux) include auditd rules for
    systemd/cron file creation and `ld.so.preload` writes. Also run the sweep above on a schedule
    and **diff it against yesterday's**: new entries are your alert.
- **Prevention / hardening:**
    - Restrict who can schedule jobs (`/etc/cron.allow`, `/etc/at.allow`).
    - SSH: `AuthorizedKeysFile` in a root-owned location such as
      `/etc/ssh/authorized_keys/%u`, so users can't add their own keys; or use SSH certificates.
    - Kernel: Secure Boot with module signature enforcement (`module.sig_enforce=1`, or kernel
      lockdown mode), and `kernel.modules_disabled=1` after boot on fixed-function servers.
    - Immutable infrastructure: rebuild servers from images instead of fixing them in place, and
      check package integrity (`debsums`, `rpm -Va`, AIDE).
- **D3FEND:** File Integrity Monitoring-style countermeasures (File Analysis, Service Binary
  Verification) and Scheduled Job Analysis; browse [d3fend.mitre.org](https://d3fend.mitre.org/).

## Lab it
1. **Lab:** your home-lab Linux VM with the Wazuh agent installed ([SIEM stack](../lab/siem-stack.md))
   and the auditd rules above loaded. Snapshot it first. For safe, documented test procedures,
   use the Linux persistence tests in [Atomic Red Team](https://www.atomicredteam.io/) (for
   example under T1053.003 and T1098.004), which create benign entries and include cleanup.
2. **Attack side:** add five harmless persistence entries that only `touch /tmp/persist-<name>`:
   a user crontab line, a system timer, an extra `authorized_keys` entry, a `.bashrc` line and a
   systemd service. Reboot and confirm that each one fired.
3. **Detection side:** without looking at your notes, find all five using only the sweep commands
   and the Wazuh/auditd alerts. Record the alert or log line for each. Then revert the snapshot
   and turn the sweep into a script that diffs its output against a saved baseline.

## Check yourself
1. Which persistence mechanisms need no root at all?
2. How would you tell a legitimate systemd unit from an implanted one in under a minute?
3. Why is `/etc/ld.so.preload` especially dangerous, and what does a clean system usually have in it?
4. What does a non-zero `/proc/sys/kernel/tainted` tell you, and what doesn't it tell you?
5. Why can't you fully trust the output of `ps`, `ls` or `ss` on a host you suspect has a rootkit?

## Go deeper
- [MITRE ATT&CK Persistence tactic](https://attack.mitre.org/tactics/TA0003/): every technique with its procedure examples and detection notes.
- [Atomic Red Team](https://www.atomicredteam.io/): small, documented tests for each technique, for detection validation.
- [HackTricks](https://hacktricks.wiki/): attacker-side notes on Linux persistence locations.
- [SigmaHQ rules](https://sigmahq.io/): auditd/file-event detections for these paths.
- [Wazuh](https://wazuh.com/): FIM and rootcheck documentation.
- Next: [Linux forensics & live response](forensics-live-response.md).
