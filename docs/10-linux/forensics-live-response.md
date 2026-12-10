# Linux forensics & live response

**Level:** L3 · **Platforms:** Linux (Windows equivalents noted) · **ATT&CK:** blue-led; counters [T1685.006](https://attack.mitre.org/techniques/T1685/006/) (formerly T1070.002), [T1070.003](https://attack.mitre.org/techniques/T1070/003/), [T1070.006](https://attack.mitre.org/techniques/T1070/006/) · **Lab:** home lab Linux VM, Velociraptor

## What & why
When a Linux host is suspected of compromise, you have to answer *what happened, when, how, and
is it still happening?* without destroying the evidence that answers it. **Live response** is
collecting volatile evidence (memory, processes, network connections) from the running system.
**Forensics** is the careful analysis of that, plus disk images and logs, into a timeline. This
note is blue-led: the "red" part is what intruders do to make your job harder (clearing logs and
history, timestomping, running from deleted files). It is L3 and pulls together everything in the
Linux section, especially [logging](logging-journald-auditd.md) and [persistence](persistence.md).

## How it works

### Order of volatility
Collect the most short-lived evidence first ([RFC 3227](https://www.rfc-editor.org/rfc/rfc3227)):

| Order | Evidence | Lost when |
|---|---|---|
| 1 | CPU registers, cache | instantly |
| 2 | **Memory**: processes, network connections, ARP/route tables, kernel modules, logged-in users | reboot or power off |
| 3 | Temporary filesystems: `/tmp` (often tmpfs), `/dev/shm`, `/run` | reboot |
| 4 | Disk: files, logs, deleted-but-recoverable data | overwritten over time |
| 5 | Remote logs: SIEM, syslog server, cloud audit logs | retention period |
| 6 | Backups and archives | rotation |

### Live response principles
- **Change as little as possible, and write down what you change.** Every command you run alters
  memory and atime, and may overwrite deleted blocks.
- **Trusted tools:** run statically linked binaries from read-only media, or a collector such as
  Velociraptor or UAC. A rootkit can lie through the host's own `ps`, `ls` and `ss`.
- **Write output off the box**: to an external disk, over the network (`| ssh analyst@... 'cat > file'`),
  or to the collector's server. Never to the suspect disk.
- **Hash everything** you collect (`sha256sum`) and keep the hashes with your notes for chain of custody.
- **Use UTC** and record the host's clock offset (`date -u` against a known-good clock).
- **Contain vs. collect:** isolate the network (a host firewall or a switch port) *before* pulling the
  power. Pulling the power loses memory; leaving the host online lets the attacker react.

### The flow

```mermaid
flowchart LR
  A[Alert / suspicion] --> B[Scope & document<br/>who, what, when, clock offset]
  B --> C[Memory capture<br/>AVML / LiME]
  C --> D[Live triage<br/>processes, network, users, persistence]
  D --> E[Contain<br/>isolate network]
  E --> F[Disk image or<br/>triage collection]
  F --> G[Timeline<br/>filesystem + logs + memory]
  G --> H[Findings, IOCs,<br/>eradicate & recover]
```

### Timestamps on Linux
Each inode carries **mtime** (content modified), **atime** (accessed; often reduced by `relatime`),
**ctime** (inode metadata changed; you can't set it directly from userspace) and, on ext4/xfs/btrfs,
**btime/crtime** (birth). `touch` can fake mtime and atime (timestomping, T1070.006) but not ctime.
An mtime older than the ctime on a system binary is a classic clue.

## Linux / Windows

=== "Linux"

    ```bash
    # 0) Record context: run from trusted media, send output off-host
    date -u; hostnamectl; uptime; cat /proc/sys/kernel/tainted

    # 1) Memory first (pick one; both need root, run from external media)
    #    AVML (userspace, no kernel module):  ./avml /mnt/usb/host-mem.lime
    #    LiME (kernel module built for this exact kernel)
    sha256sum /mnt/usb/host-mem.lime

    # 2) Volatile state
    ps -eo pid,ppid,user,lstart,cmd --forest
    ls -l /proc/*/exe 2>/dev/null | grep -E '\(deleted\)|/tmp/|/dev/shm/'   # running from deleted or temp files
    ss -tanp; ss -uanp; ip neigh; ip route
    who -a; w; last -F -n 50; lastb -F -n 50 2>/dev/null
    lsmod; cat /proc/modules | wc -l
    lsof -nP +L1 2>/dev/null                 # open files that were deleted (link count < 1)

    # 3) Logs (copy before they rotate)
    journalctl --since "2 days ago" -o short-iso-precise > /mnt/usb/journal.txt
    cp -a /var/log/auth.log* /var/log/secure* /var/log/audit/ /var/log/wtmp /var/log/btmp /mnt/usb/ 2>/dev/null

    # 4) Quick file timeline of a suspect area (mtime, ctime, owner, mode, path)
    find /etc /tmp /var/tmp /dev/shm /home /root -xdev -newermt '3 days ago' \
         -printf '%T+ %C+ %u %m %p\n' 2>/dev/null | sort > /mnt/usb/recent-files.txt

    # 5) Disk image (from a rescue boot, or of a detached volume), then verify
    #    dd if=/dev/sdb of=/mnt/evidence/sdb.img bs=4M conv=noerror,sync status=progress
    #    sha256sum /dev/sdb /mnt/evidence/sdb.img
    #    Analyse read-only: mount -o ro,noload,loop sdb.img /mnt/case   (noload: skip ext4 journal replay)
    ```

=== "Windows"

    ```powershell
    Get-Process | Select-Object Id, ProcessName, Path, StartTime
    Get-NetTCPConnection | Select-Object LocalAddress, RemoteAddress, State, OwningProcess
    ```

    Windows triage (event logs, registry hives, prefetch, KAPE-style collection) is in the
    [Windows section](../20-windows/index.md).

## Red view
- **What intruders do to frustrate forensics** (understand it so you can spot it; lab and scope
  rules in [ethics & legal](../ethics-and-legal.md)):
    - Clear or edit logs: truncate `auth.log`, `journalctl --vacuum-*`, edit `wtmp`
      ([T1685.006](https://attack.mitre.org/techniques/T1685/006/), formerly T1070.002).
    - Clear or disable shell history: `unset HISTFILE`, symlink history to `/dev/null`
      ([T1070.003](https://attack.mitre.org/techniques/T1070/003/)).
    - Timestomp files to match their neighbours ([T1070.006](https://attack.mitre.org/techniques/T1070/006/)).
    - Delete files on disk (tooling and droppers, [T1070.004](https://attack.mitre.org/techniques/T1070/004/))
      while keeping the process running, or run from memory-only locations (`/dev/shm`, memfd).
    - Rootkits that hide processes, files and connections from the host's own tools.
- **Why that often fails:** remote logging, ctime, memory images, and inconsistencies (a gap in
  a log, an empty history for an active admin, a `(deleted)` binary still running) are all
  evidence in themselves.

## Blue view
- **Artifacts, and where to find them:**

    | Question | Source |
    |---|---|
    | Who logged in, from where | `/var/log/auth.log` or `/var/log/secure`, `journalctl -u ssh*`, `last -f /var/log/wtmp`, `lastb` (failures), `lastlog` |
    | What they ran | auditd `EXECVE` records (`ausearch -m EXECVE -i`), `~/.bash_history`, `sudo` lines in the auth log |
    | What changed | file mtime/ctime/btime, `debsums -c` / `rpm -Va`, package logs (`/var/log/dpkg.log`, `/var/log/dnf.log`) |
    | What persists | the sweep in [persistence](persistence.md) |
    | What was running and talking | the memory image: Volatility 3 `linux.pslist`, `linux.pstree`, `linux.bash`, `linux.lsmod`, `linux.sockstat` (plugin names vary a little between versions) |
    | Web entry point | web server access/error logs (`/var/log/nginx/`, `/var/log/apache2/`) correlated with the first suspicious process time |

- **Detection of anti-forensics:** alert on log truncation (file size going down, an auditd watch
  on `/var/log/` writes by non-logging processes), `journalctl --vacuum` and `history -c`
  in auditd `EXECVE`, `HISTFILE` set to `/dev/null`, and processes whose `exe` is `(deleted)`.
  SigmaHQ has Linux rules for history and log clearing under
  [rules/linux](https://github.com/SigmaHQ/sigma/tree/master/rules/linux).
- **Prevention / readiness** (forensics is only as good as the preparation):
    - **Ship logs off the host** (rsyslog/journald forwarding, Wazuh agent) so local clearing
      doesn't erase them. See [logging](logging-journald-auditd.md) and the [SIEM stack](../lab/siem-stack.md).
    - Enable auditd `execve` logging and keep the rules immutable (`-e 2`).
    - Keep NTP in sync on every host, or timelines won't line up.
    - Pre-stage tools: a USB stick or share with AVML, a Velociraptor offline collector, and UAC.
    - Practise: an IR plan you have never run is a guess.
- **D3FEND:** Detect, Isolate and Evict tactics, for example Process Analysis, File Analysis and
  Network Isolation ([d3fend.mitre.org](https://d3fend.mitre.org/)).

### Velociraptor in one paragraph
[Velociraptor](https://docs.velociraptor.app/) is a free, open-source endpoint visibility and
DFIR tool. A server sends **artifacts** (VQL queries packaged with a name) to agents and collects
the results centrally. For Linux live response you run built-in artifacts such as
`Linux.Sys.Pslist`, `Linux.Sys.Crontab`, `Linux.Ssh.AuthorizedKeys` and `Linux.Search.FileFinder`
across one host or a whole fleet, and can then **hunt** for an IOC everywhere at once. For hosts
without an agent, build an **offline collector**: a single binary that runs a fixed artifact set
and writes a zip you analyse later.

### Building a timeline
1. Filesystem: `fls -r -m / sdb.img > body.txt` then `mactime -b body.txt -d > fs-timeline.csv`
   ([The Sleuth Kit](https://www.sleuthkit.org/)), or `log2timeline`/`psort` from
   [Plaso](https://plaso.readthedocs.io/) to merge filesystem, logs and more into one "super timeline".
2. Logs: auth, journal, audit, web server, normalised to UTC.
3. Memory: process start times and connections from Volatility.
4. Merge, sort, then work outward from the first confirmed malicious event: what came just before
   it (the entry point) and what followed (spread, persistence, data access).

## Lab it
1. **Lab:** two home-lab VMs: a Velociraptor server and a Linux target with the client installed,
   plus the target's Wazuh agent ([SIEM stack](../lab/siem-stack.md)). Snapshot the target.
2. **Attack side (play the intruder, benignly):** SSH in with a lab account, run a few discovery
   commands, add a cron line and an `authorized_keys` entry (from the [persistence](persistence.md)
   lab), copy a harmless script to `/dev/shm` and leave it running with `sleep`, then delete the
   script on disk and clear your shell history.
3. **Detection side:** capture memory with AVML to the Velociraptor server or a second disk;
   run the live-triage commands and the Velociraptor artifacts above; find the deleted-but-running
   process, the persistence entries and the login. Build a timeline (Plaso or Sleuth Kit on a
   disk image of the snapshot) and write a one-page incident summary with the
   [lab write-up template](../note-templates/lab-writeup.md).

## Check yourself
1. Why does memory come before disk in the order of volatility, and what do you lose by pulling the power?
2. Which inode timestamp can't `touch` fake, and how does that help you spot timestomping?
3. How do you find a process whose binary has been deleted from disk?
4. Why mount a disk image with `ro,noload`, and why hash both the source and the image?
5. What three preparations make local log-clearing by an intruder almost useless?

## Go deeper
- [Velociraptor documentation](https://docs.velociraptor.app/): artifacts, hunts and offline collectors.
- [Volatility 3](https://volatility3.readthedocs.io/en/latest/): memory analysis (Linux needs a symbol table for the exact kernel).
- [awesome-incident-response](https://github.com/meirwah/awesome-incident-response): tools for every IR phase.
- [AVML](https://github.com/microsoft/avml), [LiME](https://github.com/504ensicsLabs/LiME), [UAC](https://github.com/tclahr/uac): memory acquisition and triage collection.
- [SANS posters & cheat sheets](https://www.sans.org/posters/): the Linux forensics / IR posters.
- Related: [persistence](persistence.md) · [containers from the host's view](containers-namespaces-cgroups.md) (container forensics starts there).
