# Dirty Pipe: writing into files you can only read (2022)

| | |
|---|---|
| **Date** | exploitable since Linux 5.8 (2020); reported 2022-02-20; fixed in stable kernels 2022-02-23; disclosed 2022-03-07 |
| **CVE / CVSS** | CVE-2022-0847, CVSS 3.1 7.8 (NVD); CWE-665 Improper Initialization |
| **CISA KEV** | added 2022-04-25 (federal due date 2022-05-16) |
| **Affected** | Linux kernel 5.8 and later, before 5.16.11, 5.15.25 and 5.10.102 (NVD), plus distro kernels that carry the same code: Red Hat lists RHEL 8, Ubuntu lists 21.10's 5.13 kernel. Android devices on affected kernels (Kellermann reproduced it on a Pixel 6) were exposed until the 2022-05-05 patch level |
| **Bug class** | uninitialised `flags` field in a pipe buffer, which lets a pipe write land in a file's page cache |
| **Impact** | any local user, or a process in a container on the same kernel, can overwrite parts of files it may only read (`/etc/passwd`, a SUID binary) and become root |

## Timeline
- **2016**: a kernel change (Linux 4.9) leaves a pipe buffer's `flags` field uninitialised in two
  helpers. Nothing uses the stale value yet.
- **2020-05**: Linux 5.8 adds a "can merge" flag for pipe buffers, and the stale flag becomes
  exploitable (Kellermann).
- **2021-04-29**: a customer of CM4all reports corrupted log downloads, the trail that leads Max
  Kellermann to the bug ten months later.
- **2022-02-20**: Kellermann reports the bug, with a working exploit, to the kernel security team.
- **2022-02-21 / 02-23**: the one-line fix is written; stable kernels 5.16.11, 5.15.25 and
  5.10.102 ship it.
- **2022-03-07**: public disclosure, named after Dirty COW; NVD publishes 2022-03-10.
- **2022-04-25**: CISA adds it to KEV. **2022-05**: Android's bulletin fixes it and notes
  "limited, targeted exploitation".

## How it works
A pipe is a ring of buffer slots; each slot points to a page of memory and carries `flags`.

1. **The merge flag.** `PIPE_BUF_FLAG_CAN_MERGE` tells the kernel that a small write may be
   appended into the page already in the last slot, instead of using a new page.
2. **Splice shares pages.** `splice()` moves file data into a pipe without copying: the slot
   points straight at the file's page in the *page cache*, the kernel's in-memory copy of the file.
3. **The stale flag.** When a slot was set up for spliced data, the kernel didn't reset `flags`.
   If the slot's previous use left CAN_MERGE set, the file's cached page now carries it.
4. **The write lands in the file.** The next write into the pipe is merged into that cached page.
   It never passes through the normal file-write path, so no permission check runs. Every program
   that reads the file now sees the attacker's bytes, even though the file on disk is unchanged.

Limits shape how it's used: the write can't start at the very beginning of a page, can't cross a
page boundary and can't grow the file. That suits short overwrites, such as a line of
`/etc/passwd` or a few bytes of a SUID program. The fix sets `flags` to zero when a buffer is
created.

```mermaid
flowchart LR
  F[Read-only file<br/>e.g. /etc/passwd] -->|splice| S[Pipe slot points at<br/>the cached page]
  O[Old slot use left<br/>CAN_MERGE set] -.->|flags not reset| S
  W[Next write<br/>into the pipe] -->|merged into<br/>the cached page| S
  S --> R[Every reader sees the<br/>new bytes: root]
```

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Foothold | A low-privilege shell or a container process | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) |
| Run the exploit | A small program run from the shell | [T1059.004 Unix Shell](https://attack.mitre.org/techniques/T1059/004/) |
| Overwrite | Use the kernel bug to change a read-only file | [T1068 Exploitation for Privilege Escalation](https://attack.mitre.org/techniques/T1068/) |
| Become root (a) | Add a UID 0 line to the cached `/etc/passwd` | [T1136.001 Local Account](https://attack.mitre.org/techniques/T1136/001/) |
| Become root (b) | Patch a SUID-root program in memory, then run it | [T1548.001 Setuid and Setgid](https://attack.mitre.org/techniques/T1548/001/) |

T1068 is the standard mapping for a kernel privilege escalation; the other IDs are this
cookbook's mapping of the public techniques. No primary source names a threat actor.

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). In an assessment, Dirty Pipe is reported from
the kernel version and distro advisory; running it risks corrupting files on a live host.

- **Read the kernel version from the foothold** (`uname -r`) and compare it with the distro's
  advisory, not just upstream numbers: RHEL 8's 4.18 kernel was affected
  ([enumeration after a foothold](../../10-linux/enumeration-after-foothold.md)).
- **Count containers as local users.** On a shared container host, one tenant's process can reach
  the host kernel's bug ([container security](../../60-cloud-containers/docker-security.md)).
- **Prove in a lab.** If proof is needed, demonstrate on a snapshot VM with the same kernel, and
  report the fix and the reboot it needs ([reporting](../../30-red-team/reporting.md)).

## Use case: defender side
- **Signals:**
  - `splice()` calls by interactive users from programs that don't normally use it (auditd);
  - a new UID 0 account in `/etc/passwd`, or a change to it with no `passwd`, `useradd` or
    `usermod` process behind it;
  - a SUID binary whose hash no longer matches the package (`debsums -s`, `rpm -Va`): these read
    through the page cache, so they see the change;
  - an unprivileged process starting `su` or a SUID program right after a burst of `splice()`.
- **Ready-made content:** Elastic's auditd rules and write-up; Falco and Datadog workload rules;
  Red Hat's detection script for vulnerable kernels. SigmaHQ had no Dirty Pipe rule when this was
  written.
- **Mitigation:**
  - install a fixed kernel (5.16.11, 5.15.25, 5.10.102 or the distro build) and **reboot**; Red Hat
    offered no workaround for RHEL 8;
  - Android: patch level 2022-05-05 or later;
  - run untrusted containers in separate VMs, since they share the host kernel;
  - keep the number of local accounts and SUID programs small.
- **On Windows:** Windows itself isn't affected, but WSL 2 runs a Microsoft-built Linux kernel:
  check it with `uname -r` inside WSL and update it with `wsl --update`.

### Detection in practice
Add an auditd rule so that `splice()` calls by logged-in users are recorded:

```text
-a always,exit -F arch=b64 -S splice -F auid>=1000 -F auid!=unset -k dirtypipe
```

Some programs use `splice()` normally (`pv`, some copy tools and proxies), so baseline them first.
This Python script then checks exposure, outcome and behaviour together:

```python
"""Dirty Pipe (CVE-2022-0847) check: is the kernel in range, and are there signs of use?
usage: python3 dirtypipe_check.py [--release R] [--passwd FILE] [--audit FILE] [--allow EXE ...]"""
import argparse, platform, re, sys

ap = argparse.ArgumentParser()
ap.add_argument("--release", default=platform.release())       # e.g. 5.15.0-91-generic
ap.add_argument("--passwd", default="/etc/passwd")
ap.add_argument("--audit", default="/var/log/audit/audit.log")
ap.add_argument("--allow", nargs="*", default=[], help="programs that use splice() normally")
a = ap.parse_args()
out = []

# 1. Exposure: upstream fixes are 5.10.102, 5.15.25 and 5.16.11; the bug needs 5.8+
v = tuple(int(x) for x in re.match(r"(\d+)\.(\d+)(?:\.(\d+))?", a.release).groups(default="0"))
fixed = {(5, 10): (5, 10, 102), (5, 15): (5, 15, 25), (5, 16): (5, 16, 11)}
if (5, 8) <= v < (5, 16, 11) and v < fixed.get(v[:2], (9,)):
    out.append(f"EXPOSURE kernel {a.release} is in the affected range unless your distro backported "
               "the fix: check its CVE-2022-0847 advisory")

# 2. Outcome: a public technique adds a UID 0 account to /etc/passwd
for n, line in enumerate(open(a.passwd), 1):
    f = line.strip().split(":")
    if len(f) > 3 and f[2] == "0" and f[0] != "root":
        out.append(f"OUTCOME {a.passwd}:{n} extra UID 0 account '{f[0]}'")

# 3. Behaviour: splice() by a logged-in user from a program not on the allowlist
#    (needs: -a always,exit -F arch=b64 -S splice -F auid>=1000 -F auid!=unset -k dirtypipe)
seen = set()
try:
    for line in open(a.audit):
        if "type=SYSCALL" in line and re.search(r"syscall=(275|splice) ", line):
            auid = re.search(r" auid=(\d+)", line).group(1)
            exe = re.search(r' exe="([^"]+)"', line).group(1)
            if exe not in a.allow and (auid, exe) not in seen:
                seen.add((auid, exe))
                out.append(f"BEHAVIOUR splice() by auid={auid} exe={exe}")
except FileNotFoundError:
    out.append(f"INFO no audit log at {a.audit}: add the splice rule to see behaviour")

print("\n".join(out) or "no findings")
sys.exit(1 if any(not o.startswith("INFO") for o in out) else 0)
```

The kernel check only knows upstream numbers. Distro kernels backport fixes and features, so
`5.15.0-91-generic` (Ubuntu 22.04, never affected) is flagged and RHEL 8's `4.18.0` (affected) is
not. Use it for triage and the distro advisory for the verdict
([auditd](../../10-linux/logging-journald-auditd.md)).

## Lab it
No exploit and no vulnerable kernel: the inputs are synthetic.

1. **Save the script** above as `dirtypipe_check.py`.
2. **Write `passwd`** with four lines: `root`, `daemon`, a normal user `dev` (UID 1001) and an
   extra `r00t::0:0::/root:/bin/sh` line, the result the public technique aims for.
3. **Write `audit.log`** with three `type=SYSCALL` lines for `syscall=275` (`splice` on x86-64):
   one from `/usr/bin/pv` with `auid=1002`, and two from `/home/dev/.local/bin/pipe-test` with
   `auid=1001`.
4. **Run it twice:** first without `--allow`, to see what an unbaselined rule produces, then with
   the baseline:
   `python3 dirtypipe_check.py --release 5.16.10 --passwd passwd --audit audit.log --allow /usr/bin/pv`.
   Finally run `python3 dirtypipe_check.py` on your own machine and explain its kernel line.
5. **Expected output** of the baselined run (exit code 1):

    ```text
    EXPOSURE kernel 5.16.10 is in the affected range unless your distro backported the fix: check its CVE-2022-0847 advisory
    OUTCOME passwd:4 extra UID 0 account 'r00t'
    BEHAVIOUR splice() by auid=1001 exe=/home/dev/.local/bin/pipe-test
    ```

## Lessons
- Bugs in generic kernel code reach everything on that kernel: servers, containers and phones
  ([containers from the host's view](../../10-linux/containers-namespaces-cgroups.md)).
- A kernel fix isn't applied until the host reboots; track running kernels, not installed packages
  ([hardening with CIS and Lynis](../../10-linux/hardening-cis-lynis.md)).
- Check outcomes as well as attempts: a new UID 0 account or a changed SUID hash catches the
  result whatever the exploit ([Linux forensics & live response](../../10-linux/forensics-live-response.md)).
- Version numbers lie on distro kernels; trust the vendor advisory
  ([Linux privilege escalation](../../10-linux/privilege-escalation.md)).
- Odd bugs in production (corrupted logs here) can be security bugs; chase them
  ([how an OS works](../../00-foundations/how-an-os-works.md)).

## Sources
- [Max Kellermann: The Dirty Pipe Vulnerability](https://dirtypipe.cm4all.com/) (2022-03-07): discovery, root cause, timeline
- [NVD: CVE-2022-0847](https://nvd.nist.gov/vuln/detail/CVE-2022-0847): CVSS, CWE, affected ranges, KEV dates
- [Linux fix: lib/iov_iter: initialize "flags" in new pipe_buffer](https://github.com/torvalds/linux/commit/9d2231c5d74e13b2a0546fee6737ee4446017903) (2022-02-21)
- [Red Hat RHSB-2022-002](https://access.redhat.com/security/vulnerabilities/RHSB-2022-002): affected products, no workaround
- [Android Security Bulletin, May 2022](https://source.android.com/docs/security/bulletin/2022-05-01): A-220741611, limited targeted exploitation
