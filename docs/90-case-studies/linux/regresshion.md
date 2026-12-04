# regreSSHion: an old OpenSSH bug comes back (2024)

| | |
|---|---|
| **Date** | reintroduced in OpenSSH 8.5p1 (October 2020); disclosed and fixed in 9.8p1 on 2024-07-01 |
| **CVE / CVSS** | CVE-2024-6387 · CVSS 3.1 **8.1** (NVD and Red Hat; high attack complexity) |
| **CISA KEV** | no (not in the KEV catalog as of 2026-12-03) |
| **Affected** | portable OpenSSH sshd 8.5p1 to 9.7p1 on glibc Linux, plus versions before 4.4p1 that lack the 2006 fix. 4.4p1 to 8.4p1 are not affected; OpenBSD is not affected |
| **Bug class** | race condition (CWE-362): a signal handler calls functions that aren't safe to call from one |
| **Impact** | unauthenticated remote code execution as root. Qualys showed it on 32-bit Linux with ASLR after about 6 to 8 hours of attempts; 64-bit was thought possible but not shown |

## Timeline
- **2006**: CVE-2006-5051. Mark Dowd finds a signal-handler race in sshd; OpenSSH 4.4p1 fixes it by
  not calling unsafe logging code from the handler.
- **2020-10**: OpenSSH 8.5p1 rewrites its logging. The change drops the guard from `sigdie()`, and
  the 2006 bug is back. Hence the name: a regression in sshd.
- **2024-05-19**: the Qualys Threat Research Unit reports it to the OpenSSH developers.
- **2024-06-06**: the upstream fix is committed. Linux distributions are told on 2024-06-20.
- **2024-07-01**: OpenSSH 9.8p1 ships; Qualys publishes its advisory. Debian (DSA-5724-1), Ubuntu
  (USN-6859-1) and Red Hat (RHSA-2024:4312 for RHEL 9; RHEL 6 to 8 predate the bug) ship
  backported fixes that week. Qualys counts more than 14 million
  potentially vulnerable sshd banners on the internet.
- **2024-07**: public proof-of-concept code appears. None is confirmed to work reliably, and no
  vendor or government report confirms exploitation in the wild, then or since.
- **2024-07-08**: Solar Designer discloses CVE-2024-6409 (CVSS 7.0, Red Hat), a similar race in the
  privilege-separation child, found while reviewing this fix. It only affects 8.7p1 and 8.8p1 builds
  carrying a Red Hat patch (RHEL 9 and Fedora); upstream OpenSSH isn't affected.

## How it works
This is a lab-scoped explanation of the mechanism, not exploit steps.

1. **The grace timer.** sshd gives each unauthenticated connection `LoginGraceTime` seconds (120 by
   default) to log in. When it expires, `SIGALRM` fires and `grace_alarm_handler()` logs
   "Timeout before authentication" and exits.
2. **An unsafe call inside the handler.** Since 8.5p1, that logging goes through `syslog()`, which
   on glibc can call `malloc()` and `free()`. Those are not async-signal-safe: if the signal lands
   while the main code is itself in the middle of a heap operation, the handler re-enters the
   allocator with its bookkeeping half-updated, and the heap is corrupted.
3. **Hitting the window.** The attacker shapes the heap with pre-auth traffic, then tries to make
   the timer fire at exactly the wrong moment. The window is tiny, so each attempt usually fails,
   and the attempts have to be repeated.
4. **Retrying is cheap.** Each connection is handled by a forked child. A failed attempt kills only
   that child, and the next one starts with the same memory layout. Qualys needed about 10,000
   attempts against 32-bit Debian 12: 3 to 4 hours to win the race and 6 to 8 hours on average to a
   root shell, with sshd accepting 100 connections per 120-second grace period.
5. **Root, because of where it runs.** The code runs in sshd's privileged pre-auth process, before
   any sandboxing, so a win is code execution as root with no login.
6. **Why OpenBSD is safe.** Its handler uses `syslog_r()`, a signal-safe variant OpenBSD added in
   2001.

```mermaid
flowchart LR
  A[Attacker opens<br/>pre-auth connections] --> B[Shapes the heap,<br/>never logs in]
  B --> C[LoginGraceTime expires:<br/>SIGALRM]
  C --> D[Handler calls syslog,<br/>malloc re-entered]
  D -->|usually| E[Child dies;<br/>retry]
  E --> A
  D -->|rarely| F[Heap corrupted:<br/>root code execution]
```

The fix in 9.8p1 takes the unsafe calls out of the handler. 9.8p1 also adds `PerSourcePenalties`,
on by default, which blocks a source address for a while after it fails to authenticate or hits the
grace timeout. That makes this kind of brute-force race much slower.

## Attack chain
| Step | What an attacker would do | ATT&CK |
|---|---|---|
| Recon | Scan for sshd banners in the vulnerable range | [T1595.002 Vulnerability Scanning](https://attack.mitre.org/techniques/T1595/002/) |
| Exploit | Race the grace-timer signal over hours of connections | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |
| Persistence | Add an SSH key for root (Qualys lists backdoors as the likely next step) | [T1098.004 SSH Authorized Keys](https://attack.mitre.org/techniques/T1098/004/) |
| Defence impairment | Turn off the firewall, IDS or logging (also in Qualys' list) | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) (formerly T1562.001) |

No confirmed in-the-wild exploitation is described in the sources above, so the last two rows are
the follow-on steps Qualys warned about, not observed behaviour.

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). There's nothing to gain by running a public PoC on
a client: the race takes hours, it's noisy, public code is unvetted, and on 64-bit systems it isn't
known to work. The useful work is exposure assessment.

- **Inventory sshd versions** in scope from banners ([scanning](../../30-red-team/scanning-enumeration.md)),
  but report a banner as "potentially vulnerable": distributions backport the fix without changing
  the upstream number.
- **Confirm on the host** with the package version against the distribution's advisory, and check
  that sshd was restarted after the upgrade.
- **Report exposure, not just the version.** Is sshd open to the internet, or only from a bastion or
  VPN? Is `LoginGraceTime` 0 (safe from this bug, open to a denial of service)?
- The mechanics are worth studying on their own: signal safety and heap state are the same ideas as
  in [heap exploitation](../../70-specialties/heap-exploitation.md).

## Use case: defender side
- **Signals:**
  - many "Timeout before authentication" lines from one source, hour after hour;
  - "beginning MaxStartups throttling" and "drop connection ... past MaxStartups": pre-auth slots are
    full;
  - on 9.8p1 and later, "drop connection ... penalty:" lines from `PerSourcePenalties`;
  - sshd children crashing (segfaults in the kernel log or `coredumpctl`);
  - at the network level, thousands of TCP/22 sessions that never authenticate.
- **Mitigation:**
  - patch to 9.8p1 or the distribution's backport, then **restart sshd**: a new package with the old
    daemon still running stays vulnerable;
  - if you can't patch yet, set `LoginGraceTime 0`. It removes the vulnerable timer, but idle
    connections then never expire and can fill `MaxStartups`, so pair it with firewall rate limits;
  - don't expose sshd to the internet; use a VPN, bastion or source allow-list
    ([SSH hardening](../../10-linux/ssh-hardening.md), [firewalling](../../10-linux/firewalling-nftables-ufw.md));
  - retire end-of-life OpenSSH (before 4.4p1 is vulnerable too).
- **On Windows:** Microsoft's Win32-OpenSSH isn't affected, according to Qualys; check its version
  the same way you would any other sshd.

### Detection in practice
The race needs thousands of connections that sit in pre-auth until the grace timer fires, so the
logs show many "Timeout before authentication" lines from one source. Normal clients log in or fail
to; they rarely just time out. This script counts them per source per hour and works on the log
format from before and after the fix:

```python
"""sshd_grace_hunt.py - look for the regreSSHion (CVE-2024-6387) pattern in sshd logs: one source
holding pre-auth connections open until LoginGraceTime runs out, over and over, for hours.
Normal clients log in or fail; they rarely just time out. Works on auth.log/secure or `journalctl -u ssh` text.
Usage: python3 sshd_grace_hunt.py [--per-hour 60] /var/log/auth.log*"""
import argparse, gzip, re
from collections import Counter, defaultdict

# <=9.7p1: "...for 203.0.113.9 port 51234"; 9.8p1+: "...for connection from 203.0.113.9 to 192.0.2.10, pid = 1234"
# (9.8p1 alone prints the two addresses the other way round; 9.9p1 fixed the order)
TIMEOUT = re.compile(r"Timeout before authentication for (?:connection from )?\[?([0-9a-fA-F.:]+?)\]?(?: port \d+|,| to )")
DROPPED = re.compile(r"drop connection #\d+ from \[([0-9a-fA-F.:]+)\]:\d+ on \[[^\]]+\]:\d+ (.+)")
THROTTLE = "beginning MaxStartups throttling"
HOUR = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d|\w{3} [ \d]\d \d\d)")  # ISO (journalctl -o short-iso, rsyslog) or classic syslog

ap = argparse.ArgumentParser()
ap.add_argument("--per-hour", type=int, default=60, help="timeouts from one source in one hour to flag (default 60)")
ap.add_argument("logs", nargs="+")
a = ap.parse_args()

timeouts = defaultdict(Counter)       # source ip -> hour -> count
drops, throttled = Counter(), []
for path in a.logs:
    with (gzip.open if path.endswith(".gz") else open)(path, "rt", errors="replace") as f:
        for line in f:
            hour = (HOUR.match(line) or [None, "?"])[1]
            if m := TIMEOUT.search(line):
                timeouts[m[1]][hour] += 1
            elif m := DROPPED.search(line):
                drops[m[1]] += 1
            elif THROTTLE in line:
                throttled.append(hour)

flagged = 0
for ip, hours in sorted(timeouts.items(), key=lambda kv: -sum(kv[1].values())):
    hot = {h: n for h, n in hours.items() if n >= a.per_hour}
    if hot:
        flagged += 1
        print(f"FLAG {ip:<16} timeouts={sum(hours.values()):<5} hot_hours={len(hot)} "
              f"peak={max(hot.values())}/h first_hot={min(hot)}  dropped={drops[ip]}")
for ip, n in drops.most_common(5):
    if ip not in timeouts:
        print(f"NOTE {ip:<16} dropped={n} (MaxStartups or penalty) but no grace timeouts")
if throttled:
    print(f"NOTE MaxStartups throttling began {len(throttled)} time(s), first {throttled[0]}")
raise SystemExit(1 if flagged else 0)
```

Then check each host: the package version against the advisory, whether the running daemon is the
patched one, and what the stop-gap settings are:

```bash
#!/usr/bin/env bash
# regresshion_check.sh - read-only: is this host's sshd exposed to CVE-2024-6387, is the fix running,
# and is the stop-gap in place? Upstream 8.5p1-9.7p1 is vulnerable; 9.8p1 fixed it. Distros backport the
# fix without changing the upstream number, so the package version is what counts, not the banner.
set -u
SSHD=${SSHD:-/usr/sbin/sshd}
# shellcheck source=/dev/null
. "${OS_RELEASE:-/etc/os-release}"
# Fixed openssh-server packages from the Debian and Ubuntu advisories (DSA-5724-1, USN-6859-1).
# Add your own distro from its advisory. Older releases such as bullseye (8.4p1) predate the bug.
declare -A FIXED=([bookworm]=1:9.2p1-2+deb12u3 [jammy]=1:8.9p1-3ubuntu0.10 [noble]=1:9.6p1-3ubuntu13.3)

up=$("$SSHD" -V 2>&1 | grep -o 'OpenSSH_[0-9.]*p[0-9]*' | head -1)   # old sshd: -V is unknown but usage still prints it
pkg=$(dpkg-query -W -f='${Version}' openssh-server 2>/dev/null || rpm -q --qf '%{VERSION}-%{RELEASE}' openssh-server 2>/dev/null)
echo "upstream=${up:-unknown} package=${pkg:-none} distro=${ID:-?}/${VERSION_CODENAME:-?}"

v=${up#OpenSSH_}; maj=${v%%.*}; min=${v#*.}; min=${min%%p*}
if [ -z "$up" ]; then echo "UNKNOWN  could not read the sshd version"
elif [ "$maj" -lt 4 ] || { [ "$maj" -eq 4 ] && [ "$min" -lt 4 ]; }; then echo "VULNERABLE  pre-4.4p1 (the 2006 bug) unless the vendor patched it"
elif [ "$maj" -ge 10 ] || { [ "$maj" -eq 9 ] && [ "$min" -ge 8 ]; } || [ "$maj" -lt 8 ] || { [ "$maj" -eq 8 ] && [ "$min" -lt 5 ]; }; then
  echo "OK  upstream version is outside 8.5p1-9.7p1"
elif fix=${FIXED[${VERSION_CODENAME:-none}]:-}; [ -n "$fix" ] && [ -n "$pkg" ]; then
  if dpkg --compare-versions "$pkg" ge "$fix"; then echo "OK  package $pkg has the backported fix (>= $fix)"
  else echo "VULNERABLE  package $pkg is older than the fixed $fix"; fi
else echo "CHECK  upstream $up is in the vulnerable range; compare ${pkg:-the package version} with your distro's advisory"; fi

# An upgrade only helps once the listener restarts: a running sshd whose binary was replaced shows "(deleted)"
for pid in $(pgrep -x sshd); do
  exe=$(readlink "/proc/$pid/exe")
  case $exe in *"(deleted)") echo "RESTART  sshd pid $pid still runs the old, replaced binary: $exe";; esac
done

# Stop-gap if you can't patch yet: LoginGraceTime 0 removes the vulnerable timer, but lets idle clients
# fill MaxStartups (a denial of service), so pair it with firewall limits on port 22
"$SSHD" -T 2>/dev/null | grep -Ei '^(logingracetime|maxstartups|persourcemaxstartups|persourcepenalties) ' | sed 's/^/config  /'
```

## Lab it
No exploit is needed, or offered. The lab shows what defenders see and whether the fix is running.

1. **Build a VM.** Use a Debian 12 or Ubuntu 22.04 VM from an image older than July 2024, without
   updates, on a host-only network. Run `regresshion_check.sh`: it should say VULNERABLE.
2. **Make the log line.** Set `LoginGraceTime 20` in `/etc/ssh/sshd_config` for the lab, restart sshd,
   and from another VM open a few idle connections: `for i in 1 2 3; do sleep 60 | nc <vm> 22 & done`.
   Read the "Timeout before authentication" lines with `journalctl -u ssh`.
3. **Run the hunt.** Repeat step 2 in a loop for ten minutes, then run
   `journalctl -u ssh -o short-iso > j.txt; python3 sshd_grace_hunt.py --per-hour 20 j.txt`.
4. **See the stop-gap's cost.** Set `LoginGraceTime 0`, restart, and open 15 idle connections. A real
   login now waits or fails, and the log shows MaxStartups throttling.
5. **Patch and prove it.** Put `LoginGraceTime` back, run `apt upgrade openssh-server`, and run the check
   before and after `systemctl restart ssh`. Then run it on a fully updated image.
6. **Expected output** (illustrative):

    ```text
    FLAG 203.0.113.9      timeouts=900   hot_hours=3 peak=300/h first_hot=Jul  2 01  dropped=40
    NOTE MaxStartups throttling began 1 time(s), first Jul  2 01
    upstream=OpenSSH_8.9p1 package=1:8.9p1-3ubuntu0.6 distro=ubuntu/jammy
    VULNERABLE  package 1:8.9p1-3ubuntu0.6 is older than the fixed 1:8.9p1-3ubuntu0.10
    RESTART  sshd pid 812 still runs the old, replaced binary: /usr/sbin/sshd (deleted)
    config  logingracetime 120
    config  maxstartups 10:30:100
    ```

## Lessons
- Fixed bugs come back when code is refactored; a regression test for the 2006 bug would have caught
  this ([hardening](../../10-linux/hardening-cis-lynis.md)).
- The version banner isn't the patch level; check package versions and whether the service was
  restarted ([enumeration after a foothold](../../10-linux/enumeration-after-foothold.md)).
- A stop-gap can trade one risk for another: `LoginGraceTime 0` closes the bug and opens a denial
  of service ([SSH hardening](../../10-linux/ssh-hardening.md)).
- Exploits that need hours of retries are loud; volume of pre-auth timeouts is a cheap signal
  ([logging](../../10-linux/logging-journald-auditd.md)).
- Compare [Heartbleed](heartbleed.md), another bug in core internet plumbing found by reading code,
  and [XZ Utils](../supply-chain/xz-utils.md), the 2024 backdoor that also targeted sshd.

## Sources
- [Qualys advisory: regreSSHion (text)](https://www.qualys.com/2024/07/01/cve-2024-6387/regresshion.txt) (2024-07-01): root cause, affected versions, timings, timeline
- [Qualys blog: regreSSHion](https://blog.qualys.com/vulnerabilities-threat-research/2024/07/01/regresshion-remote-unauthenticated-code-execution-vulnerability-in-openssh-server) (2024-07-01): exposure counts, `LoginGraceTime 0` and its denial of service
- [OpenSSH 9.8 release notes](https://www.openssh.org/txt/release-9.8) (2024-07-01): affected range, PerSourcePenalties
- [NVD: CVE-2024-6387](https://nvd.nist.gov/vuln/detail/CVE-2024-6387): CVSS, CWE, vendor references
- [Debian security tracker](https://security-tracker.debian.org/tracker/CVE-2024-6387) and [Ubuntu CVE page](https://ubuntu.com/security/CVE-2024-6387): fixed package versions
- [Red Hat: CVE-2024-6409](https://access.redhat.com/security/cve/cve-2024-6409): the related Red Hat-only race, affected builds, score
- [OpenSSH source, `sshd.c` at V_9_7_P1](https://github.com/openssh/openssh-portable/blob/V_9_7_P1/sshd.c): the handler and its log line
