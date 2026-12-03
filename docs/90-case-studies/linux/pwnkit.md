# PwnKit: a 12-year-old pkexec bug gives any local user root (2022)

| | |
|---|---|
| **Date** | bug introduced 2009-05; reported to Red Hat 2021-11-18; coordinated disclosure 2022-01-25 17:00 UTC; NVD published 2022-01-28 |
| **CVE / CVSS** | CVE-2021-4034, CVSS 3.1 7.8 (NVD); CWE-787 out-of-bounds write (NVD also lists CWE-125) |
| **CISA KEV** | added 2022-06-27 (federal due date 2022-07-18) |
| **Affected** | polkit's `pkexec`, every version since 2009, installed SUID root by default on all major Linux distributions. Qualys confirmed it on Ubuntu, Debian, Fedora and CentOS. The polkit daemon doesn't need to be running |
| **Bug class** | memory corruption from an empty argument list (`argc == 0`), which lets an unsafe environment variable back into a SUID-root process |
| **Impact** | any unprivileged local user becomes root. It is local only, but it turns any foothold (a web shell, a low-privilege SSH login, a CI job) into full control |

## Timeline
- **2009-05**: `pkexec` is added to polkit, with the bug (Qualys).
- **2021-11-18**: Qualys reports it to Red Hat's security team; **2022-01-11**: shared with the
  distros mailing list.
- **2022-01-25**: coordinated disclosure at 17:00 UTC; the upstream fix lands at 17:21 UTC and
  Ubuntu publishes patched packages the same day (USN-5252-1).
- **2022-02-01**: a Linux kernel change that forces a non-empty argument list is written; it ships
  in kernel 5.18.
- **2022-06-27**: CISA adds CVE-2021-4034 to KEV, meaning it is being exploited.
- **2022-07-11**: polkit tags release 121, the first upstream release after the fix; distributions
  had already backported it into their 0.105 packages.

## How it works
`pkexec` runs a command as another user (usually root) once polkit approves. Because it is SUID
root, the dynamic loader removes dangerous environment variables before it starts, so a user
can't steer how it loads code.

1. **An empty argument list.** Every program expects `argv[0]` to hold its own name, so `argc` is
   at least 1. But the `execve` system call let a caller pass no arguments at all, and Linux
   allowed it until kernel 5.18.
2. **Reading past the end.** With `argc == 0`, pkexec still reads `argv[1]`. In memory, the
   environment array sits right after the argument array, so "argument 1" is really the first
   environment variable.
3. **Writing past the end.** pkexec turns that value into a full path and writes it back into
   `argv[1]`, which is the same memory as `envp[0]`. That overwrites an environment entry with a
   value the attacker chose, *after* the loader's cleaning step.
4. **Code loads as root.** The smuggled variable changes where the C library looks for
   character-set conversion modules. When pkexec prints an error, the library loads an
   attacker's module into the SUID-root process.

Qualys notes it can be exploited "without leaving any traces in the logs", so a clean log proves
nothing. The fix is one check: exit if `argc` is 0. OpenBSD was never affected because its kernel
already refused empty argument lists.

```mermaid
flowchart LR
  U[Local user] -->|execve with<br/>argc = 0| P[pkexec<br/>SUID root]
  P -->|reads argv 1 =<br/>envp 0| E[Writes over an<br/>environment entry]
  E -->|unsafe variable<br/>back in| C[C library loads a<br/>conversion module]
  C --> R[Code runs as root]
```

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Foothold | A low-privilege login or web shell on the host | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) |
| Run the exploit | A shell command starts the exploit binary | [T1059.004 Unix Shell](https://attack.mitre.org/techniques/T1059/004/) |
| Abuse SUID | `pkexec` runs as root whoever starts it | [T1548.001 Setuid and Setgid](https://attack.mitre.org/techniques/T1548/001/) |
| Corrupt memory | The `argc == 0` bug in pkexec | [T1068 Exploitation for Privilege Escalation](https://attack.mitre.org/techniques/T1068/) |
| Load code | The injected variable makes the C library load the attacker's module | [T1574 Hijack Execution Flow](https://attack.mitre.org/techniques/T1574/) |

Qualys publishes no ATT&CK IDs. T1548.001 is the tag on SigmaHQ's PwnKit rule, and T1068 and T1574
are on Elastic's; T1078 and T1059.004 are this cookbook's mapping.

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). In an assessment, PwnKit is a finding about
patching and SUID hygiene. You report it from version evidence; you don't need to run an exploit:

- **Check from the foothold.** List SUID binaries (`find / -perm -4000 -type f 2>/dev/null`) and
  the polkit package version, then compare with the distro advisory
  ([enumeration after a foothold](../../10-linux/enumeration-after-foothold.md)).
- **Show the chain, not the trick.** The impact is "web bug + unpatched pkexec = root"; write it
  up that way, with the fix ([reporting](../../30-red-team/reporting.md)).
- **Mind shared systems.** Running memory-corruption exploits on a shared production host can crash
  it; prove it in a lab copy if the client asks for proof.

## Use case: defender side
- **Signals:**
  - auth log lines from `pkexec` saying "The value for the SHELL variable was not found the
    /etc/shells file" or "The value for environment variable [...] contains suscipious content"
    (Qualys's spelling: match the typo);
  - a directory or file with `GCONV_PATH` in its name, or a `gconv-modules` file, in `/tmp`,
    `/dev/shm` or a home directory;
  - `pkexec` started with no arguments by a non-root user, or a root shell whose parent is `pkexec`.
- **Ready-made content:** SigmaHQ's "PwnKit Local Privilege Escalation" (auth logs); Elastic's
  "Potential Privilege Escalation via PKEXEC" (`GCONV_PATH` file paths); Splunk's "Linux pkexec
  Privilege Escalation".
- **Mitigation:**
  - update `policykit-1` / `polkit`: Ubuntu 20.04 0.105-26ubuntu1.2, 18.04 0.105-20ubuntu0.18.04.6;
    Debian bullseye 0.105-31+deb11u1, buster 0.105-25+deb10u1; RHEL via RHSA-2022:0267 (8) and
    RHSA-2022:0274 (7);
  - if you can't patch yet, remove the SUID bit: `chmod 0755 /usr/bin/pkexec` (Qualys); pkexec
    then stops elevating;
  - check the fix in the package changelog, because backports keep the old 0.105 number;
  - kernel 5.18 and later refuse empty argument lists, closing this whole class for other SUID
    programs too; still patch pkexec;
  - keep the SUID set small ([users, permissions and ACLs](../../10-linux/users-permissions-acls.md)).
- **On Windows:** not affected; WSL distributions are Linux and need the same package update.

### Detection in practice
This Python script checks exposure (is pkexec SUID root, and from which package) and looks for the
traces Qualys and Elastic describe. Run it as root so it can read the logs and home directories:

```python
"""Triage a Linux host for PwnKit (CVE-2021-4034): is it exposed, and are there traces?
usage: sudo python3 pwnkit_triage.py [--pkexec PATH] [--auth LOG ...] [--search DIR ...]"""
import argparse, glob, gzip, os, re, stat, subprocess, sys

ap = argparse.ArgumentParser()
ap.add_argument("--pkexec", default="/usr/bin/pkexec")
ap.add_argument("--auth", nargs="*", default=glob.glob("/var/log/auth.log*") + glob.glob("/var/log/secure*"))
ap.add_argument("--search", nargs="*", default=["/tmp", "/var/tmp", "/dev/shm", "/home"])
a = ap.parse_args()
out = []

def package_of(path):                         # dpkg on Debian/Ubuntu, rpm on RHEL/Fedora
    path = os.path.realpath(path)
    for cmd in (["dpkg", "-S", path], ["rpm", "-qf", path]):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True)
        except FileNotFoundError:
            continue
        if r.returncode == 0:
            return r.stdout.split(":")[0].strip()
    return "not from a package"

# 1. Exposure: the bug needs the SUID bit; the fix is in the package version
if os.path.exists(a.pkexec) and os.stat(a.pkexec).st_mode & stat.S_ISUID:
    out.append(f"EXPOSURE {a.pkexec} is SUID root (package: {package_of(a.pkexec)}); "
               "check the version against your distro's CVE-2021-4034 advisory")

# 2. Traces in auth logs (Qualys's strings, including their spelling)
pat = re.compile(r"pkexec.*(contains suscipious content|contains suspicious content|was not found the /etc/shells file)")
for log in a.auth:
    opener = gzip.open if log.endswith(".gz") else open
    with opener(log, "rt", errors="replace") as f:
        for n, line in enumerate(f, 1):
            if pat.search(line):
                out.append(f"TRACE {log}:{n} {line.strip()[:110]}")

# 3. Traces on disk: GCONV_PATH-named paths or gconv-modules files outside the system folders
for top in a.search:
    for d, dirs, files in os.walk(top):
        for name in dirs + files:
            if "GCONV_PATH" in name or name == "gconv-modules":
                out.append(f"TRACE file {os.path.join(d, name)}")

print("\n".join(out) or "no findings")
sys.exit(1 if out else 0)
```

A clean result doesn't prove the host was never attacked, since the exploit can leave no log line.
Add an auditd rule on `execve` of `/usr/bin/pkexec` and review hosts that were exposed
([auditd](../../10-linux/logging-journald-auditd.md)).

## Lab it
No exploit and no vulnerable host: you build a stand-in tree with the traces and check that the
script finds them. To study the real bug, Vulhub's `polkit/CVE-2021-4034` boots a vulnerable Ubuntu
20.04 in QEMU (2 GB RAM) on an isolated network.

1. **Save the script** above as `pwnkit_triage.py`.
2. **Build the stand-in tree:**
   `mkdir -p lab/tmp/.cache/x lab/home/dev && cd lab && touch pkexec && chmod 4755 pkexec`, then
   `mkdir 'tmp/.cache/x/GCONV_PATH=.' && touch tmp/.cache/x/gconv-modules` (empty files only).
3. **Write `auth.log`** with three lines: a normal `sshd` login, one `pkexec` line containing
   "The value for the SHELL variable was not found the /etc/shells file", and a normal `sudo` line.
4. **Run** `python3 ../pwnkit_triage.py --pkexec pkexec --auth auth.log --search tmp home`, then
   apply the fix (`chmod 0755 pkexec`), remove the traces, and re-run: it prints `no findings`.
5. **Expected output** of the first run (exit code 1):

    ```text
    EXPOSURE pkexec is SUID root (package: not from a package); check the version against your distro's CVE-2021-4034 advisory
    TRACE auth.log:2 Jan 20 09:15:31 web01 pkexec[2290]: dev: The value for the SHELL variable was not found the /etc/shells file [
    TRACE file tmp/.cache/x/GCONV_PATH=.
    TRACE file tmp/.cache/x/gconv-modules
    ```

## Lessons
- A local privilege escalation turns every foothold into root; patch SUID programs and kernels on
  exposed hosts first ([Linux privilege escalation](../../10-linux/privilege-escalation.md)).
- Every SUID binary is attack surface: remove the bit where nobody needs it
  ([users, permissions and ACLs](../../10-linux/users-permissions-acls.md)).
- An assumption the OS doesn't enforce (`argc >= 1`) is not a guarantee; the kernel now enforces it
  ([how an OS works](../../00-foundations/how-an-os-works.md)).
- "No log line" isn't "no attack": hunt on files and process trees too
  ([Linux forensics & live response](../../10-linux/forensics-live-response.md)).
- Backported fixes hide behind old version numbers; check changelogs or advisories, not just
  version strings ([hardening with CIS and Lynis](../../10-linux/hardening-cis-lynis.md)).

## Sources
- [Qualys: PwnKit advisory](https://www.qualys.com/2022/01/25/cve-2021-4034/pwnkit.txt) (2022-01-25): mechanism, timeline, log strings, workaround
- [NVD: CVE-2021-4034](https://nvd.nist.gov/vuln/detail/CVE-2021-4034): CVSS, CWE, KEV dates
- [polkit upstream fix](https://gitlab.freedesktop.org/polkit/polkit/-/commit/a2bf5c9c83b6ae46cbd5c779d3055bff81ded683) (2022-01-25)
- [Ubuntu USN-5252-1](https://ubuntu.com/security/notices/USN-5252-1) and [Debian security tracker](https://security-tracker.debian.org/tracker/CVE-2021-4034): fixed package versions
- [Red Hat RHSB-2022-001](https://access.redhat.com/security/vulnerabilities/RHSB-2022-001): affected products, errata
- [Vulhub: polkit/CVE-2021-4034](https://github.com/vulhub/vulhub/tree/master/polkit/CVE-2021-4034): lab environment
