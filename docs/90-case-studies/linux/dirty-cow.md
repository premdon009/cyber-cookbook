# Dirty COW (2016)

| | |
|---|---|
| **Date** | in the kernel since about 2.6.22 (2007); fixed upstream 18 October 2016; disclosed 19 October 2016 |
| **CVE / CVSS** | CVE-2016-5195 · CVSS 3.1 **7.0** (NVD); CVSS 2.0 7.2 |
| **CISA KEV** | yes, added 2022-03-03 |
| **Affected** | Linux kernels 2.6.22 up to the fixed stable releases (4.8.3, 4.7.9, 4.4.26, 3.18.44 and others), so almost every Linux server, desktop and Android phone of the time |
| **Bug class** | race condition (CWE-362) in the kernel's copy-on-write handling |
| **Impact** | any local user, or any code running as a web or app user, could write to files it could only read, including setuid-root programs and `/etc/passwd`, and so become root |

## Timeline
- **2005**: Linus Torvalds fixes a race in `get_user_pages()`. The fix is later undone because it
  broke s390 machines, and the race is left in place as "theoretical".
- **2007**: kernel 2.6.22 is released. NVD and the Dirty COW team date the exploitable bug from here.
- **2016-10 (early)**: Phil Oester finds an exploit for the race being used in the wild, in an HTTP
  packet capture from a server he looked after, and reports it.
- **2016-10-13**: Torvalds writes the fix, commit `19be0eaffa3a` ("mm: remove gup_flags
  FOLL_WRITE games from __get_user_pages()"). It is merged on **10-18**.
- **2016-10-19**: public disclosure. Distributions ship fixed kernels the same week; for example,
  Ubuntu 16.04 is fixed in `4.4.0-45.66`.
- **2016-11 to 12**: Android's November and December 2016 bulletins fix it for phones. Many
  devices that no longer got updates stayed exposed.
- **2022-03-03**: CISA adds CVE-2016-5195 to KEV.

## How it works
**Copy-on-write (COW)** lets processes share memory until one of them writes. When a program maps
a file *privately*, it can read the file's pages straight from the page cache. If it writes, the
kernel first makes a private copy of that page, and the write goes to the copy, never to the file.
That's how a normal user can map `/usr/bin/passwd` and change their copy without changing the
real program.

The bug was a race inside the kernel code that handles writes into another process's memory,
for example through `/proc/self/mem` or `ptrace`. Simplified:

1. The kernel sees a write to a read-only private mapping, makes the COW copy, and then retries
   the page lookup as a *read*, to avoid looping.
2. At that exact moment, another thread calls `madvise(MADV_DONTNEED)`, which throws the private
   copy away.
3. The retried lookup finds no copy, takes the *original* page-cache page of the file, and the
   write lands there.

The attacker runs both sides in a loop until the timing works, which on a multi-core machine
takes seconds. The write goes to the file's page in the page cache, so every process that reads
the file sees the change. The fix adds a flag that says "the copy was already made" and checks the
page's dirty bit, instead of using the read retry.

Why defenders missed it:

- **No write system call touches the file.** The attacker opens the target read-only. File
  watches that trigger on writes (auditd `-p w`, many FIM tools) see nothing at the time.
- **Common targets:** overwrite a setuid-root binary with code that starts a root shell, or
  change `/etc/passwd` to add a UID-0 user.

```mermaid
sequenceDiagram
  participant T1 as Thread A (write via /proc/self/mem)
  participant K as Kernel (get_user_pages)
  participant T2 as Thread B (madvise loop)
  participant PC as Page cache of read-only file
  T1->>K: write to private read-only mapping
  K->>K: make COW copy, drop FOLL_WRITE, retry as read
  T2->>K: madvise(MADV_DONTNEED) discards the copy
  K->>PC: retry finds no copy and returns the original page
  T1->>PC: write lands in the real file's page
  Note over PC: every reader now sees the change
```

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Foothold (in the wild) | The exploit Phil Oester captured arrived over HTTP on a web server, so the attacker already ran code there as a web user | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |
| Privilege escalation | Win the COW race to write to a read-only file | [T1068 Exploitation for Privilege Escalation](https://attack.mitre.org/techniques/T1068/) |
| Tamper with a setuid binary | Overwrite a setuid-root program and run it | [T1554 Compromise Host Software Binary](https://attack.mitre.org/techniques/T1554/), [T1548.001 Setuid and Setgid](https://attack.mitre.org/techniques/T1548/001/) |
| Persistence (variant) | Add a UID-0 user to `/etc/passwd` | [T1136.001 Local Account](https://attack.mitre.org/techniques/T1136/001/) |
| Container escape (research) | A later proof of concept ("dirtycow-vdso", 2016) patched the shared vDSO page through `ptrace` instead of a file, which also escaped containers | [T1611 Escape to Host](https://attack.mitre.org/techniques/T1611/) |

## Use case: attacker side
Test only machines you own or are authorised to test; see [ethics & legal](../../ethics-and-legal.md).
In a pentest, an old unpatched kernel is a finding in itself; you don't have to run a kernel
exploit to report it. Points that carry over:

- **Kernel exploits can crash the host.** Public Dirty COW exploits that overwrite files can
  leave a broken binary or freeze the machine. Clients should approve kernel exploits
  explicitly, and most engagements leave them out.
- **Enumerate, don't detonate.** Use `uname -r`, the distribution's package version and a tool
  such as linux-exploit-suggester to show exposure
  ([enumeration after a foothold](../../10-linux/enumeration-after-foothold.md)).
- **Web user to root.** A web shell plus an unpatched kernel is still a common real-world path,
  which is why kernel patch levels on internet-facing servers matter.

## Use case: defender side
- **Signals:**
  - a web or app account suddenly running a root shell;
  - a new UID-0 entry in `/etc/passwd`;
  - a setuid binary whose checksum no longer matches its package;
  - a process hammering `madvise` and `/proc/self/mem` from two threads (only visible with
    eBPF-level tracing);
  - kernel oopses or lock-ups during exploitation.
- **Mitigation:**
  - Patch the kernel and reboot, or live-patch where your distribution supports it.
  - Red Hat's interim mitigation was a SystemTap script that blocked the vulnerable path.
  - Long term: reduce who can run code locally. Web apps run as unprivileged users, with
    `noexec` on writable directories and egress filtering, so an attacker can't fetch tools.
- **On Windows:** the bug is Linux-only. Windows hosts aren't affected, but WSL 2 runs a real Linux
  kernel that Windows Update keeps patched; check it with `wsl --version`. Android devices in
  your fleet need the November 2016 patch level or later. Check it in the MDM (mobile device
  management) console.

### Detection in practice
The attack bypasses write syscalls, so look for what it leaves behind. This script lists extra
UID-0 accounts, and setuid-root programs that no longer match their package (dpkg or rpm):

```bash
#!/bin/bash
# lpe_outcomes.sh - look for what a kernel privilege escalation like Dirty COW leaves behind:
# extra UID-0 accounts, and setuid-root programs that no longer match their package.
# Run as root. No output after the headers means nothing was found.
echo "== kernel: $(uname -r)  (compare with your distro's advisory for the CVE)"
echo "== UID 0 accounts other than root"
awk -F: '$3 == 0 && $1 != "root" { print "  " $1 " (shell " $7 ")" }' /etc/passwd
echo "== setuid-root files that differ from their package"
find / -xdev -type f -user root -perm -4000 2>/dev/null | while read -r f; do
  if command -v dpkg >/dev/null; then
    pkg=$(dpkg -S "$f" 2>/dev/null | head -1 | cut -d: -f1)
    if [ -z "$pkg" ]; then echo "  $f  (not owned by any package)"; continue; fi
    dpkg --verify "$pkg" 2>/dev/null | awk -v f="$f" '$NF == f && $1 ~ /5/ { print "  " f "  (checksum changed)" }'
  elif command -v rpm >/dev/null; then
    rpm -qf "$f" >/dev/null 2>&1 || { echo "  $f  (not owned by any package)"; continue; }
    rpm -Vf "$f" 2>/dev/null | awk -v f="$f" '$NF == f && $1 ~ /5/ { print "  " f "  (checksum changed)" }'
  fi
done
```

Run it from cron or your EDR's scheduled queries, and alert on any line under the two lists.
A Wazuh or AIDE baseline of setuid files catches the same change on its next scan.

## Lab it
You rebuild the exposure check and the *outcomes* of the attack; you don't run the exploit.
Use an isolated VM in the [home lab](../../lab/index.md) with a snapshot.

1. **Build an old target.** Install Ubuntu 16.04.1 server from `old-releases.ubuntu.com` on a VM
   with no internet access, and don't update it. Take a snapshot.
2. **Check exposure.** `uname -r` shows a `4.4.0` kernel older than `4.4.0-45.66`, the fixed
   version on Ubuntu's CVE-2016-5195 page. Run `sudo ./lpe_outcomes.sh` to record a clean baseline.
3. **Simulate the outcomes as root**, the way an attacker's changes would look:
   `useradd -o -u 0 -M -s /bin/bash labroot` (a second UID-0 account), and
   `cp /usr/bin/chfn /root/chfn.bak && echo '#lab' >> /usr/bin/chfn` (changes a setuid binary's
   checksum).
4. **Detect.** Run `sudo ./lpe_outcomes.sh` again. Compare with the baseline, and check that an
   auditd watch (`-w /usr/bin/chfn -p wa`) *did* log your `echo >>`, a normal write, which the real
   exploit wouldn't have triggered ([Linux logging](../../10-linux/logging-journald-auditd.md)).
5. **Clean up:** revert to the snapshot, or remove the account with `userdel labroot` and restore
   `chfn` from the backup.
6. **Expected output** (illustrative):

    ```text
    == kernel: 4.4.0-31-generic  (compare with your distro's advisory for the CVE)
    == UID 0 accounts other than root
      labroot (shell /bin/bash)
    == setuid-root files that differ from their package
      /usr/bin/chfn  (checksum changed)
    ```

## Lessons
- A local privilege escalation turns every web-app bug into a root compromise. Patch kernels
  on internet-facing servers first ([Linux privilege escalation](../../10-linux/privilege-escalation.md)).
- Races are hard to find and easy to dismiss as "theoretical"; this one waited 11 years
  ([how an OS works](../../00-foundations/how-an-os-works.md)).
- Watch outcomes, not only actions: package verification and UID-0 checks catch the result
  whatever the exploit ([Linux forensics & live response](../../10-linux/forensics-live-response.md)).
- Containers share the host kernel, so a kernel bug can cross the boundary
  ([containers from the host's view](../../10-linux/containers-namespaces-cgroups.md)).
- Devices that no longer get updates (phones, appliances) carry kernel bugs for years; keep them
  off sensitive networks ([Android app security](../../70-specialties/android-app-security.md)).

## Sources
- [Kernel fix: commit 19be0eaffa3a](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=19be0eaffa3ac7d8eb6784ad9bdbc7d67ed8e619) (Linus Torvalds, 13 October 2016): the 2005 history and the fix
- [Red Hat: Kernel Local Privilege Escalation "Dirty COW"](https://access.redhat.com/security/vulnerabilities/2706661): the disclosure date, in-the-wild use and the `madvise` race
- [Dirty COW FAQ](https://dirtycow.ninja/) and [vulnerability details](https://github.com/dirtycow/dirtycow.github.io/wiki/VulnerabilityDetails): Phil Oester's in-the-wild find, the 2.6.22 origin and the call trace
- [NVD: CVE-2016-5195](https://nvd.nist.gov/vuln/detail/CVE-2016-5195): affected version ranges; [Ubuntu: CVE-2016-5195](https://ubuntu.com/security/CVE-2016-5195): fixed package versions
- [Android Security Bulletin, November 2016](https://source.android.com/docs/security/bulletin/2016-11-01): the 2016-11-06 patch level for Dirty COW
- [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- The vDSO container-escape variant is described in the `dirtycow-vdso` proof of concept's README (scumjr, 2016); it's not linked here because the repository is working exploit code
