# Hardening with CIS benchmarks & Lynis

**Level:** L2 · **Platforms:** Linux (Windows baselines noted) · **ATT&CK:** mitigates many; see Red view ([T1068](https://attack.mitre.org/techniques/T1068/), [T1082](https://attack.mitre.org/techniques/T1082/)) · **Lab:** Lynis on the home-lab Linux VM

## What & why
Every earlier Linux note ends with a list of hardening settings. **Benchmarks** collect hundreds
of them into a checklist that someone has already argued over. The **CIS Benchmarks** are the best
known; the PDFs are free to download after registration, one per distro. **Lynis** (open source)
and **OpenSCAP** (open source, with the SCAP Security Guide content) *scan* a host against those
ideas and tell you what's missing. Hardening doesn't stop a determined attacker on its own, but it
removes the cheap wins (old kernels, loose permissions, exposed services, no logging) that most
real intrusions use. It also gives you a measurable baseline, and drift from that baseline is a
detection signal. This is L2: you need the L1 notes to understand *why* each check exists.

## How it works

```mermaid
flowchart LR
  A[Pick a benchmark + profile<br/>e.g. CIS Ubuntu, Level 1 Server] --> B[Scan: Lynis / OpenSCAP]
  B --> C[Triage findings:<br/>fix, accept risk, or N/A]
  C --> D[Apply fixes as code<br/>Ansible / config repo]
  D --> E[Re-scan → baseline score]
  E --> F[Monitor drift<br/>scheduled scans, FIM, SIEM]
  F --> B
```

**CIS Benchmark structure.** Each benchmark has two **profiles**: *Level 1* (sensible defaults that
rarely break things) and *Level 2* (defence in depth for sensitive hosts, which can break
software). Each recommendation is marked *Automated* (a scanner can check it) or *Manual*, and
comes with a rationale, an audit command and a remediation command. Section numbering changes
between versions, but the content is broadly:

| Area | Examples |
|---|---|
| Initial setup | separate `/tmp` with `nodev,nosuid,noexec`, disable unused filesystems (`cramfs`, `usb-storage` on servers), bootloader password, AppArmor/SELinux enforcing, updates configured |
| Services | remove or disable what you don't use: `avahi`, `cups`, NFS, `rpcbind`, X11 on servers; time sync configured |
| Network | `sysctl` settings: no IP forwarding unless needed, reject ICMP redirects, `rp_filter`, SYN cookies; host firewall default-deny |
| Access & authentication | SSH hardening, `sudo` logging, PAM password quality and lockout, account expiry, `su` restricted to a group |
| Logging & auditing | auditd installed with rules for identity, sudoers, logins, modules; rsyslog/journald forwarding |
| System maintenance | permissions on `/etc/passwd`, `/etc/shadow`, `/etc/ssh/*`; no world-writable files; no unowned files; no duplicate UIDs or UID 0 accounts |

**Lynis** runs locally, as root for full coverage, and needs no agent. It runs hundreds of tests
grouped by category, each with an ID (for example `SSH-7408` checks SSH hardening options), and
prints **warnings** (fix now), **suggestions** (consider), and a **hardening index** (0–100). The
details go to `/var/log/lynis.log`, and machine-readable results go to `/var/log/lynis-report.dat`.

**OpenSCAP** (`oscap`) evaluates XCCDF/OVAL content from the **SCAP Security Guide**, which ships
profiles such as CIS, DISA STIG and PCI-DSS for RHEL, Ubuntu and others. It's stricter and more
automatable than Lynis, and it can generate remediation scripts.

## Linux / Windows

=== "Linux"

    ```bash
    # Lynis: distro package, or the latest from git (no install needed)
    sudo apt install lynis            # or: git clone https://github.com/CISOfy/lynis && cd lynis
    sudo lynis audit system           # full local audit
    sudo lynis show details SSH-7408  # explain one test
    sudo grep -E '^(warning|suggestion)' /var/log/lynis-report.dat | cut -d'|' -f1-3
    sudo grep hardening_index /var/log/lynis-report.dat

    # OpenSCAP (RHEL/Fedora: openscap-scanner + scap-security-guide)
    oscap info /usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml          # list profiles
    sudo oscap xccdf eval --profile xccdf_org.ssgproject.content_profile_cis_server_l1 \
         --report /tmp/cis-report.html /usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml

    # Spot-checks you'll see in every benchmark
    findmnt -no OPTIONS /tmp                       # nodev,nosuid,noexec?
    sysctl net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects kernel.randomize_va_space
    systemctl list-unit-files --state=enabled      # anything you don't need?
    sudo find / -xdev \( -nouser -o -nogroup \) 2>/dev/null   # unowned files
    aa-status 2>/dev/null || getenforce            # AppArmor / SELinux mode
    apt list --upgradable 2>/dev/null | head       # or: dnf check-update
    ```

    A hardening `sysctl` drop-in, `/etc/sysctl.d/60-hardening.conf` (apply with `sudo sysctl --system`):

    ```ini
    kernel.kptr_restrict = 2
    kernel.dmesg_restrict = 1
    kernel.yama.ptrace_scope = 1
    kernel.unprivileged_bpf_disabled = 1
    fs.protected_symlinks = 1
    fs.protected_hardlinks = 1
    fs.suid_dumpable = 0
    net.ipv4.conf.all.accept_redirects = 0
    net.ipv4.conf.all.send_redirects = 0
    net.ipv4.conf.all.rp_filter = 1
    net.ipv4.tcp_syncookies = 1
    net.ipv4.ip_forward = 0          # leave at 1 on Docker / router hosts
    ```

=== "Windows"

    ```powershell
    secedit /export /cfg $env:TEMP\secpol.cfg     # dump local security policy for review
    auditpol /get /category:*                      # audit policy vs baseline
    Get-HotFix | Sort-Object InstalledOn -Descending | Select -First 5
    ```

    Windows uses CIS Windows benchmarks and Microsoft's free Security Compliance Toolkit baselines,
    covered in [Windows](../20-windows/index.md) (phase P2).

## Red view
Read [ethics & legal](../ethics-and-legal.md) first. Only do this in your lab.

- **The same checklist, read backwards:** after a foothold, an attacker runs *enumeration* scripts
  that look for exactly what a benchmark flags: a writable `/etc/passwd`, SUID oddities, old
  kernels, `NOPASSWD` sudo, readable backups. That is system information discovery
  ([T1082](https://attack.mitre.org/techniques/T1082/)), see [enumeration after foothold](enumeration-after-foothold.md).
  Every Lynis warning you leave open is on the attacker's list too.
- **Missing patches ([T1068](https://attack.mitre.org/techniques/T1068/)):** an unpatched kernel or
  `sudo`/`polkit` is the shortcut to root. Several famous cases (PwnKit, Dirty Pipe, Dirty COW) are
  listed for the [case studies](../90-case-studies/index.md).
- **Noise as cover:** scanners like Lynis are loud and legitimate. An attacker who runs an audit
  tool hopes it looks like admin work. Knowing your scheduled scan times lets you tell the two apart.
- **Hardening is not a wall:** a CIS Level 1 host still runs your app, and the app's own bugs are
  still exploitable. Benchmarks reduce the *post-exploitation* options most of all.

## Blue view
- **Artifacts:**
    - `/var/log/lynis.log`, `/var/log/lynis-report.dat` and OpenSCAP HTML/ARF reports. Keep them
      dated, because the diff between two runs *is* the drift.
    - Package manager logs (`/var/log/dpkg.log`, `/var/log/dnf.log`) show patch history.
- **Detection:**
    - Schedule Lynis (`lynis audit system --cronjob`) or OpenSCAP, ship the report to the SIEM, and
      alert when the hardening index drops or a new warning appears.
    - [Wazuh](https://wazuh.com/) runs **SCA** (Security Configuration Assessment) policies based on
      CIS benchmarks out of the box, and alerts on failed checks per agent.
    - Alert on unexpected audit or enumeration runs: an `execve` of `lynis`, `oscap` or well-known
      enumeration scripts by a non-admin user or outside the scan window.

    ```bash
    # drift between two Lynis runs
    grep -E '^(warning|suggestion)' lynis-report-2026-11-01.dat | sort > a
    grep -E '^(warning|suggestion)' /var/log/lynis-report.dat     | sort > b
    comm -13 a b      # new findings since the last baseline
    ```

- **Prevention / hardening:**
    - Pick **CIS Level 1** as the default for every Linux host, and Level 2 for bastions and
      sensitive servers. Record every exception with a reason.
    - Apply settings as code (Ansible roles, cloud-init, golden images), not by hand, so that a
      rebuilt host is hardened by default.
    - Turn on automatic security updates (`unattended-upgrades`, `dnf-automatic`) and reboot for
      kernel fixes, or use live patching.
    - Re-scan after every major change, and compare against the stored baseline.
- **D3FEND:** Platform Hardening (D3-PH), Software Update (D3-SU), Application Configuration
  Hardening (D3-ACH). See [D3FEND](https://d3fend.mitre.org/).

## Lab it
1. **Lab:** the home-lab Linux VM ([hypervisor & network](../lab/hypervisor-and-network.md)) and
   [Lynis](https://cisofy.com/lynis/). Optionally the Wazuh SCA module ([SIEM stack](../lab/siem-stack.md)).
2. **Attack side:** take a snapshot, then deliberately weaken the VM using earlier notes: allow
   SSH passwords and root login, add a `NOPASSWD` sudo rule, set `chmod o+w` on a script run by root
   cron, and disable auditd. Run `lynis audit system` and note the hardening index and which
   warnings map to your changes.
3. **Detection side:** revert to the snapshot, apply the SSH drop-in, the sysctl drop-in, the auditd
   ruleset and the nftables ruleset from the earlier notes, and re-scan. Record the before and
   after index. Then run the `comm` drift check between the two reports, and (if Wazuh is set up)
   find the matching SCA failures in the dashboard.

## Check yourself
1. What's the difference between CIS Level 1 and Level 2, and when would you choose each?
2. Why is `noexec` on `/tmp` useful, and what can it break?
3. Name three sysctl settings from the drop-in above and what each one prevents.
4. How does a scheduled scan become a *detection*, not just a compliance report?
5. Why do attackers' enumeration scripts and hardening scanners find many of the same things?

## Go deeper
- [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks): free PDFs for each distro, with a rationale for every setting.
- [Lynis](https://cisofy.com/lynis/): docs and the full list of controls.
- [OpenSCAP](https://www.open-scap.org/) and the [SCAP Security Guide](https://github.com/ComplianceAsCode/content): automated CIS/STIG profiles.
- [Arch Wiki - Security](https://wiki.archlinux.org/title/Security): explains the "why" behind many benchmark items.
- [Wazuh](https://wazuh.com/): the SCA module for continuous benchmark checks.
- [MITRE D3FEND](https://d3fend.mitre.org/): map each hardening control to the techniques it counters.
