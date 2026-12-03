# xz-utils: a backdoor planted by a trusted maintainer (2024)

| | |
|---|---|
| **Date** | first contributions 2021-10; backdoored releases 2024-02-24 (5.6.0) and 2024-03-09 (5.6.1); found 2024-03-28; disclosed 2024-03-29 |
| **CVE / CVSS** | CVE-2024-3094, CVSS 3.1 10.0 (Red Hat and NVD); CWE-506 Embedded Malicious Code |
| **CISA KEV** | no; CISA published an alert on 2024-03-29 advising a downgrade to xz 5.4.6 |
| **Affected** | the xz / liblzma 5.6.0 and 5.6.1 *release tarballs* (not the git source), which reached rolling and pre-release distributions: Fedora Rawhide and 41, Debian unstable, Kali and others. Debian stable, Ubuntu stable and RHEL were not affected |
| **Bug class** | supply-chain implant: a hidden build step links a prebuilt object into liblzma, which hooks OpenSSH's RSA signature check |
| **Impact** | would have given whoever held the attacker's private key pre-authentication remote code execution on affected x86-64 Linux SSH servers. It was caught about five weeks after the first release, mostly before reaching stable distributions; no victim access has been reported |

## Timeline
- **2021-10/11**: an account called "Jia Tan" starts sending harmless patches to xz, a compression
  library maintained by one volunteer, Lasse Collin.
- **2022-04 to 06**: accounts calling themselves "Jigar Kumar" and "Dennis Ens" (widely suspected to
  be sock puppets) complain about slow progress and push for a new maintainer. Collin mentions his
  limited capacity and says Jia Tan is "practically a co-maintainer already".
- **2023-03-18**: Jia Tan tags release 5.4.2, the first release in their name. In mid-2023 a patch
  adds the GNU ifunc feature later used as the hook, and Jia Tan disables ifunc in oss-fuzz builds.
- **2024-02-23/24**: the hidden payload goes into test files; 5.6.0 is released with a malicious
  build script that exists only in the release tarball. Jia Tan then asks distributions to update.
- **2024-03-09**: 5.6.1 ships an updated backdoor after crash and Valgrind reports.
- **2024-03-28**: Andres Freund, a PostgreSQL developer, traces an SSH login delay of about 500 ms to liblzma and
  privately alerts Debian and the distros list; Red Hat assigns CVE-2024-3094.
- **2024-03-29**: Freund's public post on oss-security; CISA and Red Hat issue alerts the same day.
  Distributions roll back to 5.4.x.
- **2024-05-29**: the xz project publishes clean releases and its review notes. Who is behind
  "Jia Tan" has not been established.

## How it works
Two layers: a slow social attack that won release rights, and a technical implant built to hide
from everyone reading the source.

**The social layer.** A sole, overworked maintainer was pressured by accounts that appear to have
been coordinated, while "Jia Tan" spent about two and a half years making useful contributions.
By 2023 Jia Tan could tag and sign releases, so signatures proved nothing extra.

**The implant.**

1. **Only in the tarball.** Release tarballs included an obfuscated `m4/build-to-host.m4` that is not
   in git. Anyone reviewing the repository saw clean code.
2. **Hidden in test data.** At the end of `configure`, that script pulled bytes out of two
   "corrupt" test archives in `tests/files/` and ran them as a shell script.
3. **Only where it counts.** It acted only on x86-64 Linux with gcc and GNU ld, and only when
   building a Debian or RPM package. Developer builds stayed clean.
4. **Linked into the library.** It added a prebuilt object to liblzma, so the shipped library differed
   from what the visible source builds.
5. **Into sshd.** OpenSSH doesn't use liblzma, but many distributions patch sshd to notify systemd,
   and libsystemd pulled in liblzma. The object used ifunc resolvers, which run very early while
   libraries load, to redirect sshd's `RSA_public_decrypt` to its own code.
6. **Locked to one key.** According to third-party reverse engineering (xzbot), commands hidden in a
   client's SSH key were run only if signed with the attacker's Ed448 private key, so nobody else
   could use the backdoor, and a successful use logged nothing at INFO level or above.

```mermaid
flowchart TD
  T[Release tarball 5.6.x<br/>build-to-host.m4 not in git] --> C[configure extracts payload<br/>from tests/files/*.xz]
  C --> L[backdoored liblzma.so]
  L --> S[libsystemd → sshd<br/>on systemd-patched distros]
  S --> H[ifunc hook replaces<br/>RSA_public_decrypt]
  H --> K{payload signed with<br/>attacker's Ed448 key?}
  K -->|yes| R[command runs as root, pre-auth]
  K -->|no| N[normal SSH behaviour]
```

It was caught because the hook was slow: each SSH login cost about half a second more CPU, and Valgrind
flagged errors in liblzma.

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Earn trust | Years of real contributions plus pressure on the maintainer | [T1199 Trusted Relationship](https://attack.mitre.org/techniques/T1199/) |
| Poison the release | Malicious build script and payload in the release tarball | [T1195.001 Compromise Software Dependencies and Development Tools](https://attack.mitre.org/techniques/T1195/001/) |
| Hide the payload | Obfuscated m4, payload inside binary test files, environment checks | [T1027 Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/) |
| Alter the binary | The built liblzma differs from its source | [T1554 Compromise Host Software Binary](https://attack.mitre.org/techniques/T1554/) |
| Hijack sshd | ifunc and linker audit hooks redirect the RSA check | [T1574.006 Dynamic Linker Hijacking](https://attack.mitre.org/techniques/T1574/006/) |

No primary source publishes an ATT&CK mapping for this case; the IDs above are this cookbook's.

## Use case: attacker side
See [ethics & legal](../../ethics-and-legal.md). Nothing here is reproducible, and backdooring
software is a crime. The lessons for someone assessing a software supply chain:

- **The tarball is not the repository.** Many distributions built from release tarballs that nobody
  compared with the git tag. A supply-chain review checks that the artifact you ship is built from
  the source you reviewed.
- **People are part of the attack surface.** A project with one maintainer, no funding and a
  succession gap is a target; scoping should cover critical dependencies, not just your own code
  ([methodology and scoping](../../30-red-team/methodology-scoping-roe.md)).
- **Transitive linkage matters.** Nobody chose to put a compression library into sshd; a
  distribution patch did. Map what your exposed daemons actually load.

## Use case: defender side
- **Signals:**
  - xz or liblzma 5.6.0 or 5.6.1 installed (`xz --version`, `rpm -q xz-libs`, `apt-cache policy liblzma5`);
  - sshd linked to liblzma (`ldd $(command -v sshd) | grep lzma`): the exposure path, not proof;
  - slow SSH logins and high sshd CPU at connection time;
  - after exploitation, the only likely trace: **sshd spawning a root shell** (`sh -c` or `bash -c`
    as a direct child of sshd). SigmaHQ's `proc_creation_lnx_exploit_cve_2024_3094_sshd_child_process.yml`
    covers this; on Linux, feed it from auditd `execve` events ([logging with journald and auditd](../../10-linux/logging-journald-auditd.md)).
- **Mitigation:**
  - downgrade to 5.4.x or take the distribution's fixed package (Debian's is
    `5.6.1+really5.4.5-1`, which reports 5.4.5); CISA asked for any positive finding to be reported;
  - treat a host that ran a backdoored sshd on the internet as possibly compromised: review its
    process telemetry and rotate its host keys if anything looks wrong;
  - structural: systemd now loads compression libraries only when needed (2024-03-05), and
    OpenSSH 9.8 can notify systemd without libsystemd. Build from git or verify the tarball matches
    the tag, and prefer reproducible builds.
- **On Windows:** not affected; the backdoor targeted Linux sshd. Windows hosts with WSL distributions
  or Git for Windows bundles should still have their xz versions inventoried.

### Detection in practice
The first question every team had on 2024-03-29 was "are we exposed?". This script answers it for one
host, and returns exit code 1 so it can run across a fleet from a configuration manager:

```bash
#!/usr/bin/env bash
# xz_exposure.sh - was this host exposed to the CVE-2024-3094 xz/liblzma backdoor?
# Checks: (1) installed xz/liblzma version, (2) whether sshd loads liblzma at all.
bad=0
ver=$(xz --version 2>/dev/null | awk 'NR==1{print $NF}')
echo "xz version: ${ver:-not installed}"
case "$ver" in 5.6.0|5.6.1) echo "  BAD: backdoored release (5.6.0/5.6.1)"; bad=1 ;; esac
for lib in /usr/lib/x86_64-linux-gnu/liblzma.so.5 /usr/lib64/liblzma.so.5 /usr/lib/liblzma.so.5; do
  [ -e "$lib" ] && echo "liblzma file: $(readlink -f "$lib")"
done
sshd=$(command -v sshd || echo /usr/sbin/sshd)
if [ -x "$sshd" ]; then
  if ldd "$sshd" 2>/dev/null | grep -q liblzma; then
    echo "sshd: $sshd loads liblzma (via libsystemd) - this is the path the backdoor used"
  else
    echo "sshd: $sshd does not load liblzma"
  fi
else
  echo "sshd: not installed"
fi
[ "$bad" = 1 ] && echo "RESULT: EXPOSED - downgrade to 5.4.x / take the fixed package, then investigate" || echo "RESULT: not on a backdoored version"
exit $bad
```

The script checks the command-line tool's version, which normally matches the library because both
ship together. On a host where they could differ, also check the package manager's version of
`liblzma5` or `xz-libs`. To detect use rather than exposure, alert on sshd's direct children
([detection engineering](../../40-blue-team/detection-engineering-sigma.md)).

## Lab it
There's no safe lab of the backdoor itself, and you shouldn't install a backdoored package. Practise
the exposure check and the supply-chain habit that would have caught it.

1. **Check your own host.** Save the script as `xz_exposure.sh` and run `bash xz_exposure.sh; echo rc=$?`.
2. **Simulate a bad host.** Make a fake `xz` that prints a backdoored version, and put it first on PATH:
   `mkdir fake && printf '#!/bin/sh\necho "xz (XZ Utils) 5.6.1"\n' > fake/xz && chmod +x fake/xz`,
   then `PATH=$PWD/fake:$PATH bash xz_exposure.sh; echo rc=$?`.
3. **Diff a tarball against its tag.** For any small autotools project, download a release tarball
   and clone the matching git tag, then compare: `diff -rq project-1.2.3/ project-git/ | grep -v '\.git'`.
   Files present only in the tarball (generated `configure`, `m4/*.m4`) are exactly where 5.6.x hid
   its trigger; check that each one is explainable.
4. **Read the detection rule.** Open SigmaHQ's CVE-2024-3094 rule and note what it needs: process
   creation events on Linux with parent image, command line and user ([Linux enumeration](../../10-linux/enumeration-after-foothold.md) shows how to see the process tree).
5. **Expected output** (illustrative, step 2 on a host without sshd):

    ```text
    xz version: 5.6.1
      BAD: backdoored release (5.6.0/5.6.1)
    liblzma file: /usr/lib/x86_64-linux-gnu/liblzma.so.5.8.3
    sshd: not installed
    RESULT: EXPOSED - downgrade to 5.4.x / take the fixed package, then investigate
    rc=1
    ```

The fake `xz` changes only the version line; the real library file is still listed, which is why
step 1's advice to check the package manager matters.

## Lessons
- Open-source maintainers are part of your supply chain; a burned-out sole maintainer is a risk you
  inherit ([threat intelligence](../../40-blue-team/threat-intelligence.md)).
- Build from the reviewed source, or prove the shipped artifact matches it ([hardening with CIS and Lynis](../../10-linux/hardening-cis-lynis.md)).
- Every library an internet-facing daemon loads is attack surface; keep sshd lean
  ([SSH hardening](../../10-linux/ssh-hardening.md)).
- Performance anomalies are security signals: half a second of SSH latency exposed it
  ([threat hunting](../../40-blue-team/threat-hunting.md)).

## Sources
- [Andres Freund: backdoor in upstream xz/liblzma](https://www.openwall.com/lists/oss-security/2024/03/29/4) (oss-security, 2024-03-29): discovery, injection mechanism, conditions, hook
- [Lasse Collin: XZ Utils backdoor](https://tukaani.org/xz-backdoor/): the maintainer's status page and clean releases
- [Russ Cox: Timeline of the xz open source attack](https://research.swtch.com/xz-timeline): dated contributions and pressure campaign
- [CISA alert](https://www.cisa.gov/news-events/alerts/2024/03/29/reported-supply-chain-compromise-affecting-xz-utils-data-compression-library-cve-2024-3094) (2024-03-29): downgrade advice
- [Red Hat: CVE-2024-3094](https://access.redhat.com/security/cve/CVE-2024-3094) and [Fedora 41 / Rawhide alert](https://www.redhat.com/en/blog/urgent-security-alert-fedora-41-and-rawhide-users): score, CWE, affected Fedora builds
- [xzbot](https://github.com/amlweems/xzbot): third-party analysis of the Ed448 gate (read-only study material)
- [Debian security tracker](https://security-tracker.debian.org/tracker/CVE-2024-3094): fixed package versions
