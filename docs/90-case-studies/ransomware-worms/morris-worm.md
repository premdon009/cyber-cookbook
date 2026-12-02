# Morris Worm (1988)

| | |
|---|---|
| **Date** | released the evening of 2 November 1988; contained within about a week |
| **CVE / CVSS** | none: it predates the CVE system (1999) |
| **CISA KEV** | no |
| **Affected** | VAX and Sun-3 machines running 4.2/4.3 BSD-derived Unix on the early Internet |
| **Bug class** | stack buffer overflow (`fingerd`), a left-on debug feature (`sendmail`), trusted-host logins, weak passwords |
| **Impact** | thousands of hosts overloaded by repeated infection; no data destroyed, but days of outage and clean-up |

## Timeline
- **1988-11-02**: Robert Tappan Morris, a Cornell graduate student, releases the worm from a
  machine at MIT. It spreads within hours and overloads hosts by running many copies at once.
- **1988-11-03**: teams at Berkeley and MIT capture copies and start decompiling them. Fixes for
  `sendmail` and `fingerd` go out on Usenet the same day, while many sites cut themselves off
  the network.
- **1988-11-04 to 11**: the decompiled worm is fully understood and the infection dies down. The
  RFC 1135 timeline covers the response from 2 to 11 November.
- **1988 (late)**: DARPA funds the CERT Coordination Center at Carnegie Mellon, so the next
  incident has a standing team to coordinate it.
- **1989-12**: RFC 1135, *The Helminthiasis of the Internet*, publishes the post-mortem.
- **1990-01-22**: a jury convicts Morris under the 1986 Computer Fraud and Abuse Act, the first
  jury conviction under it. He gets three years' probation, 400 hours of community service and a
  fine; the appeals court upholds the conviction in 1991 (*United States v. Morris*, 928 F.2d 504).

## How it works
The worm had no single bug. It chained four weaknesses that were all well known, and that is
the lesson:

1. **`fingerd` buffer overflow.** `fingerd` read the request with the C library's `gets()`,
   which copies input until a newline with no length limit. A long request overwrote the stack
   and the return address, so the daemon ran a small program that the worm sent. This only
   worked on 4.3 BSD VAX machines; the Sun variant crashed `fingerd` instead.
2. **`sendmail` DEBUG.** Many sites shipped `sendmail` with a debug command turned on. It let a
   remote sender give a *program* as the recipient, so a mail delivery ran commands.
3. **Trusted hosts.** `rsh` and `rexec` accepted logins without a password from machines named in
   `/etc/hosts.equiv` and `~/.rhosts`. One infected machine could log in to every machine that
   trusted it.
4. **Password guessing.** The worm read `/etc/passwd` (world-readable hashes, back then) and tried
   empty passwords, the user name, the user name twice, the user's names from the GECOS field,
   a built-in list of 432 words and `/usr/dict/words`.

Each attack sent only a small bootstrap program in C source, which the target compiled and ran.
The bootstrap connected back and fetched the full worm. The worm then hid: it named its process
`sh`, encoded its strings and deleted its files after loading.

The damage came from a design choice. The worm checked whether a host was already infected, but
about one time in seven it kept running anyway, so an analyst couldn't stop it by faking the
check. On a well-connected host that meant dozens of copies and a machine too slow to use.

```mermaid
flowchart LR
  W[Infected host] -->|long request to fingerd<br/>gets overflow| A[New host]
  W -->|sendmail DEBUG<br/>recipient = program| A
  W -->|rsh / rexec via<br/>hosts.equiv, .rhosts| A
  W -->|guessed passwords| A
  A --> B[Compile and run<br/>bootstrap l1.c]
  B -->|connect back,<br/>fetch full worm| W
  B --> C[Worm runs as 'sh':<br/>crack passwords, find<br/>trusted hosts, repeat]
  C -->|1 in 7: ignore<br/>'already infected'| C
```

## Attack chain
| Step | What happened | ATT&CK |
|---|---|---|
| Discovery | Read `hosts.equiv`, `.rhosts`, `.forward` files, routing tables and interface peers to find targets | [T1018 Remote System Discovery](https://attack.mitre.org/techniques/T1018/) |
| Initial access / spread | `fingerd` overflow and `sendmail` DEBUG on remote hosts | [T1210 Exploitation of Remote Services](https://attack.mitre.org/techniques/T1210/) |
| Credential access | Cracked password hashes from `/etc/passwd` with a word list | [T1110.002 Password Cracking](https://attack.mitre.org/techniques/T1110/002/) |
| Lateral movement | Logged in with `rsh`/`rexec` from trusted hosts or with cracked passwords | [T1021 Remote Services](https://attack.mitre.org/techniques/T1021/), [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) |
| Tool transfer | Bootstrap fetched the full worm from the infecting host | [T1105 Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) |
| Hiding | Process renamed to `sh`, strings encoded, files deleted | [T1036 Masquerading](https://attack.mitre.org/techniques/T1036/), [T1027 Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/) |
| Impact (unintended) | Repeated reinfection exhausted CPU and process tables | [T1499 Endpoint Denial of Service](https://attack.mitre.org/techniques/T1499/) |

## Use case: attacker side
Read this as history, not a how-to; the [ethics & legal](../../ethics-and-legal.md) page is why.
Morris said he wanted to gauge how big the Internet was, not to cause damage. Whatever the
intent, the design shows what makes a worm effective, and those properties keep coming back,
in WannaCry and NotPetya ([EternalBlue](../windows/eternalblue-wannacry-notpetya.md)) for example:

- **Several ways in.** If one service was patched, another usually wasn't.
- **Trust as a highway.** Trusted-host files turned one compromise into many with no exploit at all.
- **Credentials from the host itself.** Readable hashes and weak passwords spread it further.
- **Small first stage.** The bootstrap was tiny and portable; the real code came later.

## Use case: defender side
- **Signals that would have caught it:** a network daemon (`fingerd`, `sendmail`) starting a
  shell; a compiler run by a daemon user; one host connecting to dozens of others on finger,
  SMTP and the r-services within minutes; load averages climbing on many hosts at once; many
  processes called `sh` with no terminal.
- **Mitigation (1988):** patch `fingerd` to use `fgets()`, turn off `sendmail` DEBUG, and remove
  trusted-host entries. Some sites renamed the C compiler and linker so the bootstrap couldn't
  build.
- **Mitigation (today):** the same classes still matter. Memory-safe input handling, stack
  canaries and non-executable stacks stop the `gets()` class; never ship debug features to
  production; SSH keys with restrictions instead of host trust; shadowed hashes and strong
  passwords; egress and east-west filtering.
- **What would have broken the chain earlier:** turning off services nobody needed (finger),
  no trust between machines that didn't need it, and filtering that kept one site's machines
  from reaching every other site's r-services.

### Detection in practice
The host-side pattern hasn't changed in 38 years: a service that talks to the network starts a
shell. This Sigma rule catches it on Linux (auditd or Sysmon for Linux process events):

```yaml
title: Network Service Daemon Spawns a Shell
id: 6f2a7c1e-3b8d-4e51-9a0c-2d4f8b1e7a63
status: experimental
description: |
  A daemon that serves the network (finger, mail, web, SSH pre-auth) starting an interactive
  shell is how the Morris worm's fingerd and sendmail attacks looked on the host, and how most
  remote code execution still looks today.
references:
  - https://www.rfc-editor.org/rfc/rfc1135
author: cyber-cookbook
date: 2026-12-02
tags:
  - attack.lateral-movement
  - attack.t1210
  - attack.execution
  - attack.t1059.004
logsource:
  product: linux
  category: process_creation
detection:
  selection_parent:
    ParentImage|endswith:
      - '/fingerd'
      - '/in.fingerd'
      - '/sendmail'
      - '/exim4'
      - '/postfix/smtpd'
      - '/httpd'
      - '/apache2'
      - '/nginx'
  selection_shell:
    Image|endswith:
      - '/sh'
      - '/bash'
      - '/dash'
      - '/csh'
  condition: selection_parent and selection_shell
falsepositives:
  - CGI scripts or mail filters that run through a shell by design; list them and exclude by CommandLine
level: high
```

On the network, a worm looks like one source touching many hosts on the same few services. This
hunt reads a Zeek `conn.log`:

```bash
#!/bin/bash
# fanout.sh conn.log [min-hosts] - sources that touched many hosts on the services a worm spreads
# through (finger 79, SMTP 25, rexec/rlogin/rsh 512-514, SSH 22, SMB 445). Zeek TSV conn.log.
min=${2:-20}
zeek-cut id.orig_h id.resp_h id.resp_p < "$1" |
  awk -v min="$min" '$3==79||$3==25||$3==22||$3==445||($3>=512&&$3<=514) {
        if (!seen[$1 FS $2]++) hosts[$1]++; ports[$1 FS $3]=1 }
      END { for (s in hosts) if (hosts[s] >= min) {
              p=""; for (k in ports) { split(k, a, FS); if (a[1]==s) p=p a[2] " " }
              printf "%-15s %4d hosts  ports: %s\n", s, hosts[s], p } }' | sort -k2 -nr
```

## Lab it
There is no safe way to run the worm, and no need: the lab rebuilds the defender's view.

1. **Read the primary sources:** RFC 1135 section 1 and the MIT paper's hour-by-hour account
   (both under Sources). Note each point where a site could have noticed earlier.
2. **Audit for the 1988 weaknesses** on a Linux lab VM. None of these should print anything:

    ```bash
    find / -xdev \( -name hosts.equiv -o -name .rhosts -o -name .shosts \) 2>/dev/null
    ss -ltnp | grep -E ':(79|512|513|514)\b'          # finger and r-services listening
    awk -F: '$2 != "x"' /etc/passwd                     # hashes still in a world-readable file
    ```

3. **Make fan-out traffic** from Kali against your own lab subnet only, with Zeek capturing on the
   lab bridge ([NSM with Zeek & Suricata](../../40-blue-team/nsm-zeek-suricata.md)):
   `nmap -Pn -p 22,25,79,445,512-514 10.10.10.0/24`.
4. **Hunt:** run `./fanout.sh conn.log 20` on Zeek's log. Then load the Sigma rule, check it with
   `uvx --from sigma-cli sigma check daemon_shell.yml`, and convert it for your SIEM
   ([detection engineering](../../40-blue-team/detection-engineering-sigma.md)).
5. **Expected output** (illustrative): the scanning host stands out, the normal clients don't:

    ```text
    10.10.10.66       40 hosts  ports: 25 79 513
    ```

## Lessons
- Nothing exotic is needed. An unbounded copy, a debug feature left on, implicit trust and weak
  passwords were enough; patching and turning off unused services are still the first controls
  ([Linux hardening](../../10-linux/hardening-cis-lynis.md)).
- `gets()`-style unbounded copies are the oldest memory-safety bug; learn why canaries and NX
  exist ([binary exploitation intro](../../30-red-team/binary-exploitation-intro.md)).
- Implicit trust between machines turns one foothold into many. Replace host trust with
  per-user keys and restrictions ([SSH hardening](../../10-linux/ssh-hardening.md)).
- Weak passwords and readable hashes fed the spread, as they still feed lateral movement
  ([password attacks](../../30-red-team/password-attacks.md)).
- Response needs a standing team, contacts and a way to share fixes; CERT/CC was the answer
  ([incident response lifecycle](../../40-blue-team/incident-response-lifecycle.md)).

## Sources
- [RFC 1135: The Helminthiasis of the Internet](https://www.rfc-editor.org/rfc/rfc1135) (J. Reynolds, December 1989): mechanism, timeline and aftermath
- [With Microscope and Tweezers: An Analysis of the Internet Virus of November 1988](https://www.cs.columbia.edu/~gskc/security/rochlis89microscope.pdf) (Eichin and Rochlis, MIT): the hour-by-hour response. It also explains that the "6,000 machines" figure was an extrapolation from a guessed 10% infection rate at MIT, never a count
- [The Internet Worm Program: An Analysis](https://docs.lib.purdue.edu/cstech/702/) (E. Spafford, Purdue CSD-TR-823): the decompiled worm, including the one-in-seven reinfection logic
- *United States v. Morris*, 928 F.2d 504 (2d Cir. 1991): the appeal decision on the conviction
