# Bash scripting for security

**Level:** L0 · **Platforms:** Linux (Windows via WSL / PowerShell equivalents) · **ATT&CK:** [T1059.004](https://attack.mitre.org/techniques/T1059/004/) · **Lab:** OverTheWire Bandit, home-lab Linux VM

## What & why
Bash is the glue of every Linux system: install scripts, cron jobs, CI pipelines, container entry
points and admin one-liners are all shell. Attackers use it for the same reasons: it is everywhere, it
needs no extra tooling, and its activity mixes in with normal admin work. ATT&CK files that use under
**Command and Scripting Interpreter: Unix Shell (T1059.004)**. Defenders use Bash for triage, log
slicing and automation. This note is L0: you need it before the [Linux](../10-linux/index.md)
section, and the triage script at the end is the first half of the L1 capstone in the
[roadmap](../roadmap.md).

## How it works
A script is a text file that Bash reads line by line. Each line is expanded (variables, globs,
command substitution), split into words, and run as a command. Every command returns an **exit code**:
`0` means success and anything else means failure. Commands talk through three file descriptors:
stdin (0), stdout (1) and stderr (2). Pipes and redirections rewire those descriptors.

```mermaid
flowchart LR
  F[/auth.log/] -->|stdin| G[grep 'Failed password']
  G -->|stdout| A[awk '{print $11}']
  A --> S[sort]
  S --> U[uniq -c]
  U --> R[sort -rn]
  R -->|stdout| T[(terminal or > report.txt)]
  G -. stderr 2> errors.log .-> E[/errors.log/]
```

Core building blocks:

| Concept | Syntax | Note |
|---|---|---|
| Shebang | `#!/usr/bin/env bash` | first line; picks the interpreter |
| Strict mode | `set -euo pipefail` | stop on errors, unset variables, and failures inside pipes |
| Variables | `name="value"`, then `"$name"` | **always quote** expansions to stop word splitting and glob surprises |
| Command substitution | `now="$(date -u +%FT%TZ)"` | capture the output of a command |
| Tests | `[[ -f "$f" ]]`, `[[ "$a" == "$b" ]]` | `-f` file, `-d` dir, `-r` readable, `-z` empty string |
| Loops | `for f in /etc/cron.d/*; do …; done`; `while read -r line; do …; done < file` | `read -r` keeps backslashes |
| Functions | `section() { echo "== $1 =="; }` | arguments are `$1`, `$2`, …; all of them are `"$@"` |
| Exit codes | `$?`, `cmd && ok || fail` | check them, don't assume success |
| Cleanup | `trap 'rm -rf "$tmp"' EXIT` | runs however the script exits |
| Here-doc | `cat <<'EOF' … EOF` | quoting `'EOF'` turns off expansion inside |

## Linux / Windows

=== "Linux"

    ```bash
    # One-liners you will reuse all the time
    grep -h 'Failed password' /var/log/auth.log* 2>/dev/null \
      | awk '{for(i=1;i<=NF;i++) if($i=="from") print $(i+1)}' \
      | sort | uniq -c | sort -rn | head        # top IPs failing SSH logins

    journalctl -u ssh --since "24 hours ago" -o cat | grep -c 'Accepted'   # successful logins today

    awk -F: '$7 !~ /(nologin|false)$/ {print $1, $7}' /etc/passwd          # accounts with a real shell

    find /etc -type f -newermt "-1 day" 2>/dev/null                         # config files changed in the last day

    # Lint every script before you trust it
    shellcheck triage.sh
    bash -n triage.sh        # syntax check only, runs nothing
    bash -x triage.sh        # trace each command as it runs (debugging)
    ```

=== "Windows"

    ```powershell
    # Bash runs on Windows through WSL (a Linux VM) or Git Bash, but native
    # admin work on Windows is PowerShell. Rough equivalents of the Linux tab:
    Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 500 |
      ForEach-Object { $_.Properties[19].Value } |       # IpAddress field of 4625
      Group-Object | Sort-Object Count -Descending | Select-Object -First 10

    Get-LocalUser | Where-Object Enabled | Select-Object Name, LastLogon
    Get-ChildItem C:\Windows\System32\drivers\etc -File |
      Where-Object LastWriteTime -gt (Get-Date).AddDays(-1)

    wsl --list --verbose     # is WSL installed? It is also an attack surface (see Red view)
    ```

    See [PowerShell for security](powershell-for-security.md) for the Windows side properly.

## Red view
All offensive practice happens in your own lab or on platforms that invite it; read
[Ethics & legal](../ethics-and-legal.md) first.

- **Execution (T1059.004):** once an attacker has any shell (a web shell, a stolen SSH key, an
  injected command), Bash gives them everything they need: loops for discovery, `curl`/`wget` to pull
  tools ([Ingress Tool Transfer, T1105](https://attack.mitre.org/techniques/T1105/)), and pipes to
  stitch it together. The classic "download and pipe into a shell" pattern (`curl … | bash`) is also
  how many legitimate installers work, which is why it blends in.
- **Persistence through scripts Bash runs for you:** cron entries
  ([T1053.003](https://attack.mitre.org/techniques/T1053/003/)) and lines added to `~/.bashrc`,
  `~/.profile` or `/etc/profile.d/`
  ([T1546.004, Unix Shell Configuration Modification](https://attack.mitre.org/techniques/T1546/004/)).
  These are covered in depth in [Persistence](../10-linux/persistence.md).
- **Hiding:** clearing or disabling shell history
  ([T1070.003](https://attack.mitre.org/techniques/T1070/003/)), and encoding commands (base64, hex,
  variable tricks) so that a quick look at the command line doesn't show what they do
  ([T1027.010, Command Obfuscation](https://attack.mitre.org/techniques/T1027/010/)).
- **Living off the land:** [GTFOBins](https://gtfobins.org/) catalogues how ordinary binaries can be
  used to read files, spawn shells or escalate privilege when they are misconfigured. Read it as a
  defender's list of what to watch.
- **What the attacker needs first:** code execution as some user. Bash itself is not the
  vulnerability; it is what they do once they are in.

## Blue view
- **Artifacts:**
    - `~/.bash_history` (it is written when the shell exits, it is easy to disable, and it has no
      timestamps unless `HISTTIMEFORMAT` is set, so treat it as a hint, not evidence).
    - auditd `EXECVE` records: every program started, with its arguments, whatever the history file
      says. See [Logging: journald, rsyslog, auditd](../10-linux/logging-journald-auditd.md).
    - `/var/log/auth.log` or `/var/log/secure` and `journalctl` for sudo and SSH sessions that frame
      the activity.
    - Changed files: `/etc/cron*`, `/var/spool/cron/`, shell rc files, `/etc/profile.d/`.
- **Detection:** record every `execve` with auditd, then hunt for suspicious patterns:

    ```bash
    # /etc/audit/rules.d/exec.rules  (load with: augenrules --load)
    -a always,exit -F arch=b64 -S execve -k exec
    -a always,exit -F arch=b32 -S execve -k exec
    -w /etc/cron.d/ -p wa -k cron
    -w /etc/profile.d/ -p wa -k shellrc

    # Hunt
    ausearch -k exec -i | grep -E 'base64 -d|curl .*\| *(ba)?sh|wget .*\| *(ba)?sh'
    ausearch -k cron -i --start today
    ```

    A Sigma sketch for "download piped into a shell" (SigmaHQ has maintained rules for this family,
    see [sigmahq.io](https://sigmahq.io/)):

    ```yaml
    title: Download piped to shell (lab sketch)
    logsource:
      product: linux
      category: process_creation
    detection:
      selection:
        CommandLine|contains|all: ['curl', '|']
        CommandLine|contains: ['| sh', '| bash', '|sh', '|bash']
      condition: selection
    falsepositives: [legitimate installers; build an allow-list of known URLs]
    level: medium
    ```

- **Prevention / hardening:** mount `/tmp` and `/dev/shm` with `noexec`, keep users without
  shell access on `nologin`, set `HISTTIMEFORMAT` and `PROMPT_COMMAND='history -a'` in
  `/etc/profile.d/` so history is timestamped and written straight away (and send it to syslog if you
  can), and ship auditd to your SIEM so a local attacker can't edit it away.
- **D3FEND:** Process Spawn Analysis (D3-PSA) and Script Execution Analysis (D3-SEA). See
  [d3fend.mitre.org](https://d3fend.mitre.org/).

## Lab it
1. **Lab:** [OverTheWire Bandit](https://overthewire.org/wargames/) for practice, then your
   [home-lab](../lab/index.md) Linux VM for the triage script.
2. **Attack side (simulated, your own VM):** as a normal user, add a harmless line to your own
   `~/.bashrc` (`echo "rc ran" >> /tmp/rc-test`), add a cron entry that runs `date >> /tmp/cron-test`
   every minute, then run `unset HISTFILE` and a few commands.
3. **Detection side:** with the auditd rules above loaded, run `ausearch -k exec -i` and
   `ausearch -k cron -i`. Confirm that the commands you ran after `unset HISTFILE` still show up in
   the audit log but not in `~/.bash_history`. Save the matching log lines in your write-up.
4. **Build the triage script** below, run it, and keep the report. You will rerun it after later
   labs to see what changed.

```bash
#!/usr/bin/env bash
# triage.sh - read-only host snapshot for incident triage (L1 capstone, Linux half)
# Usage: sudo ./triage.sh [output-dir]
set -euo pipefail
umask 077

out="${1:-./triage-$(hostname)-$(date -u +%Y%m%dT%H%M%SZ)}"
mkdir -p "$out"

run() {                      # run <name> <command...>: save output, never abort the whole run
  local name="$1"; shift
  { echo "# $*"; "$@" 2>&1 || echo "[exit $?]"; } > "$out/$name.txt"
}

run 00-host        uname -a
run 01-time        date -u
run 10-users       awk -F: '$7 !~ /(nologin|false)$/' /etc/passwd
run 11-sudoers     grep -rhv '^\s*#' /etc/sudoers /etc/sudoers.d/
run 12-logged-in   who -a
run 13-last        last -n 50
run 20-listening   ss -tulpn
run 21-connections ss -tanp
run 30-services    systemctl list-units --type=service --state=running --no-pager
run 31-timers      systemctl list-timers --all --no-pager
run 32-cron        bash -c 'ls -la /etc/cron* /var/spool/cron/crontabs 2>/dev/null; cat /etc/crontab'
run 40-processes   ps auxwwf
run 50-recent-etc  find /etc -type f -mtime -2

( cd "$out" && sha256sum ./*.txt > SHA256SUMS )   # so you can prove the report wasn't changed later
echo "Report written to $out"
```

## Check yourself
1. Why does `set -o pipefail` matter in `grep … | sort | uniq`? What happens without it?
2. What is the difference between `$var` and `"$var"` when the value contains a space or a `*`?
3. An attacker ran `unset HISTFILE`. Which two log sources still show what they ran?
4. Why is `curl https://… | bash` hard to detect with a simple "block curl" rule?
5. Why does the triage script write a `SHA256SUMS` file, and why does it use `umask 077`?

## Go deeper
- [The Linux Command Line (free book)](https://linuxcommand.org/tlcl.php) - part 4 is a complete
  introduction to shell scripting.
- [OverTheWire Bandit](https://overthewire.org/wargames/) - the later levels reward small loops and
  pipelines.
- [GTFOBins](https://gtfobins.org/) - which normal binaries can be abused; read it as a watch list.
- [SigmaHQ](https://sigmahq.io/) - Linux process-creation rules to compare with your own.
- [ShellCheck](https://www.shellcheck.net/) - a linter that catches most quoting bugs.
- Related notes: [Linux shell essentials](linux-shell-essentials.md),
  [Searching and locating](searching-and-locating.md),
  [Python for security](python-for-security.md).
