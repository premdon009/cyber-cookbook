# Linux shell essentials

**Level:** L0 · **Platforms:** Linux (Windows equivalents shown) · **ATT&CK:** [T1059.004](https://attack.mitre.org/techniques/T1059/004/), [T1552.003](https://attack.mitre.org/techniques/T1552/003/), [T1070.003](https://attack.mitre.org/techniques/T1070/003/) · **Lab:** OverTheWire Bandit 0–34, Linux Journey

## What & why
The shell (usually `bash`, sometimes `zsh` or `sh`) is how you drive Linux: servers, containers,
firewalls, Kali, and most cloud images have no GUI. Attackers who land on a Linux box get a
shell first, and defenders do live response from one. Typing fast and *reading* output quickly
is the most useful skill at L0. Everything in [Linux](../10-linux/index.md) and the red and blue
sections assumes you have it.

## How it works
The shell reads a line, **expands** it (variables, `~`, globs like `*.log`, command substitution
`$(...)`), splits it into words, then either runs a builtin (`cd`, `export`) or finds a program on
the `PATH` and starts it with `fork` + `execve`. Every process gets three standard streams:
**stdin (0)**, **stdout (1)** and **stderr (2)**. Pipes and redirection rewire those streams, and
that's what lets small tools add up to powerful one-liners.

```mermaid
flowchart LR
  A["cat auth.log"] -- stdout --> B["grep 'Failed password'"]
  B -- stdout --> C["awk '{print $(NF-3)}'"]
  C -- stdout --> D["sort | uniq -c | sort -rn"]
  D -- stdout --> E[(top brute-force source IPs)]
```

**The file-system layout (FHS) you'll use constantly:**

| Path | What lives there | Why security cares |
|---|---|---|
| `/etc` | System configuration (`passwd`, `shadow`, `sudoers`, `ssh/`) | Misconfigurations, credentials |
| `/home/<user>`, `/root` | User files, dotfiles, `.ssh/`, `.bash_history` | Keys, history, persistence |
| `/var/log` | Logs | Evidence |
| `/tmp`, `/dev/shm`, `/var/tmp` | World-writable scratch space | Attackers drop tools here |
| `/proc` | Live view of processes and the kernel | Live response |
| `/usr/bin`, `/usr/sbin`, `/usr/local/bin` | Programs | `PATH` order, tampered binaries |
| `/opt`, `/srv`, `/var/www` | Third-party apps, web roots | Web shells, config with secrets |

## Linux / Windows

=== "Linux"

    ```bash
    # Moving around and looking
    pwd; cd /var/log; cd -; cd ~
    ls -lah                     # long list, all files (dotfiles too), human sizes
    ls -lt --time-style=full-iso | head      # newest first
    file mystery.bin; stat notes.txt         # what is it, and its timestamps

    # Reading files
    cat /etc/os-release; less /var/log/syslog   # in less: /pattern, n, G, q
    head -n 20 file; tail -n 50 file; tail -f /var/log/auth.log

    # Creating, copying, moving, deleting (no recycle bin!)
    mkdir -p lab/notes; touch lab/notes/a.txt
    cp -a src/ dst/; mv old new; rm -i file; rm -r dir/

    # Pipes and redirection
    cmd > out.txt          # stdout to file (overwrite)
    cmd >> out.txt         # append
    cmd 2> err.txt         # stderr to file
    cmd > all.txt 2>&1     # both
    cmd 2>/dev/null        # throw errors away (you'll use this with find a lot)
    cmd | tee out.txt      # see it AND save it

    # Text toolkit
    grep -i 'error' file | wc -l
    cut -d: -f1,7 /etc/passwd                 # users and their shells
    sort file | uniq -c | sort -rn | head     # frequency count
    awk -F: '$3 >= 1000 {print $1}' /etc/passwd   # human accounts
    sed -n '10,20p' file; tr 'a-z' 'A-Z' < file

    # Variables, PATH, quoting
    echo "$HOME $USER $SHELL"; echo "$PATH" | tr ':' '\n'
    name="lab box"; echo "$name"   # double quotes expand, single quotes don't: echo '$name'
    export EDITOR=vim

    # History and job control
    history | tail          # !! reruns the last command, !grep the last grep, Ctrl-R searches
    sleep 300 &             # run in the background
    jobs; fg %1             # list jobs, bring one back; Ctrl-Z suspends, bg resumes it
    kill %1

    # Who am I, where am I
    whoami; id; hostname; uname -a; sudo -l
    ```

=== "Windows"

    The same ideas in PowerShell (and the old `cmd` names). Details are in
    [Windows essentials](windows-essentials.md) and [PowerShell for security](powershell-for-security.md).

    | Linux | PowerShell | cmd |
    |---|---|---|
    | `ls -la` | `Get-ChildItem -Force` (`ls`, `dir`) | `dir /a` |
    | `cat`, `less` | `Get-Content` (pipe to `more`) | `type`, `more` |
    | `grep` | `Select-String` | `findstr` |
    | `tail -f` | `Get-Content file -Wait -Tail 20` | n/a |
    | `cp` / `mv` / `rm` | `Copy-Item` / `Move-Item` / `Remove-Item` | `copy` / `move` / `del` |
    | `wc -l` | `(Get-Content f).Count` or `Measure-Object -Line` | `find /c /v ""` |
    | `sort` + `uniq -c` | `Sort-Object`, `Group-Object` | `sort` |
    | `echo $PATH` | `$env:Path -split ';'` | `echo %PATH%` |
    | `history` | `Get-History`, plus the PSReadLine file | `doskey /history` |
    | `whoami; id` | `whoami /all` | `whoami /all` |

    ```powershell
    # PSReadLine keeps a persistent history file per user. Check it on your own VM:
    Get-Content (Get-PSReadLineOption).HistorySavePath | Select-Object -Last 20
    ```

## Red view
Only in your own lab or with written permission: see [Ethics & legal](../ethics-and-legal.md).

- **Unix shell execution ([T1059.004](https://attack.mitre.org/techniques/T1059/004/))**: a web
  bug, a stolen SSH key or a container breakout usually ends in a shell. Attackers often get a
  bare, non-interactive `sh` with no TTY first, which is why "upgrading the shell" comes up in
  pentest write-ups.
- **Secrets in shell history ([T1552.003](https://attack.mitre.org/techniques/T1552/003/))**:
  people type passwords on the command line (`mysql -p'S3cret'`, `curl -u admin:pass`), and
  `~/.bash_history` keeps them. It's one of the first files an attacker reads.
- **Covering tracks ([T1070.003](https://attack.mitre.org/techniques/T1070/003/))**: clearing or
  disabling history. Plan for history being missing; it's an unreliable source on purpose.
- **Hidden files ([T1564.001](https://attack.mitre.org/techniques/T1564/001/))**: anything that
  starts with `.` is hidden from a plain `ls`. Tool drops in `/tmp/.x/` or `/dev/shm/.cache` are
  common.
- **PATH interception ([T1574.007](https://attack.mitre.org/techniques/T1574/007/))**: if a
  writable directory comes early in someone's `PATH`, a program dropped there runs instead of the
  real one. The [privilege escalation](../10-linux/privilege-escalation.md) note covers this.
- Reference for what common binaries can do when misused: [GTFOBins](https://gtfobins.org/).

## Blue view
- **Artifacts:** `~/.bash_history` (and `~/.zsh_history`, `~/.python_history`, `~/.mysql_history`),
  `/var/log/auth.log` (Debian/Ubuntu) or `/var/log/secure` (RHEL) for logins and `sudo`, and auditd
  `EXECVE` records if they're enabled. Files in `/tmp` and `/dev/shm` owned by service accounts
  are suspicious.
- **Detection:** shell history is easy to tamper with, so log execution in the kernel with
  auditd. A minimal rule (noisy on busy hosts, so scope it with `-F auid>=1000` for humans):

    ```bash
    # /etc/audit/rules.d/50-exec.rules
    -a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=unset -k user_exec
    ```

    Then `ausearch -k user_exec -i` shows who ran what, even if they wiped their history. SigmaHQ
    has Linux rules for history tampering (for example `unset HISTFILE` or
    `ln -sf /dev/null ~/.bash_history`) under `rules/linux/`.
- **Prevention / hardening:** never put secrets in commands (use prompts, env files with `0600`,
  or a secrets manager); add `HISTCONTROL=ignorespace` only if you understand the trade-off; mount
  `/tmp` and `/dev/shm` with `noexec,nosuid,nodev`; keep `.` and writable directories out of
  `PATH`, especially root's.
- **D3FEND:** Process Spawn Analysis (D3-PSA), System Call Analysis (D3-SCA).

## Lab it
1. Lab: [OverTheWire Bandit](https://overthewire.org/wargames/) levels 0–34 (free, online, and
   meant for this) plus [Linux Journey](https://labex.io/linuxjourney) for the theory. Work it in
   tiers: **0–10** shell + file basics (this note), **11–16** encoding, `openssl s_client` and
   `nmap` (see [HTTP/TLS](http-tls-sessions.md) and [packet analysis](packet-analysis.md)), **17–23**
   SSH keys, `diff`, and **cron jobs** that run a script you control, **24–34** brute-forcing a
   daemon, **git** repo secrets, and **restricted-shell escapes** — each bridges into
   [Linux](../10-linux/index.md) (cron, SSH, privilege, persistence).
2. Attack side: finish Bandit 0 → 10 using only the tools in this note (5–9 are search puzzles
   that [Searching & locating](searching-and-locating.md) helps with), then push on to 34. Write
   down each one-liner — the later levels teach themselves once you can read a man page. Do not look
   up stored answers; the point is the method, not the password.
3. Detection side: on your home-lab Linux VM, add the auditd rule above, then run
   `mysql -u root -pHunter2 2>/dev/null; history -c`. Show that the history is gone but
   `ausearch -k user_exec -i | grep mysql` still has the command, password included. That's the
   lesson in both directions.

## Check yourself
1. What is the difference between `>` and `>>`, and what does `2>&1` do?
2. Why does `echo '$HOME'` print `$HOME` while `echo "$HOME"` prints your home directory?
3. Write a one-liner that lists the 5 IPs with the most failed SSH logins in `auth.log`.
4. Why is `~/.bash_history` a weak source of evidence, and what is a better one?
5. Which three directories are world-writable by default, and why do defenders watch them?

## Go deeper
- [The Linux Command Line (free book)](https://linuxcommand.org/tlcl.php): the best free start-to-finish shell book.
- [Linux Journey](https://labex.io/linuxjourney): short lessons for the basics.
- [OverTheWire wargames](https://overthewire.org/wargames/): Bandit, then Leviathan.
- [pwn.college](https://pwn.college/): the "Linux Luminarium" dojo drills the shell.
- [GTFOBins](https://gtfobins.org/): how ordinary binaries are misused.
- `man bash` (sections EXPANSION and REDIRECTION), `help` for builtins.
