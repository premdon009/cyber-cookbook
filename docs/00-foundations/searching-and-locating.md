# Searching & locating: files, text, IPs, services, processes, ports, logs

**Level:** L0 · **Platforms:** Linux / Windows · **ATT&CK:** [T1083](https://attack.mitre.org/techniques/T1083/), [T1552.001](https://attack.mitre.org/techniques/T1552/001/), [T1057](https://attack.mitre.org/techniques/T1057/), [T1049](https://attack.mitre.org/techniques/T1049/) · **Lab:** [home lab](../lab/hypervisor-and-network.md) VMs, OverTheWire Bandit 5–9

## What & why
Most security work comes down to *finding things*. Where is that config file? Which file
contains this password? What changed in the last hour? Who is talking to `10.10.10.5`? Which
process owns port 4444? Where does this service binary live? An attacker who has just landed asks
the same questions (discovery), and so does a defender sweeping a host for indicators of
compromise (IOCs). This note is a **cookbook** of side-by-side Linux and Windows commands, grouped
by what you are looking for. Keep it open while you work through Bandit, Wazuh alerts, privesc
labs and incident response.

!!! tip "Two habits that save hours"
    - **Silence the noise:** recursive searches hit "permission denied" thousands of times. On Linux
      add `2>/dev/null`; in PowerShell add `-ErrorAction SilentlyContinue` (alias `-ea 0`).
    - **Stay on one disk:** `find / -xdev` doesn't descend into `/proc`, `/sys` or network mounts.
      On Windows, start from a narrower path such as `C:\Users` or `C:\ProgramData` before trying `C:\`.

## How it works
There are three ways to search, and each trades speed for freshness:

```mermaid
flowchart LR
  Q{What are you looking for?} --> N[A file name or path]
  Q --> C[Text inside files]
  Q --> L[Live state: process, port, service, IP]
  N --> W["Walk the tree live<br/>find / Get-ChildItem<br/>slow, always current"]
  N --> I["Ask an index<br/>locate / plocate, Windows Search<br/>fast, only as fresh as the last update"]
  C --> G["Read every file<br/>grep / rg / Select-String / findstr"]
  L --> K["Ask the kernel<br/>/proc, ss, ps / Get-Process, Get-NetTCPConnection"]
```

- **Walking the file system** reads directory entries and metadata (name, size, owner, mode,
  timestamps). It's always current, but it's slow on big disks.
- **Indexes** (`plocate`'s database, Windows Search) are fast but stale. A file dropped five
  minutes ago isn't in there yet.
- **Content search** has to open and read each file, so narrow it by path and file type first.
- **Live state** (processes, sockets, services) comes from the kernel, from `/proc` on Linux and
  from APIs on Windows. Capture it before you change anything; it disappears on reboot.

**Timestamps you'll filter on:**

| Linux (`stat`) | Windows (NTFS) | Changes when |
|---|---|---|
| `mtime` (Modify) | `LastWriteTime` | the file's content changes |
| `atime` (Access) | `LastAccessTime` | the file is read (often relaxed or disabled, so unreliable) |
| `ctime` (Change) | (MFT entry change, forensic tools only) | metadata changes: perms, owner, rename. **Not** creation time |
| `btime` (Birth, `%w`) | `CreationTime` | the file is created (Linux: only on some file systems) |

Attackers can fake `mtime` and `LastWriteTime` ("timestomping",
[T1070.006](https://attack.mitre.org/techniques/T1070/006/)). On Linux, `ctime` is much harder to
fake, so check both.

## Linux / Windows

### 1. Files: by name, type, size, owner, permission, time

=== "Linux"

    ```bash
    # By name (case-insensitive), from the root, on this disk only
    find / -xdev -iname '*sshd_config*' 2>/dev/null
    find /etc -type f -name '*.conf'
    find / -xdev \( -iname '*.kdbx' -o -iname '*.pem' -o -iname 'id_rsa*' \) 2>/dev/null

    # Fast name lookup from the index (update it first if you need fresh results)
    sudo updatedb && plocate -i authorized_keys      # or: locate -i ...

    # By size, owner, group
    find /home -type f -size +100M -exec ls -lh {} \; 2>/dev/null
    find / -xdev -user www-data -type f 2>/dev/null
    find / -xdev -nouser -o -nogroup 2>/dev/null      # orphaned files: deleted users, extracted tarballs

    # By permission: the privesc / hardening checks
    find / -xdev -type f -perm -4000 2>/dev/null     # SUID
    find / -xdev -type f -perm -2000 2>/dev/null     # SGID
    find / -xdev -type f -perm -0002 2>/dev/null     # world-writable files
    find / -xdev -type d -perm -0002 ! -perm -1000 2>/dev/null   # world-writable dirs WITHOUT sticky bit
    getcap -r / 2>/dev/null                          # files with Linux capabilities

    # By time: "what changed?"
    find / -xdev -type f -mmin -60 2>/dev/null       # content modified in the last 60 min
    find /etc /usr/bin /usr/sbin -mtime -1           # modified in the last 24 h
    find / -xdev -type f -cmin -60 2>/dev/null       # metadata changed in the last 60 min
    find / -xdev -newermt '2026-11-29 09:00' ! -newermt '2026-11-29 10:00' 2>/dev/null   # a window
    touch -d '-2 hours' /tmp/ref; find /var/www -newer /tmp/ref     # newer than a reference file

    # Hidden files and odd places
    find / -xdev -name '.*' -type f -path '*/tmp/*' 2>/dev/null
    ls -la /tmp /var/tmp /dev/shm

    # Inspect what you found
    stat -c '%n  size=%s  owner=%U  mode=%A  mtime=%y  ctime=%z  birth=%w' /etc/passwd
    file suspicious.bin; sha256sum suspicious.bin
    ```

=== "Windows"

    ```powershell
    # By name (recursive; -Force includes hidden and system files)
    Get-ChildItem -Path C:\ -Recurse -Filter 'unattend*.xml' -Force -ErrorAction SilentlyContinue
    Get-ChildItem C:\Users -Recurse -Include *.kdbx,*.pem,*.ppk,id_rsa* -Force -ea 0
    cmd /c dir C:\ /s /b /a | findstr /i "web.config"        # old-school, very fast
    where.exe /r C:\ nc.exe                                  # find an executable anywhere

    # By size and owner
    Get-ChildItem C:\Users -Recurse -File -ea 0 | Where-Object Length -gt 100MB |
      Sort-Object Length -Descending | Select-Object FullName, @{n='MB';e={[int]($_.Length/1MB)}}
    (Get-Acl C:\Temp\file.exe).Owner

    # By permission: files or folders that Everyone / Users can write to
    icacls "C:\Program Files\SomeApp" | findstr /i "Everyone Users Authenticated"
    Get-ChildItem 'C:\Program Files' -Directory | ForEach-Object {
      $acl = Get-Acl $_.FullName
      $acl.Access | Where-Object { $_.IdentityReference -match 'Users|Everyone' -and
                                   $_.FileSystemRights -match 'Write|Modify|FullControl' } |
        ForEach-Object { "$($acl.Path -replace '^.*::','')  $($_.IdentityReference)  $($_.FileSystemRights)" }
    }

    # By time: "what changed?"
    $since = (Get-Date).AddHours(-24)
    Get-ChildItem C:\Users, C:\ProgramData, C:\Windows\Temp -Recurse -File -Force -ea 0 |
      Where-Object { $_.LastWriteTime -gt $since -or $_.CreationTime -gt $since } |
      Sort-Object LastWriteTime -Descending | Select-Object LastWriteTime, CreationTime, FullName

    # Hidden files and alternate data streams (data hidden "behind" a file)
    Get-ChildItem C:\Users\Public -Recurse -Force -ea 0 | Where-Object { $_.Attributes -match 'Hidden' }
    Get-Item C:\Users\Public\* -Stream * -ea 0 | Where-Object Stream -ne ':$DATA'

    # Inspect what you found
    Get-Item C:\Windows\System32\notepad.exe | Format-List FullName, Length, CreationTime, LastWriteTime, LastAccessTime
    Get-FileHash .\suspicious.exe -Algorithm SHA256
    Get-AuthenticodeSignature .\suspicious.exe          # signed? by whom?
    ```

### 2. Text inside files: grep, ripgrep, Select-String, findstr

=== "Linux"

    ```bash
    grep -rniE 'password|passwd|secret' /etc 2>/dev/null       # recursive, line numbers, ignore case
    grep -rlI 'BEGIN OPENSSH PRIVATE KEY' /home 2>/dev/null     # -l file names only, -I skip binaries
    grep -rn --include='*.php' --include='*.env' 'DB_PASS' /var/www
    grep -w 'root' /etc/passwd                                  # whole word only
    grep -v '^#' /etc/ssh/sshd_config | grep -v '^$'            # config without comments/blank lines
    grep -C 3 'Accepted publickey' /var/log/auth.log            # 3 lines of context around each hit
    grep -oE 'user=[a-z]+' app.log | sort | uniq -c             # -o prints only the match

    # ripgrep: faster, respects .gitignore; -uuu searches hidden + ignored + binary
    rg -i 'api[_-]?key' /opt
    rg -uuu -l 'AKIA[0-9A-Z]{16}' /home                         # AWS access-key IDs

    # Compressed rotated logs
    zgrep -h 'Failed password' /var/log/auth.log* | wc -l

    # Readable strings inside a binary
    strings -n 8 suspicious.bin | grep -iE 'http|/bin/sh|password'
    ```

=== "Windows"

    ```powershell
    # Select-String is case-insensitive by default; -CaseSensitive to change that
    Select-String -Path C:\inetpub\wwwroot\*.config -Pattern 'connectionString' -Context 0,2
    Get-ChildItem C:\Users -Recurse -Include *.txt,*.xml,*.ini,*.config,*.ps1 -ea 0 |
      Select-String -Pattern 'password\s*[:=]' -List |             # -List: first hit per file
      Select-Object Path, LineNumber, Line

    # findstr: built in everywhere, even in cmd. /s recurse /i ignore case /m file names only
    findstr /s /i /m "password" C:\Users\*.txt C:\Users\*.xml C:\Users\*.ini

    # Unattended-install and deployment leftovers often hold credentials
    Get-ChildItem C:\Windows\Panther, C:\Windows\System32\Sysprep -Include unattend*.xml,sysprep*.xml -Recurse -ea 0 |
      Select-String -Pattern '<Password>' -List

    # Readable strings in a binary (Sysinternals strings.exe), or a quick PowerShell version
    strings.exe -n 8 .\suspicious.exe | Select-String 'http'
    [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes('.\suspicious.exe')) -split '[^\x20-\x7e]+' |
      Where-Object Length -ge 8 | Select-String 'http'
    ```

#### Regex patterns worth keeping

Use with `grep -E`/`rg` (Linux) or `Select-String -Pattern` (Windows). They're deliberately loose,
so expect some false positives.

```text
IPv4 (loose)            \b([0-9]{1,3}\.){3}[0-9]{1,3}\b
IPv4 (strict, 0-255)    \b((25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\b
Private IPv4            \b(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)
Email                   [A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}
URL                     https?://[^[:space:]"'<>]+        (PowerShell: https?://[^\s"'<>]+)
MD5 / SHA-1 / SHA-256   \b[a-fA-F0-9]{32}\b   /   {40}   /   {64}
"password =" secrets    (pass(word)?|pwd|secret|token|api[_-]?key)[[:space:]]*[:=]     (grep -iE)
Private key block       -----BEGIN [A-Z ]*PRIVATE KEY-----
AWS access key ID       AKIA[0-9A-Z]{16}
```

In `grep -E`, `\b` works in GNU grep, and `[[:space:]]` is the portable form of `\s`. Quote patterns
in single quotes so the shell leaves them alone.

```bash
# Top 10 IPs in a web log
grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head
```

```powershell
# Same on Windows (IIS log)
Select-String -Path C:\inetpub\logs\LogFiles\W3SVC1\*.log -Pattern '\b(\d{1,3}\.){3}\d{1,3}\b' -AllMatches |
  ForEach-Object { $_.Matches.Value } | Group-Object | Sort-Object Count -Descending | Select-Object -First 10 Count, Name
```

### 3. IPs, DNS and network state

=== "Linux"

    ```bash
    # My addresses, routes, neighbours, DNS servers
    ip -br addr; ip route; ip neigh
    resolvectl status 2>/dev/null || cat /etc/resolv.conf
    cat /etc/hosts                                  # local overrides (attackers edit this too)

    # Look up names and addresses
    dig +short example.com A; dig +short -x 93.184.216.34
    getent hosts example.com                        # resolves the way the system does (incl. /etc/hosts)
    host -t mx example.com

    # Who am I talking to? Find one IP everywhere
    ss -tnp                                         # established TCP with owning process
    ss -tnp dst 10.10.10.5                          # only connections to that IP
    sudo lsof -nP -i @10.10.10.5
    sudo grep -rn '10.10.10.5' /var/log 2>/dev/null | tail
    sudo journalctl --since today | grep '10.10.10.5'
    ```

=== "Windows"

    ```powershell
    # My addresses, routes, neighbours, DNS servers
    ipconfig /all
    Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceAlias, IPAddress, PrefixLength
    Get-NetRoute -AddressFamily IPv4; Get-NetNeighbor -State Reachable   # or: arp -a
    Get-DnsClientServerAddress -AddressFamily IPv4
    Get-Content C:\Windows\System32\drivers\etc\hosts

    # Look up names and addresses
    Resolve-DnsName example.com -Type A
    Resolve-DnsName 93.184.216.34 -Type PTR
    Get-DnsClientCache | Select-Object Entry, Data   # names this machine resolved recently (ipconfig /displaydns)

    # Who am I talking to? Find one IP everywhere
    Get-NetTCPConnection -RemoteAddress 10.10.10.5 |
      Select-Object LocalPort, RemotePort, State, OwningProcess, @{n='Proc';e={(Get-Process -Id $_.OwningProcess).Name}}
    Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=3} -MaxEvents 2000 |
      Where-Object Message -match '10\.10\.10\.5' | Select-Object -First 10 TimeCreated, Message
    Select-String -Path C:\Windows\System32\LogFiles\Firewall\pfirewall.log -Pattern '10.10.10.5' -SimpleMatch
    ```

    The firewall log only exists if logging is turned on under **Windows Defender Firewall →
    Properties → Logging**.

### 4. Services, processes and ports

=== "Linux"

    ```bash
    # Services
    systemctl list-units --type=service --state=running
    systemctl list-unit-files --state=enabled       # what starts at boot
    systemctl --failed
    systemctl status ssh; systemctl cat ssh         # status + the unit file itself (shows ExecStart path)
    systemctl list-timers --all                     # systemd's cron

    # Processes
    ps auxf                                         # all processes as a tree
    ps -eo pid,ppid,user,etime,cmd --sort=-%cpu | head
    pgrep -a -f python                              # match on the full command line
    pstree -p -s $(pgrep -n sshd)                   # ancestry of the newest sshd
    sudo ls -l /proc/<PID>/exe /proc/<PID>/cwd      # real binary + working dir (shows "(deleted)" if removed)
    sudo tr '\0' ' ' < /proc/<PID>/cmdline; echo

    # Ports: who is listening, who owns that port
    sudo ss -tulpn                                  # TCP+UDP listeners with process
    sudo ss -tnp state established
    sudo lsof -nP -i :4444                          # what uses port 4444
    sudo fuser -v 80/tcp
    ```

=== "Windows"

    ```powershell
    # Services: name, state, start mode, account and binary path
    Get-Service | Where-Object Status -eq Running | Sort-Object DisplayName
    Get-CimInstance Win32_Service |
      Select-Object Name, State, StartMode, StartName, PathName | Sort-Object StartName
    sc.exe qc WinDefend                             # one service's config
    # Audit: auto-start service paths that contain spaces and aren't quoted
    Get-CimInstance Win32_Service | Where-Object {
      $_.StartMode -eq 'Auto' -and $_.PathName -notmatch '^"' -and $_.PathName -match '\s' } |
      Select-Object Name, PathName

    # Processes (Win32_Process gives parent PID + command line; Get-Process does not)
    Get-Process | Sort-Object CPU -Descending | Select-Object -First 15 Id, ProcessName, CPU, Path
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
      Select-Object ProcessId, ParentProcessId, CommandLine
    tasklist /svc                                   # which services run inside each svchost
    tasklist /v /fi "USERNAME eq NT AUTHORITY\SYSTEM"

    # Ports: listeners mapped to their process
    Get-NetTCPConnection -State Listen |
      Select-Object LocalAddress, LocalPort, OwningProcess,
        @{n='Process';e={(Get-Process -Id $_.OwningProcess).Name}} | Sort-Object LocalPort
    Get-NetUDPEndpoint | Select-Object LocalAddress, LocalPort, OwningProcess
    netstat -ano | findstr LISTENING
    netstat -abno                                   # -b shows the binary (needs an elevated prompt)
    ```

### 5. Commands, binaries, packages, scheduled jobs

=== "Linux"

    ```bash
    which -a python3; type ls; command -v nc        # which one runs, and is it an alias/builtin?
    whereis sshd                                    # binary, source and man page
    readlink -f "$(command -v java)"                # follow symlinks to the real file
    dpkg -S /usr/sbin/sshd    # Debian/Ubuntu: which package owns a file
    rpm -qf /usr/sbin/sshd    # RHEL/Fedora
    dpkg -l | grep -i openssl; rpm -qa | grep -i openssl
    sudo dpkg --verify        # files whose checksums no longer match the package (rpm -Va on RHEL)
    crontab -l; sudo ls -la /etc/cron* /var/spool/cron/crontabs 2>/dev/null
    ```

=== "Windows"

    ```powershell
    Get-Command nc -All -ea 0; where.exe python     # what runs when you type the name
    Get-Command -Noun Service                       # every cmdlet that works on services
    # Installed programs (64- and 32-bit). Avoid Win32_Product: querying it triggers MSI repairs.
    Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
                     'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ea 0 |
      Where-Object DisplayName | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate
    Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 10
    Get-ScheduledTask | Where-Object State -ne Disabled |
      Select-Object TaskPath, TaskName, @{n='Runs';e={$_.Actions.Execute}}
    schtasks /query /fo LIST /v | findstr /i "TaskName Run"
    # Every autostart location in one view: Sysinternals Autoruns (autorunsc.exe -a * -c for CSV)
    ```

### 6. Logs and events

=== "Linux"

    ```bash
    # Where the logs are
    #   /var/log/auth.log (Debian/Ubuntu) | /var/log/secure (RHEL): logins, sudo, ssh
    #   /var/log/syslog | /var/log/messages: general system log
    #   /var/log/kern.log, /var/log/audit/audit.log, /var/log/apt/history.log | /var/log/dnf.log
    #   /var/log/nginx/, /var/log/apache2/ (httpd/ on RHEL): web servers
    #   /var/log/wtmp, btmp, lastlog: binary; read with last, lastb, lastlog
    journalctl -u ssh --since '1 hour ago'
    journalctl --since '2026-11-29 08:00' --until '2026-11-29 09:00' -p warning
    journalctl -g 'Failed password' -u ssh          # -g = grep (needs journalctl built with pcre2)
    journalctl _COMM=sudo --since today              # filter by a journal field
    journalctl -k -b -1                              # kernel messages from the previous boot
    last -a | head; sudo lastb | head; lastlog | grep -v 'Never'
    sudo ausearch -m USER_LOGIN -ts today -i         # auditd: today's logins
    ```

=== "Windows"

    ```powershell
    # Logs that actually have events
    Get-WinEvent -ListLog * -ea 0 | Where-Object RecordCount -gt 0 |
      Sort-Object LastWriteTime -Descending | Select-Object -First 20 LogName, RecordCount, LastWriteTime

    # FilterHashtable runs the filter in the event log service, so it's much faster than Where-Object
    Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4625; StartTime=(Get-Date).AddHours(-24) } |
      Select-Object TimeCreated, @{n='User';e={$_.Properties[5].Value}}, @{n='SrcIP';e={$_.Properties[19].Value}}
    Get-WinEvent -FilterHashtable @{ LogName='System'; Id=7045 } -MaxEvents 20   # new services
    Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104 } -MaxEvents 20

    # Search event text for anything (slower; narrow by log and time first)
    Get-WinEvent -FilterHashtable @{ LogName='Security'; StartTime=(Get-Date).AddHours(-2) } |
      Where-Object Message -match 'labuser'

    # wevtutil: built in, XPath queries, works from cmd
    wevtutil qe Security /q:"*[System[(EventID=4624)]]" /c:5 /rd:true /f:text
    ```

### 7. Finding help (and the right command)

=== "Linux"

    ```bash
    man -k 'socket'          # search man page titles (same as: apropos socket)
    man 5 crontab            # section 5 = file formats; man 8 = admin commands
    ls --help | less; help cd    # --help for programs, help for bash builtins
    tldr tar                 # community example pages (install the tldr client)
    ```

=== "Windows"

    ```powershell
    Get-Help Get-ChildItem -Examples        # run Update-Help once (elevated) first
    Get-Help Get-WinEvent -Online           # opens the docs page
    Get-Command *dns* -CommandType Cmdlet, Function
    Get-Service | Get-Member                # every property you can filter or select on
    findstr /?                              # help for any cmd tool
    ```

## Red view
Only in your own lab or with written permission: see [Ethics & legal](../ethics-and-legal.md).

After a foothold, an attacker runs the same searches to learn where they are and what's worth
taking. Each search maps to an ATT&CK discovery or collection technique:

| Search | ATT&CK |
|---|---|
| Walking directories, looking for interesting names | [T1083 File and Directory Discovery](https://attack.mitre.org/techniques/T1083/) |
| Grepping for passwords, keys, connection strings, unattend files | [T1552.001 Credentials In Files](https://attack.mitre.org/techniques/T1552/001/) |
| Private keys (`id_rsa`, `.pem`, `.ppk`) | [T1552.004 Private Keys](https://attack.mitre.org/techniques/T1552/004/) |
| `ps`, `tasklist`, `Get-Process` (is there an EDR? a database?) | [T1057 Process Discovery](https://attack.mitre.org/techniques/T1057/) |
| `ss`, `netstat`, `Get-NetTCPConnection` | [T1049 System Network Connections Discovery](https://attack.mitre.org/techniques/T1049/) |
| `ip a`, `ipconfig`, routes, ARP, DNS servers | [T1016 System Network Configuration Discovery](https://attack.mitre.org/techniques/T1016/) |
| Listing services and their accounts | [T1007 System Service Discovery](https://attack.mitre.org/techniques/T1007/) |
| Installed software and patch level | [T1518 Software Discovery](https://attack.mitre.org/techniques/T1518/), [T1082 System Information Discovery](https://attack.mitre.org/techniques/T1082/) |

The permission searches (SUID, capabilities, writable service paths) are the starting point of
[Linux privilege escalation](../10-linux/privilege-escalation.md). The Linux
[enumeration after foothold](../10-linux/enumeration-after-foothold.md) note builds on this page.

## Blue view
- **Artifacts:** one discovery command is normal admin work. **Bursts** are not: many `find`,
  `grep -r`, `whoami`, `id`, `ss`, `ps` (or `whoami`, `ipconfig`, `netstat`, `tasklist`,
  `findstr /s password`) from one session within a few minutes, especially when the parent is a
  web server, a database or an Office app. Each one shows up as an auditd `EXECVE` record on Linux
  and as **4688** / **Sysmon 1** on Windows. Recursive `Get-ChildItem … | Select-String password`
  shows up in PowerShell **4104** script block logs.
- **Detection:** a Sigma sketch for credential hunting with `findstr`:

    ```yaml
    title: Recursive findstr search for passwords
    logsource: { product: windows, category: process_creation }
    detection:
      selection:
        Image|endswith: '\findstr.exe'
        CommandLine|contains|all: ['/s', 'pass']
      condition: selection
    level: medium
    ```

    Put several discovery commands from the same parent process within 5–10 minutes into one
    alert: they mean far more together than one at a time. SigmaHQ has maintained discovery
    rules under `rules/windows/process_creation/` and `rules/linux/process_creation/`.
- **Prevention / hardening:** the best control is having nothing to find. Run the credential
  searches above **on your own estate first** and fix what turns up (secrets in config, old unattend
  files, readable SSH keys, world-writable paths). Use a secrets manager, `0600`/`0700` on keys, and
  quoted service paths.
- **D3FEND:** File Analysis, Process Spawn Analysis (D3-PSA). See [MITRE D3FEND](https://d3fend.mitre.org/).

!!! example "Triage one-liners: sweep a host for IOCs"
    These are the first commands of an incident-response triage, and the seed of the
    [L1 capstone script](../roadmap.md#l1-linux-windows-admin-networking) and
    [Bash scripting](bash-scripting.md). Save the output to a file **off** the suspect host.

    === "Linux"

        ```bash
        { date -u; hostname; id; uptime
          echo '== listeners';      ss -tulpn
          echo '== established';    ss -tnp state established
          echo '== process tree';   ps auxf
          echo '== deleted exes';   ls -l /proc/*/exe 2>/dev/null | grep deleted
          echo '== enabled units';  systemctl list-unit-files --state=enabled
          echo '== timers/cron';    systemctl list-timers --all; ls -la /etc/cron* /var/spool/cron/crontabs
          echo '== new files 24h';  find /etc /usr/bin /usr/sbin /tmp /dev/shm /var/tmp -xdev -mtime -1 -type f
          echo '== suid';           find / -xdev -perm -4000 -type f
          echo '== ssh keys';       find / -xdev -name authorized_keys -exec ls -l {} \;
          echo '== logins';         last -a | head -20
          echo '== IOC hits';       grep -rn -F -f iocs.txt /var/log
        } > "triage-$(hostname)-$(date +%F).txt" 2>&1
        ```

    === "Windows"

        ```powershell
        $out = "triage-$env:COMPUTERNAME-$(Get-Date -f yyyy-MM-dd).txt"
        & {
          Get-Date; hostname; whoami /all
          '== listeners';  Get-NetTCPConnection -State Listen | Select LocalAddress,LocalPort,OwningProcess
          '== established'; Get-NetTCPConnection -State Established | Select RemoteAddress,RemotePort,OwningProcess
          '== processes';  Get-CimInstance Win32_Process | Select ProcessId,ParentProcessId,Name,CommandLine
          '== services';   Get-CimInstance Win32_Service | Select Name,State,StartMode,StartName,PathName
          '== tasks';      Get-ScheduledTask | ? State -ne Disabled | Select TaskPath,TaskName,@{n='Run';e={$_.Actions.Execute}}
          '== run keys';   Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Run, HKCU:\Software\Microsoft\Windows\CurrentVersion\Run
          '== new files';  Get-ChildItem C:\Users,C:\ProgramData,C:\Windows\Temp -Recurse -File -Force -ea 0 |
                             ? LastWriteTime -gt (Get-Date).AddDays(-1) | Select LastWriteTime,FullName
          '== new svcs';   Get-WinEvent -FilterHashtable @{LogName='System';Id=7045} -MaxEvents 20 -ea 0
          '== IOC hits';   Get-Content .\iocs.txt | ForEach-Object { Get-NetTCPConnection -RemoteAddress $_ -ea 0 }
        } *> $out
        ```

## Lab it
1. Lab: [OverTheWire Bandit](https://overthewire.org/wargames/) levels 5 → 10 (find a file by size
   and permissions, by owner and group, grep for a word, find the unique line, find strings in a
   binary), plus your [home lab](../lab/hypervisor-and-network.md) Linux and Windows VMs.
2. Attack side: on each lab VM, plant four test items as a "red teamer": a file
   `C:\Users\Public\notes.txt` (or `/var/tmp/.notes`) containing `password=Winter2026`, a service or
   systemd unit called `updater`, a process listening on port 4444
   (`python3 -m http.server 4444` / `python -m http.server 4444`), and an `/etc/hosts` or `hosts`
   entry for `evil.lab`. Then have a friend, or yourself the next day, find all four using only
   this page.
3. Detection side: run the triage one-liners and confirm all four show up in the output. Then
   find the planting commands in auditd (`ausearch -i -k user_exec`) or Sysmon 1 / 4688, and the
   `findstr`/`grep` searches you ran to find them.

## Check yourself
1. You need every file changed in `/etc` in the last 2 hours. Write the `find` and the
   `Get-ChildItem` version.
2. Why might `plocate` not show a file an attacker dropped ten minutes ago?
3. Which process owns TCP port 8080? Give one command for each OS.
4. Why is Linux `ctime` more trustworthy than `mtime` during an investigation, and why isn't it
   the creation time?
5. A web server process suddenly runs `whoami`, `id`, `uname -a` and `find / -perm -4000`. What is
   probably happening, and which ATT&CK techniques does it map to?

## Go deeper
- [The Linux Command Line (free book)](https://linuxcommand.org/tlcl.php): "Searching for files" and "Regular expressions" chapters.
- [OverTheWire wargames](https://overthewire.org/wargames/): Bandit is mostly search practice.
- [Microsoft Learn - PowerShell](https://learn.microsoft.com/en-us/powershell/scripting/learn/ps101/00-introduction): pipeline and filtering chapters.
- [Sysinternals](https://learn.microsoft.com/en-us/sysinternals/): Autoruns, TCPView, Process Explorer, `strings`.
- [HackTricks](https://hacktricks.wiki/): the Linux and Windows enumeration checklists (the attacker's version of this page).
- [SANS posters & cheat sheets](https://www.sans.org/posters/): the *Hunt Evil* and *Linux* and *Windows* cheat sheets.
- `man find`, `man grep`, `man ss`, `man journalctl`; `Get-Help Get-WinEvent -Examples`.
