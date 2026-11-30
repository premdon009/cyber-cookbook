# Python for security

**Level:** L0 · **Platforms:** Linux / Windows · **ATT&CK:** [T1059.006](https://attack.mitre.org/techniques/T1059/006/) · **Lab:** picoCTF General Skills, home-lab VMs

## What & why
Python is the language of security tooling: most scanners, parsers, CTF solvers, malware-analysis
scripts and SOC automations are written in it. It runs the same on Linux and Windows, has a large
standard library (sockets, regex, JSON, CSV, hashing, IP math), and is easy to read. Attackers like it
for the same reasons, and ATT&CK lists it as **Command and Scripting Interpreter: Python
(T1059.006)**. At L0 the goal is to write small, correct scripts that answer questions about logs
and hosts faster than you could by hand.

## How it works
Python is interpreted: `python3 script.py` compiles the source to bytecode and runs it in the
CPython virtual machine. Code is split into **modules** (`import socket`), and extra packages come
from PyPI. Install them into a **virtual environment** so each project has its own versions and you
don't need root.

```mermaid
flowchart LR
  L[/log file or<br/>exported events/] --> P[parse<br/>re / json / csv]
  P --> N[normalise<br/>dataclass or dict]
  N --> A[aggregate<br/>collections.Counter]
  A --> O[output<br/>table / CSV / JSON for SIEM]
```

Standard-library modules worth knowing first:

| Module | Use |
|---|---|
| `pathlib`, `gzip` | walk folders and read files, including rotated `.gz` logs |
| `re` | regular expressions for pulling fields out of text logs |
| `json`, `csv` | read tool output, write results a SIEM or spreadsheet can import |
| `collections.Counter` | "top N" counts (IPs, users, user agents) |
| `datetime` | parse timestamps, and always keep them in UTC |
| `ipaddress` | subnet math: is this IP inside my lab range? is it private? |
| `socket` | low-level TCP/UDP, enough for a simple port check |
| `hashlib` | SHA-256 of files for IOCs and evidence integrity |
| `subprocess` | run other tools; pass a list of arguments, never `shell=True` with user input |
| `argparse` | proper command-line options for your own tools |

## Linux / Windows

=== "Linux"

    ```bash
    python3 --version
    python3 -m venv ~/venvs/sec && source ~/venvs/sec/bin/activate
    pip install --upgrade pip
    python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' /bin/ls
    python3 -m http.server 8000 --bind 127.0.0.1   # quick file share; bind to localhost or the lab NIC only
    ```

=== "Windows"

    ```powershell
    py --version                     # the Python launcher installed with python.org builds
    py -m venv $HOME\venvs\sec ; & $HOME\venvs\sec\Scripts\Activate.ps1
    py -c "import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())" C:\Windows\System32\notepad.exe
    Get-FileHash C:\Windows\System32\notepad.exe -Algorithm SHA256   # cross-check with the built-in
    ```

### Recipe 1: failed SSH logins per IP and user

Works on Debian/Ubuntu `auth.log` (and `.gz` rotations). On RHEL-family systems point it at
`/var/log/secure`, or feed it `journalctl -u sshd -o short-iso`.

```python
#!/usr/bin/env python3
"""ssh_fails.py - count failed SSH logins per source IP and user."""
import argparse, gzip, re
from collections import Counter
from pathlib import Path

FAIL = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")

def lines(path: Path):
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", errors="replace") as fh:
        yield from fh

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("logs", nargs="+", type=Path)
    ap.add_argument("--top", type=int, default=10)
    args = ap.parse_args()

    by_ip, by_user = Counter(), Counter()
    for log in args.logs:
        for line in lines(log):
            if m := FAIL.search(line):
                by_ip[m["ip"]] += 1
                by_user[m["user"]] += 1

    print("Top source IPs:")
    for ip, n in by_ip.most_common(args.top):
        print(f"  {n:6}  {ip}")
    print("Top targeted users:")
    for user, n in by_user.most_common(args.top):
        print(f"  {n:6}  {user}")

if __name__ == "__main__":
    main()
```

Run it with `sudo python3 ssh_fails.py /var/log/auth.log*`. The Windows equivalent is event **4625**.
Export it with `Get-WinEvent … | ConvertTo-Json` and parse the JSON with the same `Counter` pattern.

### Recipe 2: a TCP port check, locked to your own lab

This does a plain TCP connect, the same as `nc -zv`. The `ipaddress` guard refuses any target
outside the lab range, so a typo can't send traffic somewhere you are not allowed to test.

```python
#!/usr/bin/env python3
"""portcheck.py - check a few TCP ports on lab hosts only."""
import argparse, ipaddress, socket, sys

LAB = ipaddress.ip_network("10.10.10.0/24")   # your isolated lab network (see the home-lab pages)

def check(host: str, port: int, timeout: float) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        return s.connect_ex((host, port)) == 0

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("host")
    ap.add_argument("-p", "--ports", default="22,80,443,445,3389")
    ap.add_argument("-t", "--timeout", type=float, default=1.0)
    args = ap.parse_args()

    if ipaddress.ip_address(args.host) not in LAB:
        sys.exit(f"refusing: {args.host} is outside {LAB}")

    for port in (int(p) for p in args.ports.split(",")):
        state = "open" if check(args.host, port, args.timeout) else "closed/filtered"
        print(f"{args.host}:{port:<5} {state}")

if __name__ == "__main__":
    main()
```

Compare its output with `ss -tlnp` on the target. Real scanners (covered in the red-team section)
are faster and smarter, but writing this once teaches you what a "TCP connect scan" really is.

## Red view
Practice only against your own lab or platforms that invite it; see
[Ethics & legal](../ethics-and-legal.md).

- **Execution (T1059.006):** Python is installed by default on most Linux servers, so a foothold
  often comes with a full programming language. Attackers use it for one-liner shells, quick HTTP
  servers to move files, and running tools straight from memory (`python3 -c …`).
- **Tooling:** much public offensive tooling is Python (for example the Impacket library for
  Windows network protocols). Expect `python`/`python3` processes making SMB, LDAP or Kerberos
  connections during AD attacks, which is covered in the Windows section.
- **Discovery:** scripts like the port check above, run at scale, are
  [Network Service Discovery (T1046)](https://attack.mitre.org/techniques/T1046/).
- **Supply chain:** typosquatted or hijacked packages on PyPI run code at install time
  ([T1195.001, Compromise Software Dependencies and Development Tools](https://attack.mitre.org/techniques/T1195/001/)).
  This is why you pin versions and use virtual environments.
- **What the attacker needs first:** code execution on a host where Python exists, or a way to get
  a victim to install a package.

## Blue view
- **Artifacts:** process creation of `python`, `python3` or `py.exe` with `-c` or with a script in
  `/tmp`, `/dev/shm` or `%TEMP%`; network connections owned by a Python process (Sysmon event 3 on
  Windows, `ss -tnp` or auditd `connect` on Linux); new packages in `site-packages`; `pip` logs.
- **Detection:** the parent-child pairs and arguments are what matter:

    ```yaml
    title: Python spawning an interactive shell (lab sketch)
    logsource:
      product: linux
      category: process_creation
    detection:
      selection:
        ParentImage|contains: '/python'
        Image|endswith: ['/sh', '/bash', '/dash']
      condition: selection
    falsepositives: [build scripts and admin tools that shell out; baseline them first]
    level: medium
    ```

    On Windows, the same idea with Sysmon event 1: `ParentImage` ends with `\python.exe` and `Image`
    ends with `\cmd.exe` or `\powershell.exe`. SigmaHQ has maintained versions of both, see
    [sigmahq.io](https://sigmahq.io/).
- **Prevention / hardening:** don't install interpreters on servers that don't need them; mount
  temp folders `noexec`; use application allow-listing on Windows (WDAC/AppLocker); pin
  dependencies with hashes (`pip install --require-hashes`) and use a private package mirror for
  production.
- **Writing safe defensive scripts:** never call `subprocess` with `shell=True` on untrusted input,
  never `eval` log content, open files you parse as text with `errors="replace"`, and treat every
  log line as attacker-controlled (because it often is).
- **D3FEND:** Executable Allowlisting (D3-EAL), Process Spawn Analysis (D3-PSA). See
  [d3fend.mitre.org](https://d3fend.mitre.org/).

## Lab it
1. **Lab:** [picoCTF](https://picoctf.org/) General Skills for warm-ups, then your
   [home lab](../lab/index.md) (Kali plus one Linux target).
2. **Attack side:** from Kali, run SSH logins with a wrong password against the lab Linux VM a few
   times, then run `portcheck.py` against it.
3. **Detection side:** on the target, run `ssh_fails.py` against `/var/log/auth.log` and confirm that
   your Kali IP comes out on top. Then compare `portcheck.py`'s "open" list with `ss -tlnp` on the
   target. If Wazuh is set up ([SIEM stack](../lab/siem-stack.md)), find the same failed logins
   there.
4. **Extend:** add a `--csv` option to `ssh_fails.py` and import the result into your SIEM or a
   spreadsheet.

## Check yourself
1. Why use a virtual environment instead of `sudo pip install`?
2. What does `connect_ex` return for an open port, and why can't a TCP connect check tell
   "closed" apart from "filtered" without more information?
3. Why is `subprocess.run(f"grep {user} /etc/passwd", shell=True)` dangerous when `user` comes from a
   log file?
4. Which Sysmon event ID would show a Python process opening a network connection?
5. How does the `ipaddress` guard in `portcheck.py` protect you from yourself?

## Go deeper
- [Automate the Boring Stuff with Python](https://automatetheboringstuff.com/) - a free book; the
  regex, files and CSV/JSON chapters are exactly what log work needs.
- [Python documentation: standard library](https://docs.python.org/3/library/) - `re`,
  `ipaddress`, `socket`, `hashlib`.
- [picoCTF](https://picoctf.org/) - many challenges are easiest with a 10-line Python script.
- [Cryptopals](https://cryptopals.com/) - good Python practice once you reach
  [Crypto basics](crypto-basics.md).
- Related notes: [Bash scripting](bash-scripting.md), [PowerShell for security](powershell-for-security.md),
  [Networking: OSI & TCP/IP](networking-osi-tcpip.md).
