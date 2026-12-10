# Memory forensics with Volatility 3

**Level:** L3 · **Platforms:** Linux / Windows · **ATT&CK:** finds injection & fileless activity, e.g. [T1055](https://attack.mitre.org/techniques/T1055/) · **Lab:** [Volatility 3](https://volatility3.readthedocs.io/en/latest/), [AVML](https://github.com/microsoft/avml), [LiME](https://github.com/504ensicsLabs/LiME)

## What & why
Memory (RAM) holds what the disk never sees: running processes, injected code, decrypted payloads,
network connections, command history and keys that exist only while the system is live. Memory
forensics captures and analyses that volatile state. It is the counter to **fileless** and
**in-memory** attacks, which leave little on disk by design. [Volatility 3](https://volatility3.readthedocs.io/en/latest/)
is the standard open-source framework. This is an L3 skill and a cross-OS **method** note — capture,
then analyse with a plugin workflow; it pairs with [disk forensics](disk-forensics-timelines.md)
(persistent state) and feeds the [IR lifecycle](incident-response-lifecycle.md), which says to
capture memory *before* isolating or powering off.

## How it works
Two stages: **acquire** a memory image from the live system, then **analyse** it offline with
Volatility, which walks kernel structures to reconstruct the OS's view of itself.

```mermaid
flowchart LR
  L[Live host] -->|AVML / LiME / WinPmem| I[Memory image + hash]
  I --> V[Volatility 3]
  V --> P[pslist / pstree / psscan]
  V --> N[netscan / netstat]
  V --> M[malfind / ldrmodules]
  V --> C[cmdline / consoles / dumpfiles]
```

Volatility finds the **kernel symbols** for the image's OS build (Windows via published symbol
tables; Linux/macOS via an ISF profile you generate), then runs plugins. The investigative pattern:

| Question | Plugin (Windows) | What it reveals |
|---|---|---|
| What ran? | `windows.pslist` / `pstree` / `psscan` | Live, hierarchical, and *hidden/exited* processes |
| Process injection? | `windows.malfind` | Private, executable, unbacked memory (classic injection) |
| Network? | `windows.netscan` | Connections and listeners, even after they closed |
| DLL tricks? | `windows.ldrmodules` / `dlllist` | Unlinked / unbacked modules |
| What was typed/run? | `windows.cmdline` / `consoles` | Command lines and console history |
| Persistence/autoruns | `windows.registry.*` | Registry hives live in memory too |

**`pslist` vs `psscan`.** `pslist` walks the linked list the OS maintains; `psscan` scans raw memory
for process structures. A process in `psscan` but *not* `pslist` may be **hidden** (direct kernel
object manipulation) or already exited — either way, interesting.

**`malfind`** is the first stop for injection ([T1055](https://attack.mitre.org/techniques/T1055/)):
it flags memory regions that are private, executable and not backed by a file on disk — the shape of
injected shellcode or a reflectively loaded module.

## Linux / Windows

=== "Linux"

    ```bash
    # Acquire (to off-host storage). AVML is a single static binary; LiME is a kernel module.
    sudo ./avml /mnt/evidence/mem.lime
    sha256sum /mnt/evidence/mem.lime | tee /mnt/evidence/mem.lime.sha256

    # Linux needs an ISF symbol table for the exact kernel (build with dwarf2json)
    vol -f mem.lime -s ./symbols linux.pslist
    vol -f mem.lime linux.pstree
    vol -f mem.lime linux.bash            # recover bash history from memory
    vol -f mem.lime linux.malfind         # suspicious executable regions
    vol -f mem.lime linux.check_syscall   # hooked syscalls (rootkit tell)
    ```

=== "Windows"

    ```powershell
    # Acquire with WinPmem (or an EDR/VM snapshot), hash the image
    .\winpmem.exe mem.raw
    Get-FileHash .\mem.raw -Algorithm SHA256

    # Analyse with Volatility 3 (symbols fetched automatically for Windows)
    vol -f mem.raw windows.pstree
    vol -f mem.raw windows.psscan           # compare with pslist for hidden/exited procs
    vol -f mem.raw windows.malfind          # injected code
    vol -f mem.raw windows.netscan          # connections/listeners
    vol -f mem.raw windows.cmdline          # command lines of running processes
    vol -f mem.raw windows.dumpfiles --pid 1337   # carve files a process mapped
    ```

    A VM snapshot (`.vmem`) is a free, clean way to get a Windows memory image in the home lab.

## Red view
Only in your own lab; read [Ethics & legal](../ethics-and-legal.md) first.

Memory forensics exists because so much attacker activity is memory-resident:

- **Process injection** ([T1055](https://attack.mitre.org/techniques/T1055/)) and reflective loading
  keep code off disk; `malfind` and `ldrmodules` are built to surface them.
- **Credential access in memory** — reading LSASS ([T1003.001](https://attack.mitre.org/techniques/T1003/001/))
  leaves the secrets *in* memory, where a capture can show the access and sometimes the material;
  see [Windows credential storage](../20-windows/credential-storage.md).
- **Rootkits / hooking** hide from the live OS but not from a raw scan (`psscan`, `check_syscall`).
  This is why a memory image taken *before* shutdown beats any live-on-the-box query the attacker
  could have tampered with.

## Blue view
- **Artifacts:** the hashed memory image, the Volatility output per plugin, and dumped
  processes/files for further [malware analysis](malware-analysis-static.md).
- **Detection:** turn findings into live detections — EDR/Sysmon event 8 (CreateRemoteThread) and 10
  (process access to LSASS) catch in real time what `malfind` finds after the fact. See
  [Sysmon](../20-windows/sysmon.md).
- **Prevention / hardening:** capture memory early in IR (order of volatility), keep VM snapshots
  where possible, and deploy EDR so injection is caught live rather than only reconstructed.
- **D3FEND:** maps to [Process Code Segment Verification](https://d3fend.mitre.org/technique/d3f:ProcessCodeSegmentVerification/)
  and related process-analysis countermeasures.

### Detection in practice
Memory analysis gets faster when you bring a **YARA rule** and scan process memory with it,
instead of eyeballing every `malfind` hit. In the lab, use a benign marker string that your test
program carries. For real cases, use your team's family rules.

```yara
rule lab_injected_marker
{
    meta:
        description = "Benign lab marker carried by the cyber-cookbook injection test program"
        author = "cyber-cookbook"
    strings:
        $marker = "CYBERCOOKBOOK-LAB-MARKER" ascii wide
    condition:
        $marker
}
```

```bash
# Scan every process's private memory regions (VADs) with the rule
vol -f mem.raw windows.vadyarascan --yara-file lab_marker.yar
# Then confirm with malfind: private, executable, not backed by a file on disk
vol -f mem.raw windows.malfind --pid 1337
```

What a real `malfind` hit looks like (illustrative):

```text
PID   Process      Start VPN   End VPN     Tag   Protection               PrivateMemory
1337  notepad.exe  0x1c0000    0x1c0fff    VadS  PAGE_EXECUTE_READWRITE   1
4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff 00 00   MZ..............
```

Three things make this suspicious: the memory is **private** (`VadS`, `PrivateMemory 1`), it is
**RWX**, and it starts with an `MZ` header that no file mapping explains. JIT engines (.NET,
browsers) also make RWX regions, so the `MZ` header and the host process are what decide it.

## Lab it
1. **Lab:** snapshot a lab VM's memory (`.vmem`), or acquire with
   [AVML](https://github.com/microsoft/avml) or WinPmem. Hash the image before you touch it.
2. **Attack side:** in your lab, run a benign in-memory test: a small program of your own that
   holds the `CYBERCOOKBOOK-LAB-MARKER` string, or an
   [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) T1055 test whose cleanup step
   you have read.
3. **Find it:** with [Volatility 3](https://volatility3.readthedocs.io/en/latest/), run `windows.vadyarascan`
   with the rule above to find the PID, then `malfind` on that PID.
4. **Corroborate:** compare `pslist` with `psscan` (hidden or exited?), pull `cmdline` and
   `netscan` for the PID, and dump the region with `windows.dumpfiles` or `malfind --dump` for
   static analysis.
5. **Expected evidence:** a `vadyarascan` hit naming the rule and PID, and a `malfind` row with
   `PAGE_EXECUTE_READWRITE` and private memory (illustrative; columns vary by Volatility version):

    ```text
    $ vol -f mem.raw windows.vadyarascan --yara-file lab_marker.yar
    Offset      PID   Rule                  Component  Value
    0x1c0040    1337  lab_injected_marker   $marker    43 59 42 45 52 43 4f 4f 4b 42 ...
    $ vol -f mem.raw windows.malfind --pid 1337
    PID   Process      Start VPN   End VPN     Tag   Protection               PrivateMemory
    1337  notepad.exe  0x1c0000    0x1c0fff    VadS  PAGE_EXECUTE_READWRITE   1
    ```

## Check yourself
1. Why must memory be captured before powering off or isolating a host?
2. What does a process appearing in `psscan` but not `pslist` suggest?
3. What kind of attack does memory forensics catch that disk forensics usually misses?
4. `malfind` flags a region in a browser process. Which two details decide whether it is JIT code
   or injection?
5. Why scan with a YARA rule across all processes before reading `malfind` output one PID at a time?

## Go deeper
- [Volatility 3 documentation](https://volatility3.readthedocs.io/en/latest/) — plugin reference and symbol/ISF
  setup.
- [AVML](https://github.com/microsoft/avml) and [LiME](https://github.com/504ensicsLabs/LiME) — the
  two standard Linux acquisition tools.
- [SANS posters & cheat sheets](https://www.sans.org/posters/) — the memory-forensics plugin cheat
  sheet.
