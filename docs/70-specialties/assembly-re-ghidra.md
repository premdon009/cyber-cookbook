# Assembly & reverse engineering with Ghidra

**Level:** L3 · **Platforms:** Linux / Windows · **ATT&CK:** supports analysis of [T1203](https://attack.mitre.org/techniques/T1203/) · **Lab:** [Ghidra](https://github.com/NationalSecurityAgency/ghidra), [OST2](https://ost2.fyi/)

## What & why
Reverse engineering is working out what a compiled program does when you only have the binary — no
source. It's the foundation skill under [malware analysis](../40-blue-team/malware-analysis-static.md),
vulnerability research, and the [exploitation](stack-exploitation-rop.md) notes that follow. You need
two things: enough **assembly** to read what the CPU actually executes, and a **disassembler/decompiler**
to turn machine code back into something readable. **Ghidra** — the NSA's free, open-source RE suite —
gives you a world-class decompiler without the price tag. This is an analysis skill: understanding, not
attacking.

## How it works
A compiler turns source into machine code; a disassembler reverses the first step (bytes → assembly
instructions) and a decompiler approximates the second (assembly → C-like pseudocode). You read the
pseudocode to recover logic, rename variables as you understand them, and cross-reference calls to find
the interesting code.

```mermaid
flowchart LR
  SRC[C source] -->|compiler| BIN[Machine code / binary]
  BIN -->|disassembler| ASM[Assembly instructions]
  ASM -->|decompiler| PC[C-like pseudocode]
  PC --> U[Analyst recovers logic: rename, annotate, xref]
```

The assembly you must be fluent reading (x86-64 is the usual starting point):

| Concept | What to know |
|---|---|
| Registers | `rax` (return/accumulator), `rdi rsi rdx rcx r8 r9` (System V call args), `rsp`/`rbp` (stack), `rip` (instruction pointer) |
| Calling convention | How args are passed and values returned — differs Linux (System V) vs Windows (x64 fastcall) |
| Stack frame | prologue (`push rbp; mov rbp,rsp`), locals, return address |
| Control flow | `cmp`/`test` + conditional `jmp`; how `if`/loops look in asm |
| Calls | `call`/`ret`, the PLT/GOT for library functions |

## Linux / Windows

=== "Linux"

    ```bash
    # Before Ghidra, the quick triage tools tell you what you're looking at:
    file ./target                 # architecture, PIE, stripped?
    strings -n 8 ./target         # embedded strings, URLs, format specifiers
    nm -C ./target 2>/dev/null    # symbols (if not stripped)
    objdump -d -M intel ./target  # static disassembly
    # Then open ./target in Ghidra for the decompiler view and cross-references.
    ```

=== "Windows"

    ```powershell
    # Ghidra runs on Windows (needs a JDK). For a PE, first look at imports/sections:
    #   Get-Item then a PE viewer, or Ghidra's "Imports" + "Defined Strings" windows.
    # The analysis workflow is identical: auto-analyze, read decompiler, rename, xref.
    Get-FileHash .\target.exe -Algorithm SHA256
    ```

## Red view
RE itself is neutral — the same skill serves malware analysts and vulnerability researchers. The
offensive use is finding the bug: reading the decompiler output to spot an unchecked length, a
dangerous `strcpy`, or a logic flaw. Keep practice to binaries you're allowed to study — CTF challenges,
your own code, open-source — see [ethics & legal](../ethics-and-legal.md). This feeds
[stack](stack-exploitation-rop.md) and [heap](heap-exploitation.md) exploitation.

- Use RE to locate the vulnerable function, then reason about reachability
- Tools: [Ghidra](https://github.com/NationalSecurityAgency/ghidra), plus `objdump`/`nm`/`strings`
- ATT&CK: supports understanding of [T1203](https://attack.mitre.org/techniques/T1203/) (Exploitation for Client Execution)

## Blue view
- **Artifacts:** RE is how defenders turn an unknown binary into [IOCs and TTPs](../40-blue-team/threat-intelligence.md) —
  the decompiler reveals C2 domains, config, and behaviour to feed detections
- **Detection:** the output of RE *is* detection content — strings, patterns, and the YARA/capa signals
  you derive (see [static malware analysis](../40-blue-team/malware-analysis-static.md))
- **Prevention / hardening:** understanding a binary's defences (PIE, RELRO, canaries, CFG) tells you
  how hardened your own builds are; compile with them on
- **D3FEND:** n/a — reverse engineering is an analysis method, not a deployed countermeasure; its
  *outputs* feed [File Analysis](https://d3fend.mitre.org/technique/d3f:FileAnalysis/)

## Lab it
1. Lab: [Ghidra](https://github.com/NationalSecurityAgency/ghidra) + a simple CTF `crackme` (one that checks a password)
2. Find the comparison in the decompiler, rename variables until the logic is clear, and recover the expected input
3. Take an [OST2](https://ost2.fyi/) architecture/RE module to deepen the assembly fluency

## Check yourself
1. What's the difference between a disassembler and a decompiler?
2. On Linux x86-64, which registers carry the first three integer arguments to a function?
3. How does reverse engineering produce *defensive* value, not just offensive?

## Go deeper
- [OST2](https://ost2.fyi/) — free, rigorous architecture and RE courses
- [Static malware analysis](../40-blue-team/malware-analysis-static.md) — RE applied to unknown samples
- [Stack exploitation & ROP](stack-exploitation-rop.md) — what you do once RE finds the bug
