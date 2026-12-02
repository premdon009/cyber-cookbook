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
    objdump -d -M intel ./target | less   # static disassembly
    readelf -h -l ./target        # ELF header + segments (entry point, NX stack?)

    # Ghidra also runs headless, so triage can be scripted for many files:
    $GHIDRA_HOME/support/analyzeHeadless /tmp/ghproj lab -import ./target -deleteProject
    ```

=== "Windows"

    ```powershell
    # Ghidra runs on Windows (needs a JDK); the workflow is identical. Triage a PE first:
    Get-FileHash .\target.exe -Algorithm SHA256
    Get-AuthenticodeSignature .\target.exe | Select-Object Status, SignerCertificate

    # dumpbin ships with the free Visual Studio Build Tools (Developer PowerShell):
    dumpbin /headers .\target.exe | Select-String 'machine|subsystem|DLL characteristics' -Context 0,6
    dumpbin /imports .\target.exe        # which APIs it calls: the fastest behaviour hint

    # Sysinternals strings, both ASCII and UTF-16 (Windows binaries use a lot of UTF-16):
    strings64.exe -n 8 .\target.exe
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

### Detection in practice
**RE output becomes a signature.** In the lab crackme below, `strings` finds nothing useful: the
password is stored XOR-encoded. Reading the decompiled `check()` function reveals the key (`0x2a`)
and the encoded bytes, and that is enough to write a rule that only RE could have produced. YARA's
`xor` modifier searches for the string under that key:

```yara
rule lab_crackme_xor_password
{
    meta:
        description = "Cookbook lab crackme: XOR-0x2a-encoded password plus its verdict strings"
        author = "cyber-cookbook lab"
        date = "2026-12-02"
    strings:
        $pw_xor  = "c00kb00k" xor(0x2a)        // the encoded bytes RE revealed
        $granted = "Access granted" ascii
        $denied  = "Access denied" ascii
    condition:
        uint32(0) == 0x464C457F                 // ELF magic; use uint16(0) == 0x5A4D for a PE
        and filesize < 100KB
        and all of them
}
```

Test it both ways, as for any rule: it must match the target and stay silent on a benign corpus.

```bash
yara -s crackme.yar ./crackme                     # must match; -s shows which strings hit
yara -r crackme.yar /usr/bin 2>/dev/null | wc -l  # benign corpus: want 0
```

Real malware works the same way at larger scale: the decrypted config, a custom routine's byte
pattern or an unusual import set become the YARA and [capa](https://github.com/mandiant/capa)
signals in [static malware analysis](../40-blue-team/malware-analysis-static.md). Prefer
patterns tied to *behaviour* (the decoding routine, the config layout) over one-off strings that
the next build changes.

## Lab it
1. **Lab:** [Ghidra](https://github.com/NationalSecurityAgency/ghidra), `gcc`, YARA, and the tiny
   crackme below. Build it yourself, then try not to look at the source again until step 4.

    ??? example "crackme.c (benign, for this lab)"

        ```c
        #include <stdio.h>
        #include <string.h>
        
        /* The password, XOR-encoded with 0x2a so `strings` can't see it. */
        static const unsigned char enc[] = {0x49, 0x1a, 0x1a, 0x41, 0x48, 0x1a, 0x1a, 0x41};
        
        static int check(const char *in) {
            if (strlen(in) != sizeof enc) return 0;
            for (size_t i = 0; i < sizeof enc; i++)
                if ((unsigned char)(in[i] ^ 0x2a) != enc[i]) return 0;
            return 1;
        }
        
        int main(int argc, char **argv) {
            if (argc != 2) { puts("usage: crackme <password>"); return 2; }
            puts(check(argv[1]) ? "Access granted" : "Access denied");
            return 0;
        }
        ```

2. **Triage:** `gcc -O2 -o crackme crackme.c`, then run `file`, `strings -n 8` and `nm` on it.
   Confirm that `strings` shows the verdict messages but not the password.
3. **Reverse:** open `crackme` in Ghidra, auto-analyse, and find where "Access granted" is used
   (*Search → For Strings*, then follow its cross-reference). Rename variables in the decompiler
   until the check loop reads clearly, and recover the key and the encoded bytes.
4. **Recover and verify:** decode the bytes by hand (or in [CyberChef](https://gchq.github.io/CyberChef/)
   with the XOR recipe) and run `./crackme <answer>`.
5. **Signature:** write the YARA rule above from what you found and test it both ways. Expected
   (offsets and exact formatting vary by build and YARA version):

    ```text
    $ yara -s crackme.yar ./crackme
    lab_crackme_xor_password ./crackme
    0x2004:$denied: Access denied
    0x2012:$granted: Access granted
    0x2040:$pw_xor: I\x1A\x1AAH\x1A\x1AA
    $ yara -r crackme.yar /usr/bin 2>/dev/null | wc -l
    0
    ```

6. **Go further:** take an [OST2](https://ost2.fyi/) architecture or RE module to build assembly
   fluency.

## Check yourself
1. What's the difference between a disassembler and a decompiler?
2. On Linux x86-64, which registers carry the first three integer arguments to a function?
3. How does reverse engineering produce *defensive* value, not just offensive?
4. Why did `strings` miss the password, and what in the decompiler gave it away?
5. Why is a YARA rule built on a decoding routine or config layout more durable than one built on a single string?

## Go deeper
- [OST2](https://ost2.fyi/) — free, rigorous architecture and RE courses
- [Static malware analysis](../40-blue-team/malware-analysis-static.md) — RE applied to unknown samples
- [Stack exploitation & ROP](stack-exploitation-rop.md) — what you do once RE finds the bug
