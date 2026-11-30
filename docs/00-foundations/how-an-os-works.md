# How an OS works: processes, memory, permissions

**Level:** L0 · **Platforms:** Linux / Windows · **ATT&CK:** [T1055](https://attack.mitre.org/techniques/T1055/), [T1068](https://attack.mitre.org/techniques/T1068/), [T1134](https://attack.mitre.org/techniques/T1134/) · **Lab:** [home lab](../lab/index.md) Linux + Windows VMs

## What & why
An operating system shares one machine between many programs and users, and it keeps them
apart. Nearly every attack crosses one of the boundaries the OS draws: between user mode and
the kernel, between one process and another, or between one user and another. Nearly every
defence watches those same crossings. If you know what *normal* looks like (which process
starts which, who owns what, how memory is laid out), you can spot what isn't normal. This is
an L0 note, and every privilege-escalation, injection and forensics note later on builds on it.

## How it works

**Kernel vs user mode.** The CPU runs in at least two privilege rings. The kernel (ring 0)
talks to hardware, schedules work and enforces security. Programs run in user mode (ring 3).
They can't touch hardware or another program's memory, so they ask the kernel through
**system calls** (`open`, `read`, `execve`, `fork` on Linux; `NtCreateFile`, `NtCreateProcess`
behind the Win32 API on Windows).

```mermaid
flowchart TB
  subgraph user[User mode - ring 3]
    app[Program e.g. bash / explorer.exe] --> lib[libc / kernel32.dll + ntdll.dll]
  end
  lib -- system call --> k
  subgraph kernel[Kernel mode - ring 0]
    k[Kernel: scheduler, memory manager, security checks, file systems] --> drv[Drivers]
  end
  drv --> hw[(CPU, RAM, disk, NIC)]
```

**Processes and threads.** A process is a running program: its own virtual address space,
open handles (files, sockets), a security identity, and one or more **threads** (the units the
scheduler actually runs). Each process has a **PID** and a parent (**PPID**), so processes form a
tree. Process trees are among the most useful things a defender has: `winword.exe` starting
`powershell.exe`, or `apache2` starting `/bin/sh`, should make you stop and look.

**Boot to login.** The chain differs between the two systems, but every link is a place where
persistence can hide:

| Stage | Linux | Windows |
|---|---|---|
| Firmware | UEFI / BIOS, Secure Boot | UEFI, Secure Boot |
| Bootloader | GRUB / systemd-boot | Windows Boot Manager (`bootmgr`) → `winload.efi` |
| Kernel | `vmlinuz` + initramfs | `ntoskrnl.exe` + boot drivers |
| First process | PID 1 = `systemd` (or init) | `System` (PID 4) → `smss.exe` |
| Services | systemd units | `wininit.exe` → `services.exe` → `svchost.exe` … |
| Login | `sshd`, `getty`, display manager | `winlogon.exe`, `lsass.exe` (authentication) |

**Virtual memory.** Every process sees its own private address space, which the memory manager
maps onto physical RAM page by page (usually 4 KiB). The layout has code (text), data, a
**heap** (dynamic allocations), a **stack** per thread (function calls, local variables) and
mapped libraries. Two protections matter from day one:

- **NX / DEP**: pages are writable *or* executable, never both, so injected data can't simply run.
- **ASLR**: libraries, stack and heap load at random addresses on each run, so an attacker can't
  hard-code where things are.

**Permissions.** Each process runs *as* someone, and the kernel checks that identity on every
access:

- **Linux**: a UID and GIDs (UID 0 = root). Files carry an owner, a group and `rwx` bits for
  owner/group/other, plus optional ACLs and **capabilities** that split root's power into pieces
  (`CAP_NET_BIND_SERVICE`, `CAP_SYS_ADMIN`…).
- **Windows**: an **access token** holding the user's **SID**, group SIDs, **privileges**
  (`SeDebugPrivilege`, `SeImpersonatePrivilege`…) and an **integrity level** (Low / Medium /
  High / System). Objects (files, registry keys, processes) carry a security descriptor with an
  ACL. UAC gives an admin a Medium-integrity token until they elevate.

## Linux / Windows

=== "Linux"

    ```bash
    # Processes and the tree
    ps -eo pid,ppid,user,etime,cmd --forest | less
    pstree -p -u | head -40
    cat /proc/$$/status | grep -E 'Name|PPid|Uid|Gid|Cap'   # your shell's identity + capabilities
    ls -l /proc/1/exe                                        # what PID 1 really is

    # Memory
    free -h                                   # RAM and swap
    cat /proc/$$/maps | head                  # address-space layout of your shell
    cat /proc/sys/kernel/randomize_va_space   # 2 = full ASLR

    # System calls: watch a program ask the kernel for things
    strace -f -e trace=openat,execve ls /tmp 2>&1 | head

    # Identity and permissions
    id; ls -l /etc/shadow; getcap /usr/bin/ping
    uname -r                                  # kernel version (privesc notes care about this)
    ```

=== "Windows"

    ```powershell
    # Processes with their parent and command line
    Get-CimInstance Win32_Process |
      Select-Object ProcessId, ParentProcessId, Name, CommandLine | Sort-Object ParentProcessId
    Get-Process -IncludeUserName | Sort-Object CPU -Descending | Select-Object -First 15
    tasklist /m ntdll.dll                     # which DLLs a process has loaded

    # Memory and exploit mitigations
    Get-CimInstance Win32_OperatingSystem | Select-Object TotalVisibleMemorySize, FreePhysicalMemory
    Get-ProcessMitigation -System             # DEP, ASLR, CFG system defaults

    # Identity, privileges, integrity level
    whoami /user /groups /priv                # SID, groups, "Mandatory Label" = integrity level
    icacls C:\Windows\System32\config\SAM
    ```

    For a GUI view, Sysinternals **Process Explorer** (tree, tokens, DLLs), **Process Monitor**
    (live file, registry and process activity) and **VMMap** (memory layout) are free from
    [Microsoft](https://learn.microsoft.com/en-us/sysinternals/).

## Red view
Only in your own lab or with written permission: see [Ethics & legal](../ethics-and-legal.md).

- **Process injection ([T1055](https://attack.mitre.org/techniques/T1055/))**: running code inside
  another, trusted process so that activity looks like it comes from that process. It needs a
  handle to the target with enough rights, which means the same user or higher privilege
  (`SeDebugPrivilege` on Windows, `ptrace` rights on Linux). Here it's a concept only; you'll see
  how it is detected later.
- **Kernel exploits ([T1068](https://attack.mitre.org/techniques/T1068/))**: a bug in the kernel or a
  driver crosses the ring 3 → ring 0 boundary in one step. That's why kernel version and patch
  level always show up in enumeration. Famous examples (Dirty COW, Dirty Pipe) are in the
  [case studies](../90-case-studies/index.md).
- **Token manipulation ([T1134](https://attack.mitre.org/techniques/T1134/))**: on Windows, a
  process with `SeImpersonatePrivilege` (common for service accounts) can act with another
  user's token. The privilege list in `whoami /priv` is a privesc map.
- **Credential access via memory ([T1003.001](https://attack.mitre.org/techniques/T1003/001/))**:
  `lsass.exe` holds authentication secrets in memory, so reading its memory is a classic
  objective. This is why protecting LSASS is a core Windows control (P2).

## Blue view
- **Artifacts:** process creation with parent and command line: Windows **4688** (turn on
  "Include command line in process creation events") and **Sysmon 1**. Handles opened to another
  process: **Sysmon 10** (ProcessAccess, especially to `lsass.exe`). Remote threads: **Sysmon 8**
  (CreateRemoteThread). On Linux, auditd `execve` and `ptrace` syscall records in
  `/var/log/audit/audit.log`.
- **Detection:** baseline the normal tree (SANS's *Hunt Evil* poster lists the expected parent of
  every core Windows process: `lsass.exe` comes only from `wininit.exe`, `svchost.exe` only from
  `services.exe`). A Sigma sketch for an Office app spawning a shell:

    ```yaml
    title: Office application spawns a shell
    logsource: { product: windows, category: process_creation }
    detection:
      selection:
        ParentImage|endswith: ['\winword.exe', '\excel.exe', '\powerpnt.exe']
        Image|endswith: ['\cmd.exe', '\powershell.exe', '\pwsh.exe', '\wscript.exe']
      condition: selection
    level: high
    ```

    SigmaHQ keeps maintained versions of rules like this under `rules/windows/process_creation/`.
- **Prevention / hardening:** keep ASLR at `2` and DEP on; restrict `ptrace` with
  `kernel.yama.ptrace_scope=1` (or higher); on Windows, enable LSA protection (RunAsPPL) and
  Credential Guard; give service accounts only the privileges they need; patch kernels and drivers.
- **D3FEND:** Process Spawn Analysis (D3-PSA), Process Lineage Analysis (D3-PLA), System Call
  Analysis (D3-SCA). See [MITRE D3FEND](https://d3fend.mitre.org/).

## Lab it
1. Lab: your [home lab](../lab/hypervisor-and-network.md) Linux VM and Windows VM.
2. Attack side (benign): on Linux, run `sleep 600 &`, then find it with `ps --forest` and read its
   `/proc/<pid>/status`, `maps` and `cmdline`. On Windows (with Sysmon installed, see the
   [SIEM stack](../lab/siem-stack.md)), open PowerShell and run `cmd.exe /c whoami`, which gives a
   `powershell.exe` → `cmd.exe` parent/child pair.
3. Detection side: find that parent → child pair in **Sysmon 1** or **4688** with
   `Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1} -MaxEvents 20`.
   On Linux, add `auditctl -a always,exit -F arch=b64 -S execve -k exec`, run a command, then read
   it back with `ausearch -k exec -i | tail`. Note which fields show the parent.

## Check yourself
1. Why can't a normal program read another program's memory directly, and what does it need in
   order to do so?
2. What do NX/DEP and ASLR each stop, and why are they stronger together?
3. On Windows, what three things in an access token decide what a process may do?
4. Which process should be the parent of `lsass.exe`? Why does a wrong parent matter?
5. Why do enumeration scripts always print the kernel version?

## Go deeper
- [OpenSecurityTraining2](https://ost2.fyi/): free OS internals and architecture courses.
- [Sysinternals](https://learn.microsoft.com/en-us/sysinternals/): Process Explorer, Process Monitor, VMMap.
- [SANS posters & cheat sheets](https://www.sans.org/posters/): *Hunt Evil* (normal Windows processes).
- [The Linux Command Line (free book)](https://linuxcommand.org/tlcl.php): the processes and permissions chapters.
- `man 7 capabilities`, `man 2 syscalls`: the Linux privilege model and the system-call list.
- Next: [Linux shell essentials](linux-shell-essentials.md) · [Windows essentials](windows-essentials.md)
